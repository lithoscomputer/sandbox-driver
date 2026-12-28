//! The Docker provider through the shared contract's catalog, against a live
//! daemon: the common conformance suite, then the optional capabilities the
//! descriptor declares (services and one-shot containers).

use std::collections::{BTreeMap, HashMap};
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{env, fs, process};

use async_trait::async_trait;
use bollard::Docker;
use bollard::container::{ListContainersOptions, RemoveContainerOptions};
use bollard::models::ContainerInspectResponse;
use bollard::network::ListNetworksOptions;
use futures_util::future::join_all;
use sandbox_driver::{
    AccessScope, CatalogOptions, Durability, Environment, EnvironmentName, Error, ExecControls,
    ExecSpec, LabelFilter, OneShotImage, OneShotSpec, OutputSink, ProviderEntry, ProviderKind,
    ProviderName, ReadinessCheck, Registry, SandboxSpec, SandboxState, Sandboxes, SecretResolver,
    ServiceSpec, Source, StaticEnvironments, Termination,
};
use sandbox_driver_conformance::{Commands, Conformance};
use sandbox_driver_docker::DockerFactory;
use tokio::time;

const IMAGE: &str = "ghcr.io/fabro-sh/dhi-alpine-base:3.23-dev-2026-06-17";
const SERVICE_IMAGE: &str = "redis:7-alpine";

struct NoSecrets;

#[async_trait]
impl SecretResolver for NoSecrets {
    async fn resolve(&self, _: &str) -> Result<Option<String>, Error> {
        Ok(None)
    }
}

/// A catalog with one `docker` entry and the given environments. Each call
/// activates its own runtime, as a separate process would.
fn catalog(environments: BTreeMap<&str, SandboxSpec>) -> Sandboxes {
    let entry: ProviderEntry =
        serde_json::from_value(serde_json::json!({"plugin": "docker"})).expect("entry");
    let provider = ProviderName::try_new("docker").expect("name");
    let environments = environments
        .into_iter()
        .map(|(name, spec)| {
            (EnvironmentName::try_new(name).expect("name"), Environment {
                provider: provider.clone(),
                spec,
            })
        })
        .collect();
    let registry = Registry::new()
        .builtin(
            ProviderKind::try_new("docker").expect("kind"),
            Arc::new(DockerFactory),
        )
        .expect("registry");
    Sandboxes::try_new(
        [(provider, entry)],
        Arc::new(StaticEnvironments(environments)),
        &registry,
        Arc::new(NoSecrets),
        CatalogOptions::default(),
    )
    .expect("catalog")
}

/// The daemon the factory connects to by default, whatever `DOCKER_HOST`
/// says, so leftover checks look where the runtime worked.
fn daemon() -> Docker {
    Docker::connect_with_unix("/var/run/docker.sock", 120, bollard::API_DEFAULT_VERSION)
        .expect("docker")
}

fn workload() -> SandboxSpec {
    SandboxSpec::new(Source::Image(IMAGE.to_owned()))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
#[expect(
    clippy::print_stderr,
    reason = "the per-check report is the test's evidence"
)]
async fn docker_passes_the_shared_contract_suite() {
    let catalog = catalog(BTreeMap::from([("default", workload())]));
    let peer = self::catalog(BTreeMap::from([("default", workload())]));
    let descriptor = catalog
        .provider("docker")
        .expect("entry")
        .describe()
        .await
        .expect("describe");
    assert_eq!(descriptor.access, AccessScope::Shared);
    assert_eq!(descriptor.durability, Durability::Machine);
    assert!(descriptor.namespace.id.as_str().starts_with("docker:"));
    let report = Conformance::new(catalog.clone(), "default", Commands {
        probe:        ExecSpec::argv(["printf", "workload\\n"]),
        probe_output: b"workload\n".to_vec(),
        long_running: ExecSpec::argv(["sh", "-c", "echo ready; exec sleep 600"]),
    })
    .with_peer(peer.clone())
    .run()
    .await;
    eprintln!("{report}");
    report.assert_pass();
    peer.shutdown().await.expect("peer shutdown");
    catalog.shutdown().await.expect("shutdown");
}

/// Execs on one sandbox do not queue behind each other. 512 at once is
/// about five times what the former per-exec claim admitted within its
/// five-second wait.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn many_execs_started_at_once_on_one_sandbox_all_succeed() {
    let catalog = catalog(BTreeMap::from([("default", workload())]));
    let sandbox = catalog
        .builder("default")
        .await
        .expect("builder")
        .create()
        .await
        .expect("create");
    let execs = (0..512).map(|_| sandbox.exec(ExecSpec::argv(["true"]), ExecControls::default()));
    let failures: Vec<_> = join_all(execs)
        .await
        .into_iter()
        .filter_map(|result| match result {
            Ok(outcome)
                if outcome.termination == Termination::Exited && outcome.exit_code == Some(0) =>
            {
                None
            }
            Ok(outcome) => Some(format!("{outcome:?}")),
            Err(error) => Some(error.to_string()),
        })
        .collect();
    let cleanup = catalog.destroy(&sandbox.reference()).await;
    assert!(
        failures.is_empty(),
        "{} of 512 execs failed, first: {:?}",
        failures.len(),
        failures.first()
    );
    cleanup.expect("cleanup");
    catalog.shutdown().await.expect("shutdown");
}

fn capture() -> (OutputSink, Arc<Mutex<Vec<u8>>>) {
    let output = Arc::new(Mutex::new(Vec::new()));
    let sink_output = Arc::clone(&output);
    let sink: OutputSink = Arc::new(move |_, bytes| {
        sink_output.lock().expect("output").extend(bytes);
        Box::pin(async { Ok(()) })
    });
    (sink, output)
}

/// A service is ready before create returns, reachable by name from a
/// one-shot that shares the workload's workspace, stops with the sandbox,
/// and is ready again after start. Destroy leaves nothing behind.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn services_and_one_shots_share_the_workload() {
    let mut spec = workload();
    let mut redis = ServiceSpec::new(SERVICE_IMAGE);
    redis.ports = vec![NonZeroU16::new(6379).expect("port")];
    redis.ready = Some(ReadinessCheck {
        command:     vec!["redis-cli".to_owned(), "ping".to_owned()],
        interval_ms: NonZeroU64::new(250).expect("interval"),
        timeout_ms:  NonZeroU64::new(2_000).expect("timeout"),
        deadline_ms: NonZeroU64::new(60_000).expect("deadline"),
        retries:     NonZeroU32::new(100).expect("retries"),
    });
    spec.services.insert("cache".to_owned(), redis);
    let catalog = catalog(BTreeMap::from([("services", spec)]));
    let sandbox = catalog
        .builder("services")
        .await
        .expect("builder")
        .label("contract-test", "services")
        .create()
        .await
        .expect("create waits for readiness");
    let reference = sandbox.reference();
    async {
        let status = sandbox.status().await.expect("status");
        let cache = status.services.get("cache").expect("service address");
        assert_eq!(cache.host, "cache");
        assert_eq!(cache.ports.get(&6379), Some(&6379));

        // The one-shot writes into the shared workspace after reaching the
        // service by its name.
        let mut one_shot = OneShotSpec::new(OneShotImage::Image(SERVICE_IMAGE.to_owned()));
        one_shot.entrypoint = Some("sh".to_owned());
        one_shot.args = vec![
            "-c".to_owned(),
            "redis-cli -h cache ping > from-one-shot.txt".to_owned(),
        ];
        let outcome = sandbox
            .containers()
            .expect("containers capability")
            .run(one_shot, ExecControls::default())
            .await
            .expect("one-shot");
        assert_eq!(
            (outcome.termination, outcome.exit_code),
            (Termination::Exited, Some(0))
        );
        let (sink, output) = capture();
        let outcome = sandbox
            .exec(ExecSpec::argv(["cat", "from-one-shot.txt"]), ExecControls {
                sink: Some(sink),
                ..ExecControls::default()
            })
            .await
            .expect("exec");
        assert_eq!(outcome.exit_code, Some(0));
        assert_eq!(output.lock().expect("output").as_slice(), b"PONG\n");

        sandbox.stop().await.expect("stop");
        let stopped = sandbox.status().await.expect("status");
        assert_eq!(stopped.state, SandboxState::Stopped);
        assert!(
            stopped.services.is_empty(),
            "stopped services are not current"
        );
        sandbox.start().await.expect("start waits for readiness");
        let restarted = sandbox.status().await.expect("status");
        assert!(restarted.services.contains_key("cache"));
    }
    .await;
    catalog.destroy(&reference).await.expect("destroy");
    assert!(matches!(
        catalog.attach(&reference).await.err(),
        Some(Error::NotFound { .. })
    ));
    let docker = daemon();
    let leftovers = docker
        .list_containers(Some(ListContainersOptions::<String> {
            all: true,
            filters: HashMap::from([("label".to_owned(), vec![format!(
                "sh.sandbox-driver.sandbox={}",
                reference.id.as_str()
            )])]),
            ..Default::default()
        }))
        .await
        .expect("list");
    assert!(leftovers.is_empty(), "services left: {leftovers:?}");
}

/// A host workspace is the workload's working directory: the workload and
/// its one-shot containers read what the host put there, the host sees what
/// they write, it survives stop and start, and destroy leaves the directory
/// to its owner. What the root workload creates belongs to the directory's
/// owner after stop and after destroy, so the owner can remove it all.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn a_host_workspace_is_shared_with_the_host() {
    let directory =
        env::temp_dir().join(format!("sandbox-driver-host-workspace-{}", process::id()));
    fs::create_dir_all(&directory).expect("directory");
    // The image's user need not own the directory.
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o777)).expect("permissions");
    fs::write(directory.join("seed.txt"), "from the host\n").expect("seed");
    let mut spec = workload();
    spec.host_workspace = Some(directory.to_string_lossy().into_owned());
    spec.working_directory = Some("/workspace".to_owned());
    let catalog = catalog(BTreeMap::from([("host", spec)]));
    let sandbox = catalog
        .builder("host")
        .await
        .expect("builder")
        .create()
        .await
        .expect("create");
    let reference = sandbox.reference();
    let run = |command: &'static str| {
        let sandbox = &sandbox;
        async move {
            let (sink, output) = capture();
            let outcome = sandbox
                .exec(ExecSpec::argv(["sh", "-c", command]), ExecControls {
                    sink: Some(sink),
                    ..ExecControls::default()
                })
                .await
                .expect("exec");
            assert_eq!(outcome.exit_code, Some(0), "{command}");
            let output = output.lock().expect("output").clone();
            String::from_utf8(output).expect("utf-8")
        }
    };
    async {
        assert_eq!(
            run("cat seed.txt && echo from the workload > out.txt && mkdir -p made/by && echo root > made/by/workload.txt").await,
            "from the host\n"
        );

        // A one-shot, as a container action runs, works in the same
        // directory: it reads the workload's file and leaves its own.
        let mut one_shot = OneShotSpec::new(OneShotImage::Image(IMAGE.to_owned()));
        one_shot.entrypoint = Some("sh".to_owned());
        one_shot.args = vec![
            "-c".to_owned(),
            "cat seed.txt out.txt > from-one-shot.txt".to_owned(),
        ];
        let outcome = sandbox
            .containers()
            .expect("containers capability")
            .run(one_shot, ExecControls::default())
            .await
            .expect("one-shot");
        assert_eq!(
            (outcome.termination, outcome.exit_code),
            (Termination::Exited, Some(0))
        );

        // The bind outlives a stop: what the host writes meanwhile is
        // there after start, beside everything written before.
        sandbox.stop().await.expect("stop");
        let owner = |path: &str| {
            let metadata = fs::symlink_metadata(directory.join(path)).expect(path);
            (metadata.uid(), metadata.gid())
        };
        let directory_owner = owner(".");
        for path in ["out.txt", "made", "made/by", "made/by/workload.txt", "from-one-shot.txt"] {
            assert_eq!(owner(path), directory_owner, "{path} after stop");
        }
        fs::write(directory.join("while-stopped.txt"), "while stopped\n").expect("write");
        sandbox.start().await.expect("start");
        assert_eq!(
            run("cat from-one-shot.txt while-stopped.txt && mkdir -p made/again && echo root > made/again/after-start.txt").await,
            "from the host\nfrom the workload\nwhile stopped\n"
        );
    }
    .await;
    catalog.destroy(&reference).await.expect("destroy");
    let written = fs::read_to_string(directory.join("from-one-shot.txt"));
    // Destroy hands back what the workload wrote after start.
    fs::remove_dir_all(&directory).expect("the owner removes everything");
    assert_eq!(
        written.expect("destroy kept the directory"),
        "from the host\nfrom the workload\n"
    );
}

/// Only the caller's labels come back, though the image carries its own,
/// and a stopped sandbox refuses a command instead of reporting it killed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn labels_round_trip_and_a_stopped_sandbox_refuses_exec() {
    let catalog = catalog(BTreeMap::from([("labels", workload())]));
    let sandbox = catalog
        .builder("labels")
        .await
        .expect("builder")
        .label("contract-test", "labels")
        .create()
        .await
        .expect("create");
    let reference = sandbox.reference();
    async {
        let labels = sandbox.status().await.expect("status").labels;
        assert_eq!(
            labels.get("contract-test").map(String::as_str),
            Some("labels")
        );
        assert!(
            !labels.keys().any(|key| key.starts_with("com.docker.dhi.")),
            "image labels are not the caller's: {labels:?}"
        );
        let found = catalog
            .find(LabelFilter::eq("contract-test", "labels"))
            .await
            .expect("find");
        let [summary] = found.sandboxes.as_slice() else {
            panic!("one sandbox: {found:?}");
        };
        assert_eq!(summary.labels, labels, "list and status agree");
        let by_image_label = catalog
            .find(LabelFilter::eq("com.docker.dhi.shell", "busybox"))
            .await
            .expect("find");
        assert!(
            by_image_label
                .sandboxes
                .iter()
                .all(|found| found.reference != reference),
            "a filter does not match the image's labels"
        );

        sandbox.stop().await.expect("stop");
        let refused = sandbox
            .exec(ExecSpec::argv(["true"]), ExecControls::default())
            .await;
        assert!(refused.is_err(), "exec on a stopped sandbox: {refused:?}");
    }
    .await;
    catalog.destroy(&reference).await.expect("destroy");
}

/// The contract has no resume: `start` brings back a container paused out
/// of band by unpausing it, not by restarting it, and execution resumes.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn start_unpauses_a_sandbox_paused_out_of_band() {
    let catalog = catalog(BTreeMap::from([("paused", workload())]));
    let sandbox = catalog
        .builder("paused")
        .await
        .expect("builder")
        .label("contract-test", "paused")
        .create()
        .await
        .expect("create");
    let reference = sandbox.reference();
    let docker = daemon();
    let started_at =
        |inspect: ContainerInspectResponse| inspect.state.and_then(|state| state.started_at);
    async {
        let id = reference.id.as_str();
        let booted = started_at(docker.inspect_container(id, None).await.expect("inspect"));
        docker.pause_container(id).await.expect("pause");
        assert_eq!(
            sandbox.status().await.expect("status").state,
            SandboxState::Paused
        );

        sandbox.start().await.expect("start");
        let inspect = docker.inspect_container(id, None).await.expect("inspect");
        let state = inspect.state.clone().expect("state");
        assert_eq!(state.paused, Some(false));
        assert_eq!(started_at(inspect), booted, "unpaused, not restarted");
        assert_eq!(
            sandbox.status().await.expect("status").state,
            SandboxState::Running
        );
        let (sink, output) = capture();
        let outcome = sandbox
            .exec(ExecSpec::argv(["printf", "resumed"]), ExecControls {
                sink: Some(sink),
                ..ExecControls::default()
            })
            .await
            .expect("exec after start");
        assert_eq!(
            (outcome.termination, outcome.exit_code),
            (Termination::Exited, Some(0))
        );
        assert_eq!(output.lock().expect("output").as_slice(), b"resumed");
    }
    .await;
    catalog.destroy(&reference).await.expect("destroy");
}

/// Unsupported requests fail before anything is created.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn unsupported_requests_are_refused_before_admission() {
    let mut timed = workload();
    timed.timers.auto_stop_ms = Some(60_000);
    let catalog = catalog(BTreeMap::from([("timed", timed)]));
    let error = catalog
        .builder("timed")
        .await
        .expect("builder")
        .label("contract-test", "refused")
        .create()
        .await
        .err();
    assert!(
        matches!(&error, Some(Error::Unsupported { capability }) if capability == "timers.auto_stop_ms"),
        "{error:?}"
    );
    let found = catalog
        .find(LabelFilter::eq("contract-test", "refused"))
        .await
        .expect("find");
    assert!(found.sandboxes.is_empty());
}

/// A primary removed behind the provider's back leaves its services and
/// network. Destroy by ref reconciles them by the owner label instead of
/// reporting an already-absent sandbox as clean.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn destroy_reconciles_services_of_a_vanished_primary() {
    let mut spec = workload();
    spec.services
        .insert("cache".to_owned(), ServiceSpec::new(SERVICE_IMAGE));
    let catalog = catalog(BTreeMap::from([("orphans", spec)]));
    let sandbox = catalog
        .builder("orphans")
        .await
        .expect("builder")
        .create()
        .await
        .expect("create");
    let reference = sandbox.reference();
    let docker = daemon();
    let owned = || async {
        let filter = HashMap::from([("label".to_owned(), vec![format!(
            "sh.sandbox-driver.sandbox={}",
            reference.id.as_str()
        )])]);
        let containers = docker
            .list_containers(Some(ListContainersOptions {
                all: true,
                filters: filter.clone(),
                ..Default::default()
            }))
            .await
            .expect("list containers");
        let networks = docker
            .list_networks(Some(ListNetworksOptions { filters: filter }))
            .await
            .expect("list networks");
        (containers.len(), networks.len())
    };
    assert_eq!(owned().await, (1, 1), "one service on one network");
    docker
        .remove_container(
            reference.id.as_str(),
            Some(RemoveContainerOptions {
                force: true,
                v: true,
                ..Default::default()
            }),
        )
        .await
        .expect("remove primary directly");
    catalog
        .destroy(&reference)
        .await
        .expect("destroy reconciles");
    assert_eq!(owned().await, (0, 0), "services and network removed");
}

/// Containers, of any kind, that carry `label`.
async fn labeled(docker: &Docker, label: &str) -> Vec<String> {
    docker
        .list_containers(Some(ListContainersOptions::<String> {
            all: true,
            filters: HashMap::from([("label".to_owned(), vec![label.to_owned()])]),
            ..Default::default()
        }))
        .await
        .expect("list")
        .into_iter()
        .filter_map(|container| container.id)
        .collect()
}

/// A worker killed mid-create or mid-stop leaves nothing that blocks
/// another client: a separate catalog finds the allocation by its label,
/// stops it, and destroys it, and no lock container is left behind.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn another_client_cleans_up_after_an_interrupted_create_and_stop() {
    let docker = daemon();
    let label = format!("interrupted-{}", process::id());
    // The service never becomes ready, so creation is still running when
    // its worker is killed.
    let mut spec = workload();
    let mut never_ready = ServiceSpec::new(SERVICE_IMAGE);
    never_ready.ready = Some(ReadinessCheck {
        command:     vec!["false".to_owned()],
        interval_ms: NonZeroU64::new(250).expect("interval"),
        timeout_ms:  NonZeroU64::new(1_000).expect("timeout"),
        deadline_ms: NonZeroU64::new(120_000).expect("deadline"),
        retries:     NonZeroU32::new(1_000).expect("retries"),
    });
    spec.services.insert("never".to_owned(), never_ready);
    let worker = catalog(BTreeMap::from([("slow", spec), ("default", workload())]));
    let creating = tokio::spawn({
        let worker = worker.clone();
        let label = label.clone();
        async move {
            worker
                .builder("slow")
                .await
                .expect("builder")
                .label("interrupted", &label)
                .create()
                .await
        }
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    while labeled(&docker, &format!("interrupted={label}"))
        .await
        .is_empty()
    {
        assert!(Instant::now() < deadline, "the primary never appeared");
        time::sleep(Duration::from_millis(50)).await;
    }
    // Let creation reach its readiness wait, then kill it.
    time::sleep(Duration::from_secs(2)).await;
    creating.abort();
    assert!(creating.await.is_err_and(|error| error.is_cancelled()));

    let stopping = worker
        .builder("default")
        .await
        .expect("builder")
        .label("interrupted", &label)
        .create()
        .await
        .expect("create");
    let reference = stopping.reference();
    let stop = tokio::spawn(async move { stopping.stop().await });
    time::sleep(Duration::from_millis(300)).await;
    stop.abort();
    let _ = stop.await;

    let cleaner = catalog(BTreeMap::from([("default", workload())]));
    let found = cleaner
        .find(LabelFilter::eq("interrupted", label.as_str()))
        .await
        .expect("find");
    assert_eq!(found.sandboxes.len(), 2, "{found:?}");
    let interrupted_stop = cleaner.attach(&reference).await.expect("attach");
    interrupted_stop
        .stop()
        .await
        .expect("stop after interrupted stop");
    interrupted_stop.start().await.expect("start after stop");
    for summary in &found.sandboxes {
        cleaner
            .destroy(&summary.reference)
            .await
            .expect("destroy after interruption");
        let id = summary.reference.id.as_str();
        let owned = format!("sh.sandbox-driver.sandbox={id}");
        assert!(labeled(&docker, &owned).await.is_empty(), "services left");
        let claims = format!("sh.sandbox-driver.fence={id}");
        assert!(labeled(&docker, &claims).await.is_empty(), "lock container");
    }
    assert!(
        labeled(&docker, &format!("interrupted={label}"))
            .await
            .is_empty()
    );
    worker.shutdown().await.expect("shutdown");
    cleaner.shutdown().await.expect("shutdown");
}

/// One-shots admitted just before, during and after a stop end with it,
/// though no lock keeps them from racing its sweep: each one-shot run
/// returns within seconds of the stop, not when its command would end.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn one_shots_admitted_around_a_stop_end_with_it() {
    let catalog = catalog(BTreeMap::from([("default", workload())]));
    let sandbox = catalog
        .builder("default")
        .await
        .expect("builder")
        .create()
        .await
        .expect("create");
    let reference = sandbox.reference();
    let containers = sandbox.containers().expect("containers capability");
    let runs = join_all((0..40_u32).map(|index| async move {
        time::sleep(Duration::from_millis(25) * index).await;
        let mut one_shot = OneShotSpec::new(OneShotImage::Image(IMAGE.to_owned()));
        one_shot.entrypoint = Some("sleep".to_owned());
        one_shot.args = vec!["120".to_owned()];
        let result = containers.run(one_shot, ExecControls::default()).await;
        (Instant::now(), result)
    }));
    let stop = async {
        time::sleep(Duration::from_millis(500)).await;
        sandbox.stop().await.expect("stop");
        Instant::now()
    };
    let (runs, stopped) = tokio::join!(runs, stop);
    let admitted = runs.iter().filter(|(_, result)| result.is_ok()).count();
    for (ended, result) in &runs {
        assert!(
            ended.saturating_duration_since(stopped) < Duration::from_secs(15),
            "a one-shot outlived the stop: {result:?}"
        );
    }
    let one_shots = format!("sh.sandbox-driver.one-shot={}", reference.id.as_str());
    assert!(labeled(&daemon(), &one_shots).await.is_empty());
    catalog.destroy(&reference).await.expect("destroy");
    assert!(admitted > 0, "no one-shot was admitted before the stop");
}
