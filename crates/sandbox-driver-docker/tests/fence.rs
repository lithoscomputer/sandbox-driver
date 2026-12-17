//! Real daemon tests of the stop fence across clients, and of cleanup by one
//! client after another was interrupted. Run explicitly with
//! `cargo test -p sandbox-driver-docker --test fence -- --ignored`.

use std::collections::HashMap;
use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bollard::Docker;
use bollard::container::ListContainersOptions;
use sandbox_driver::{
    Error, ExecControls, ExecSpec, OneShotSpec, SandboxProvider, SandboxSource, SandboxSpec,
};
use sandbox_driver_docker::DockerProvider;
use sandbox_driver_protocol::PluginProvider;
use tokio::process::Command;
use tokio::time::{sleep, timeout};

const IMAGE: &str = "ghcr.io/fabro-sh/dhi-alpine-base:3.23-dev-2026-06-17";

/// Docker refuses an exec in a container that is not running.
#[track_caller]
fn assert_not_running<T>(result: sandbox_driver::Result<T>) {
    assert!(
        matches!(&result, Err(Error::Provider(error)) if error.code.as_deref() == Some("409")),
        "expected Docker to refuse the exec, got {:?}",
        result.err()
    );
}

async fn labeled(docker: &Docker, label: &str, id: &str) -> Vec<String> {
    docker
        .list_containers(Some(ListContainersOptions {
            all: true,
            filters: HashMap::from([("label".to_owned(), vec![format!("{label}={id}")])]),
            ..Default::default()
        }))
        .await
        .expect("list test resources")
        .into_iter()
        .filter_map(|c| c.id)
        .collect()
}

async fn wait_for_label(docker: &Docker, label: &str, id: &str) {
    timeout(Duration::from_secs(10), async {
        while labeled(docker, label, id).await.is_empty() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("operation reached admission");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn stop_fences_other_clients_exec_and_one_shots() {
    let provider = DockerProvider::connect().await.expect("Docker is required");
    let other = DockerProvider::connect().await.expect("second provider");
    verify_stop_fences_clients(&provider, &other, "embedded").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn separate_driver_processes_fence_exec_one_shots_and_restart() {
    let provider = PluginProvider::spawn(Command::new(env!("CARGO_BIN_EXE_sandbox-driver-docker")))
        .await
        .expect("first Docker driver process");
    let other = PluginProvider::spawn(Command::new(env!("CARGO_BIN_EXE_sandbox-driver-docker")))
        .await
        .expect("second Docker driver process");
    verify_stop_fences_clients(&provider, &other, "spawned").await;
    provider.shutdown().await.expect("first driver shuts down");
    other.shutdown().await.expect("second driver shuts down");
}

async fn verify_stop_fences_clients(
    provider: &dyn SandboxProvider,
    other: &dyn SandboxProvider,
    scenario: &str,
) {
    let docker = Docker::connect_with_local_defaults().expect("Docker client");
    let mut spec = SandboxSpec::new(SandboxSource::Image {
        reference: IMAGE.to_owned(),
    })
    .name(format!("fence-services-{scenario}-{}", process::id()));
    spec.provider_config = serde_json::json!({"sidecars": [{
        "name": "service", "image": IMAGE, "entrypoint": ["sleep", "600"]
    }]});
    let sandbox = provider.create(&spec, None).await.expect("create");
    let peer = other
        .attach(sandbox.id(), None)
        .await
        .expect("independent attach");
    let exec_owner = Arc::clone(&sandbox);
    let command = tokio::spawn(async move {
        exec_owner.exec().run(&ExecSpec::new("sh").args([
            "-c", "echo ready > exec-ready; while :; do echo old >> exec-ticks; sleep 0.1; done",
        ]).timeout(Duration::from_secs(30))).await
    });
    let one_shot_owner = Arc::clone(&sandbox);
    let one_shot = tokio::spawn(async move {
        one_shot_owner
            .one_shot()
            .expect("one-shot")
            .run(
                &OneShotSpec::registry(IMAGE)
                    .args([
                        "sh",
                        "-c",
                        "while :; do echo old >> one-shot-ticks; sleep 0.1; done",
                    ])
                    .timeout(Duration::from_secs(30)),
                ExecControls::buffered(),
            )
            .await
    });
    let result = async {
        wait_for_label(&docker, "sh.sandbox-driver.one-shot", sandbox.id().as_str()).await;
        // Ensure the ordinary exec is admitted before stop; otherwise its
        // refusal would not prove the stop killed already-running execution.
        timeout(Duration::from_secs(10), async {
            loop {
                let ready = sandbox.exec().run(&ExecSpec::new("test").args(["-f", "exec-ready"])).await;
                if ready.is_ok_and(|result| result.success()) { break; }
                sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("exec began");
        let stopper = Arc::clone(&peer);
        let stopping = tokio::spawn(async move { stopper.stop().await });
        sleep(Duration::from_millis(200)).await;
        // An exec started during the drain either ends with the container
        // run or is refused once the run is over.
        let draining_owner = Arc::clone(&sandbox);
        let during_drain = tokio::spawn(async move {
            draining_owner.exec().run(&ExecSpec::new("sleep").args(["600"])).await
        });
        stopping.await.expect("stop task")?;
        match timeout(Duration::from_secs(10), during_drain).await.expect("drain ended the exec").expect("exec task") {
            Ok(result) => assert!(!result.success(), "an exec outlived the stop: {result:?}"),
            refused => assert_not_running(refused),
        }
        assert_not_running(sandbox.exec().run(&ExecSpec::new("true")).await);
        assert!(labeled(&docker, "sh.sandbox-driver.one-shot", sandbox.id().as_str()).await.is_empty());
        let _ = timeout(Duration::from_secs(10), command).await.expect("old exec ended").expect("exec task");
        let _ = timeout(Duration::from_secs(10), one_shot).await.expect("old one-shot ended").expect("one-shot task");
        let network = format!("{}-net", spec.name.as_deref().expect("named sandbox"));
        for service in labeled(&docker, "sh.sandbox-driver.network", &network).await {
            let inspect = docker.inspect_container(&service, None).await.expect("service inspect");
            assert_eq!(inspect.state.and_then(|state| state.running), Some(false));
        }
        peer.start().await?;
        let unchanged = peer.exec().run(&ExecSpec::new("sh").args([
            "-c", "before=$(wc -l < exec-ticks); sleep 1; test \"$before\" = \"$(wc -l < exec-ticks)\"",
        ])).await?;
        assert!(unchanged.success(), "old generation continued after restart");
        Ok::<_, Error>(())
    }.await;
    let cleanup = sandbox.delete().await;
    result.expect("fence behavior");
    cleanup.expect("cleanup sandbox");
}

/// Execs on one sandbox do not queue behind each other. 512 at once is
/// about five times what the old per-exec claim admitted within its
/// five-second wait.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn many_execs_started_at_once_on_one_sandbox_all_succeed() {
    let provider = DockerProvider::connect().await.expect("Docker is required");
    let spec = SandboxSpec::new(SandboxSource::Image {
        reference: IMAGE.to_owned(),
    })
    .name(format!("fence-burst-{}", process::id()));
    let sandbox = provider.create(&spec, None).await.expect("create");
    let execs: Vec<_> = (0..512)
        .map(|_| {
            let sandbox = Arc::clone(&sandbox);
            tokio::spawn(async move { sandbox.exec().run(&ExecSpec::new("true")).await })
        })
        .collect();
    let mut failures = Vec::new();
    for exec in execs {
        match exec.await.expect("exec task") {
            Ok(result) if result.success() => {}
            Ok(result) => failures.push(format!("{:?} {:?}", result.termination, result.exit_code)),
            Err(error) => failures.push(error.to_string()),
        }
    }
    let cleanup = sandbox.delete().await;
    assert!(
        failures.is_empty(),
        "{} of 512 execs failed, first: {:?}",
        failures.len(),
        failures.first()
    );
    cleanup.expect("cleanup");
}

/// Dropping a caller at any point while its exec starts leaves nothing that
/// blocks later work on the sandbox, from this client or a fresh one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn an_exec_dropped_while_starting_leaves_the_sandbox_usable() {
    let provider = DockerProvider::connect().await.expect("Docker is required");
    let spec = SandboxSpec::new(SandboxSource::Image {
        reference: IMAGE.to_owned(),
    })
    .name(format!("fence-dropped-{}", process::id()));
    let sandbox = provider.create(&spec, None).await.expect("create");
    // Starting an exec takes tens of milliseconds, so 2ms steps drop a
    // caller at every stage of the start.
    for millis in (0..=100).step_by(2) {
        let exec = sandbox.exec();
        let spec = ExecSpec::new("sleep").args(["30"]);
        let _ = timeout(Duration::from_millis(millis), exec.run(&spec)).await;
    }
    let fresh = DockerProvider::connect().await.expect("fresh provider");
    let result = async {
        let peer = fresh.attach(sandbox.id(), None).await?;
        let exec = sandbox.exec().run(&ExecSpec::new("true")).await?;
        let peer_exec = peer.exec().run(&ExecSpec::new("true")).await?;
        assert!(exec.success() && peer_exec.success());
        sandbox.stop().await?;
        fresh.delete(sandbox.id(), None).await
    }
    .await;
    if result.is_err() {
        let _ = sandbox.delete().await;
    }
    result.expect("exec, stop and delete after dropped exec starts");
}

/// A worker killed mid-create or mid-stop leaves nothing that blocks
/// another client: a fresh provider stops, restarts, and deletes what it
/// left, and no lock container remains.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn another_client_cleans_up_after_an_interrupted_create_and_stop() {
    let docker = Docker::connect_with_local_defaults().expect("Docker client");
    let worker = Arc::new(DockerProvider::connect().await.expect("Docker is required"));
    let name = format!("fence-interrupted-{}", process::id());
    // The service never becomes ready, so creation is still running when
    // its worker is killed.
    let mut spec = SandboxSpec::new(SandboxSource::Image {
        reference: IMAGE.to_owned(),
    })
    .name(&name);
    spec.provider_config = serde_json::json!({"sidecars": [{
        "name": "service", "image": IMAGE, "entrypoint": ["sleep", "600"],
        "health": {"cmd": "false", "interval_ms": 100, "retries": 1000}
    }]});
    let creator = Arc::clone(&worker);
    let creating = tokio::spawn(async move { creator.create(&spec, None).await });
    timeout(Duration::from_secs(60), async {
        while docker.inspect_container(&name, None).await.is_err() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("primary became visible");
    // Let creation reach its readiness wait, then kill it.
    sleep(Duration::from_secs(2)).await;
    creating.abort();
    assert!(creating.await.is_err_and(|error| error.is_cancelled()));

    let stopped_name = format!("fence-interrupted-stop-{}", process::id());
    let stopping = worker
        .create(
            &SandboxSpec::new(SandboxSource::Image {
                reference: IMAGE.to_owned(),
            })
            .name(&stopped_name),
            None,
        )
        .await
        .expect("create");
    let stop = tokio::spawn(async move { stopping.stop().await });
    sleep(Duration::from_millis(300)).await;
    stop.abort();
    let _ = stop.await;

    let cleaner = DockerProvider::connect().await.expect("fresh provider");
    let interrupted_stop = cleaner
        .attach(
            &sandbox_driver::SandboxId::try_new(stopped_name.clone()).expect("name"),
            None,
        )
        .await
        .expect("attach");
    interrupted_stop
        .stop()
        .await
        .expect("stop after interrupted stop");
    interrupted_stop.start().await.expect("start after stop");
    for name in [name, stopped_name] {
        let id = docker
            .inspect_container(&name, None)
            .await
            .expect("inspect")
            .id
            .expect("id");
        cleaner
            .delete(
                &sandbox_driver::SandboxId::try_new(name.clone()).expect("name"),
                None,
            )
            .await
            .expect("delete after interruption");
        assert!(docker.inspect_container(&name, None).await.is_err());
        let network = format!("{name}-net");
        assert!(
            labeled(&docker, "sh.sandbox-driver.network", &network)
                .await
                .is_empty()
        );
        assert!(
            labeled(&docker, "sh.sandbox-driver.fence", &id)
                .await
                .is_empty()
        );
        assert!(
            labeled(&docker, "sh.sandbox-driver.fence", &name)
                .await
                .is_empty()
        );
    }
}

/// One-shots admitted just before, during and after a stop end with it,
/// though no lock keeps them from racing its sweep: each one-shot run
/// returns within seconds of the stop, not when its command would end.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Docker daemon"]
async fn one_shots_admitted_around_a_stop_end_with_it() {
    let docker = Docker::connect_with_local_defaults().expect("Docker client");
    let provider = DockerProvider::connect().await.expect("Docker is required");
    let spec = SandboxSpec::new(SandboxSource::Image {
        reference: IMAGE.to_owned(),
    })
    .name(format!("fence-one-shots-{}", process::id()));
    let sandbox = provider.create(&spec, None).await.expect("create");
    let runs: Vec<_> = (0..40_u32)
        .map(|index| {
            let sandbox = Arc::clone(&sandbox);
            tokio::spawn(async move {
                sleep(Duration::from_millis(25) * index).await;
                let result = sandbox
                    .one_shot()
                    .expect("one-shot")
                    .run(
                        &OneShotSpec::registry(IMAGE).args(["sleep", "120"]),
                        ExecControls::buffered(),
                    )
                    .await;
                (Instant::now(), result.is_ok())
            })
        })
        .collect();
    sleep(Duration::from_millis(500)).await;
    sandbox.stop().await.expect("stop");
    let stopped = Instant::now();
    let mut admitted = 0;
    for run in runs {
        let (ended, ok) = run.await.expect("one-shot task");
        assert!(
            ended.saturating_duration_since(stopped) < Duration::from_secs(15),
            "a one-shot outlived the stop"
        );
        admitted += usize::from(ok);
    }
    assert!(
        labeled(&docker, "sh.sandbox-driver.one-shot", sandbox.id().as_str())
            .await
            .is_empty()
    );
    sandbox.delete().await.expect("cleanup");
    assert!(admitted > 0, "no one-shot was admitted before the stop");
}
