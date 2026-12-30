//! One activated Daytona provider entry.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Display;
use std::sync::Arc;

use async_trait::async_trait;
use daytona_sdk::{DaytonaConfig, SandboxListItem};
use futures_util::{FutureExt, TryStreamExt};
use sandbox_driver::legacy::{
    EventEmitter, HealthStatus, Isolation, SandboxId, SandboxProvider as _,
    SandboxState as LegacyState,
};
use sandbox_driver::{
    AccessScope, Activation, CapabilitySet, ContainerField, Descriptor, Durability, Error, Health,
    LabelFilter, Locality, MutationOutcome, Namespace, NamespaceId, NamespaceScope, NetworkMode,
    PortSupport, Provider, ProviderName, ProviderSchemas, RemainingResource, ResourceCapability,
    Sandbox, SandboxRef, SandboxSummary, SourceKind, TimerCapability, WorkloadAdmission, legacy,
};
use serde::Deserialize;
use tokio::time;
use tokio_util::sync::CancellationToken;

use super::error::{classify, from_sdk, refused};
use super::handle::{Workload, contract_state, public_labels};
use super::spec::{self, DEFAULT_RUNNER_IMAGE};
use super::{DaytonaFactory, runner};
use crate::labels::MANAGED_LABEL;
use crate::provider::{CurrentApiKey, Provision};
use crate::sdk::{find_sandbox, map_state};
use crate::{
    DaytonaProvider, DaytonaSandbox, FAILED_CREATE_CLEANUP_BUDGET, LIST_PAGE_SIZE, cleanup,
};

const API_KEY: &str = "DAYTONA_API_KEY";
const JWT_TOKEN: &str = "DAYTONA_JWT_TOKEN";
const READING_ORGANIZATION: &str = "reading the API key's organization";

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EntryConfig {
    api_url:      Option<String>,
    organization: Option<String>,
    target:       Option<String>,
    runner_image: Option<String>,
}

pub(super) struct DaytonaRuntime {
    entry:        ProviderName,
    provider:     DaytonaProvider,
    descriptor:   Descriptor,
    runner_image: String,
    target:       Option<String>,
    closed:       CancellationToken,
}

impl DaytonaRuntime {
    /// Connects with exactly the entry's config and resolved secrets and
    /// establishes the namespace. No sandbox is touched.
    pub(super) async fn activate(activation: Activation) -> Result<Self, Error> {
        let Activation {
            name,
            entry,
            schemas,
            environment: _,
            secrets,
        } = activation;
        let config = EntryConfig::deserialize(serde_json::Value::Object(
            entry.config.into_iter().collect(),
        ))
        .map_err(|error| Error::InvalidConfig {
            entry:   name.clone(),
            path:    "config".to_owned(),
            message: error.to_string(),
        })?;
        let api_key = secrets.values().get(API_KEY).cloned();
        let jwt_token = secrets.values().get(JWT_TOKEN).cloned();
        if api_key.is_none() && jwt_token.is_none() {
            return Err(Error::MissingSecret {
                entry: name,
                name:  API_KEY.to_owned(),
            });
        }
        if api_key.is_none() && config.organization.is_none() {
            return Err(Error::InvalidConfig {
                entry:   name,
                path:    "organization".to_owned(),
                message: "a JWT credential needs an explicit organization".to_owned(),
            });
        }
        let sdk_config = DaytonaConfig {
            api_key,
            jwt_token,
            organization_id: config.organization.clone(),
            api_url: config.api_url.clone(),
            target: config.target.clone(),
            user_agent: Some(format!("sandbox-driver/{}", env!("CARGO_PKG_VERSION"))),
            ..DaytonaConfig::default()
        };
        let provider = DaytonaProvider::connect_explicit(sdk_config)
            .await
            .map_err(|error| classify("connecting to Daytona", error))?;
        let organization = organization(&provider, config.organization.as_deref()).await?;
        let namespace = NamespaceId::try_new(format!("daytona:{organization}")).map_err(|_| {
            Error::Transport {
                message: "Daytona reported an unusable organization id".to_owned(),
                outcome: MutationOutcome::NotStarted,
            }
        })?;
        Ok(Self {
            entry: name,
            provider,
            descriptor: descriptor(schemas, namespace),
            runner_image: config
                .runner_image
                .unwrap_or_else(|| DEFAULT_RUNNER_IMAGE.to_owned()),
            target: config.target,
            closed: CancellationToken::new(),
        })
    }

    fn ensure_open(&self) -> Result<(), Error> {
        super::ensure_open(&self.closed)
    }

    fn reference(&self, id: SandboxId) -> SandboxRef {
        SandboxRef {
            provider: self.entry.clone(),
            namespace: self.descriptor.namespace.id.clone(),
            id,
        }
    }

    fn workload(&self, handle: Arc<DaytonaSandbox>, env: BTreeMap<String, String>) -> Workload {
        let reference = self.reference(handle_id(&handle));
        Workload::new(reference, handle, env, self.closed.clone())
    }

    /// The sandbox `id` when it exists and sandbox-driver created it.
    async fn contract_sandbox(
        &self,
        id: &SandboxId,
    ) -> Result<Option<daytona_sdk::Sandbox>, Error> {
        let Some(sdk) = find_sandbox(&self.provider.client, id.as_str())
            .await
            .map_err(|error| from_sdk("fetching sandbox", &error))?
        else {
            return Ok(None);
        };
        if map_state(sdk.state) == LegacyState::Deleted {
            return Ok(None);
        }
        // A sandbox this provider does not manage was made by someone else;
        // it exists, so it is not absent.
        if !manages(&sdk.labels) {
            return Err(Error::NotOwned { id: id.to_string() });
        }
        Ok(Some(sdk))
    }

    /// Daytona refuses a duplicate name with a conflict; report the
    /// existing sandbox's id when it can be read.
    async fn name_conflict(&self, name: Option<&str>, error: Error) -> Error {
        let (Some(name), Error::Busy { .. }) = (name, &error) else {
            return error;
        };
        match self.provider.client.get(name).await {
            Ok(existing) if existing.name == name => Error::AlreadyExists {
                name: name.to_owned(),
                id:   existing.id,
            },
            _ => error,
        }
    }
}

/// Whether sandbox-driver created the sandbox with these labels.
fn manages(labels: &HashMap<String, String>) -> bool {
    labels
        .get(MANAGED_LABEL)
        .is_some_and(|value| value == "true")
}

fn handle_id(handle: &DaytonaSandbox) -> SandboxId {
    legacy::Sandbox::id(handle).clone()
}

/// The API key's own organization, which is where its sandboxes live, or
/// the explicit organization of a JWT.
async fn organization(
    provider: &DaytonaProvider,
    configured: Option<&str>,
) -> Result<String, Error> {
    if !provider.uses_api_key() {
        return configured
            .map(str::to_owned)
            .ok_or_else(|| Error::Transport {
                message: "no organization for the JWT credential".to_owned(),
                outcome: MutationOutcome::NotStarted,
            });
    }
    let unavailable = |detail: &dyn Display| Error::Unavailable {
        message: format!("{READING_ORGANIZATION}: {detail}"),
        outcome: MutationOutcome::NotStarted,
    };
    let response = provider
        .current_api_key()
        .await
        .map_err(|error| unavailable(&error))?;
    let status = response.status().as_u16();
    let message = format!("{READING_ORGANIZATION}: HTTP {status}");
    match status {
        200..=299 => {}
        401 => return Err(Error::Unauthenticated { message }),
        403 => return Err(Error::PermissionDenied { message }),
        _ => {
            return Err(Error::Unavailable {
                message,
                outcome: MutationOutcome::NotStarted,
            });
        }
    }
    let key: CurrentApiKey = response.json().await.map_err(|error| unavailable(&error))?;
    key.organization_id
        .filter(|id| !id.is_empty())
        .or_else(|| configured.map(str::to_owned))
        .ok_or_else(|| Error::Transport {
            message: "Daytona did not report the API key's organization; set organization"
                .to_owned(),
            outcome: MutationOutcome::NotStarted,
        })
}

fn descriptor(schemas: ProviderSchemas, namespace: NamespaceId) -> Descriptor {
    debug_assert_eq!(schemas, DaytonaFactory::schemas());
    Descriptor {
        schemas,
        namespace: Namespace {
            id:    namespace,
            scope: NamespaceScope::Remote,
        },
        // The sandboxes this provider creates are Daytona's container class.
        isolation: Isolation::Container,
        durability: Durability::Remote,
        access: AccessScope::Shared,
        sources: BTreeSet::from([
            SourceKind::Image,
            SourceKind::Dockerfile,
            SourceKind::Snapshot,
        ]),
        locality: Locality::default(),
        resources: BTreeSet::from([
            ResourceCapability::Cpu,
            ResourceCapability::Memory,
            ResourceCapability::Disk,
        ]),
        network: BTreeSet::from([
            NetworkMode::AllowAll,
            NetworkMode::Block,
            NetworkMode::CidrAllowList,
            NetworkMode::DomainAllowList,
        ]),
        ports: PortSupport::Any,
        capabilities: CapabilitySet {
            endpoints:         BTreeSet::new(),
            services:          true,
            containers:        true,
            container_fields:  BTreeSet::from([
                ContainerField::Init,
                ContainerField::Privileged,
                ContainerField::CapabilitiesAdd,
                ContainerField::CapabilitiesDrop,
                ContainerField::ShmSizeMb,
            ]),
            image_credentials: false,
            timers:            BTreeSet::from([
                TimerCapability::AutoStop,
                TimerCapability::AutoArchive,
                TimerCapability::AutoDelete,
                TimerCapability::Ttl,
            ]),
        },
    }
}

#[async_trait]
impl Provider for DaytonaRuntime {
    async fn describe(&self) -> Result<Descriptor, Error> {
        self.ensure_open()?;
        Ok(self.descriptor.clone())
    }

    async fn health(&self) -> Result<Health, Error> {
        self.ensure_open()?;
        let health = self
            .provider
            .health()
            .await
            .map_err(|error| classify("checking health", error))?;
        Ok(Health {
            healthy: health.status == HealthStatus::Ok,
            message: health.message,
        })
    }

    #[tracing::instrument(skip_all, fields(provider_entry = %self.entry), err)]
    async fn create(&self, admission: WorkloadAdmission) -> Result<Box<dyn Sandbox>, Error> {
        self.ensure_open()?;
        let WorkloadAdmission { spec, credentials } = admission;
        spec.validate_for(&self.descriptor)?;
        let mut plan = spec::plan(&spec, &self.runner_image)?;
        // The sandbox and the snapshot it is built from share the region.
        plan.legacy.region.clone_from(&self.target);
        let auth = runner::service_auth(&spec.services, &credentials)?;
        let provision = plan.nested.map(|nested| -> Provision {
            Box::new(move |handle| runner::provision(handle, nested, auth).boxed())
        });
        let created = self
            .provider
            .create_with(&plan.legacy, None, &plan.labels, provision)
            .await;
        let handle = match created {
            Ok(handle) => handle,
            Err(error) => {
                let error = classify("creating sandbox", error);
                return Err(self.name_conflict(spec.name.as_deref(), error).await);
            }
        };
        tracing::info!(
            sandbox_id = %handle_id(&handle),
            nested = handle.runs_in_container(),
            "daytona workload created"
        );
        Ok(Box::new(self.workload(handle, spec.env)))
    }

    async fn attach(&self, id: &SandboxId) -> Result<Box<dyn Sandbox>, Error> {
        self.ensure_open()?;
        let sdk = self
            .contract_sandbox(id)
            .await?
            .ok_or_else(|| Error::NotFound {
                resource: "sandbox".to_owned(),
                id:       id.to_string(),
            })?;
        let env = spec::workload_env(&sdk.labels, &sdk.env);
        let handle = DaytonaSandbox::build(
            &self.provider.client,
            self.provider.capabilities(),
            sdk,
            EventEmitter::disabled(DaytonaFactory::kind()),
        )
        .await
        .map_err(|error| classify("attaching sandbox", error))?;
        Ok(Box::new(self.workload(handle, env)))
    }

    async fn list(&self, filter: &LabelFilter) -> Result<Vec<SandboxSummary>, Error> {
        self.ensure_open()?;
        let mut labels: HashMap<String, String> = filter.0.clone().into_iter().collect();
        labels.insert(MANAGED_LABEL.to_owned(), "true".to_owned());
        let items: Vec<SandboxListItem> = self
            .provider
            .client
            .list_all(Some(&labels), Some(LIST_PAGE_SIZE))
            .try_collect()
            .await
            .map_err(|error| from_sdk("listing sandboxes", &error))?;
        items
            .into_iter()
            .filter(|item| manages(&item.labels))
            .map(|item| {
                let id = SandboxId::try_new(&item.id).map_err(|_| Error::Transport {
                    message: "Daytona listed an unusable sandbox id".to_owned(),
                    outcome: MutationOutcome::Unknown,
                })?;
                Ok(SandboxSummary {
                    reference: self.reference(id),
                    name:      (!item.name.is_empty()).then(|| item.name.clone()),
                    state:     contract_state(map_state(item.state)),
                    labels:    public_labels(&item.labels),
                })
            })
            .collect()
    }

    #[tracing::instrument(skip_all, fields(provider_entry = %self.entry, sandbox_id = %id), err)]
    async fn destroy(&self, id: &SandboxId) -> Result<(), Error> {
        self.ensure_open()?;
        // Everything nested lives inside the sandbox, so its confirmed
        // removal is the confirmed removal of every managed resource.
        if self.contract_sandbox(id).await?.is_none() {
            return Ok(());
        }
        let confirmed = time::timeout(
            FAILED_CREATE_CLEANUP_BUDGET,
            cleanup::delete_and_confirm(&self.provider.client, id.as_str()),
        )
        .await;
        let message = match confirmed {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) => {
                let error = classify("destroying sandbox", error);
                // A refused delete was not admitted; the sandbox is intact.
                if refused(&error) {
                    return Err(error);
                }
                error.to_string()
            }
            Err(_) => "removal was not confirmed within the cleanup budget".to_owned(),
        };
        Err(Error::IncompleteCleanup {
            message,
            remaining: vec![RemainingResource {
                kind: "sandbox".to_owned(),
                id:   id.to_string(),
            }],
        })
    }

    async fn shutdown(&self) -> Result<(), Error> {
        // Nothing runs in the background; durable sandboxes stay as they are.
        self.closed.cancel();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::num::NonZeroU16;
    use std::path::Path;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use futures_util::future::BoxFuture;
    use futures_util::{SinkExt as _, StreamExt as _};
    use sandbox_driver::{
        CatalogOptions, Environment, EnvironmentName, ExecControls, ExecSpec, OneShotImage,
        OneShotSpec, OutputSink, OutputStream, ProviderEntry, Registry, SandboxSpec, SandboxState,
        Sandboxes, SecretResolver, Source, StaticEnvironments, TerminalSize, Termination,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex, repeat};
    use tokio::net::TcpStream;
    use tokio::sync::{Notify, watch};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::fake_daytona::{FakeDaytona, Reply};

    struct Secrets(Option<&'static str>);

    #[async_trait]
    impl SecretResolver for Secrets {
        async fn resolve(&self, name: &str) -> Result<Option<String>, Error> {
            Ok((name == API_KEY)
                .then_some(self.0)
                .flatten()
                .map(str::to_owned))
        }
    }

    /// Daytona's description of the configured API key.
    const CURRENT_KEY: &str = r#"{"name":"k","permissions":[],"organizationId":"org-42"}"#;

    /// Daytona's answer naming the fake at `address` as the toolbox proxy.
    fn toolbox_url(address: &impl Display) -> String {
        format!(r#"{{"url":"http://{address}/toolbox"}}"#)
    }

    fn sandbox(id: &str, labels: &serde_json::Value) -> String {
        serde_json::json!({
            "id": id, "organizationId": "org-42", "name": id, "user": "daytona",
            "env": {"CI": "1", "BASH_ENV": ""}, "labels": labels, "public": false,
            "networkBlockAll": false, "target": "us", "cpu": 2.0, "gpu": 0.0,
            "memory": 4.0, "disk": 10.0, "state": "stopped",
            "toolboxProxyUrl": "http://unused",
        })
        .to_string()
    }

    /// Direct workload `sb-1`, started, last changed at `updated_at`.
    fn started(updated_at: &str) -> String {
        direct("started", updated_at)
    }

    /// Direct workload `sb-1` in `state`, last changed at `updated_at`.
    fn direct(state: &str, updated_at: &str) -> String {
        let mut record: serde_json::Value = serde_json::from_str(&sandbox(
            "sb-1",
            &serde_json::json!({
                "sh.sandbox-driver.managed": "true",
                "sh.sandbox-driver.version": "v3",
                "sh.sandbox-driver.working-directory": "/workspace",
            }),
        ))
        .expect("sandbox json");
        record["state"] = state.into();
        record["updatedAt"] = updated_at.into();
        record.to_string()
    }

    fn catalog(fake: &FakeDaytona, key: Option<&'static str>) -> Sandboxes {
        catalog_with(&serde_json::json!({"api_url": fake.url()}), key)
    }

    fn catalog_with(config: &serde_json::Value, key: Option<&'static str>) -> Sandboxes {
        let entry: ProviderEntry = serde_json::from_value(serde_json::json!({
            "plugin": "daytona",
            "config": config,
            "secrets": [API_KEY],
        }))
        .expect("valid entry");
        let registry = Registry::new()
            .builtin(DaytonaFactory::kind(), Arc::new(DaytonaFactory))
            .expect("one registration");
        let environment = Environment {
            provider: ProviderName::try_new("cloud").unwrap(),
            spec:     SandboxSpec::new(Source::Image("buildpack-deps:noble".to_owned())),
        };
        Sandboxes::try_new(
            [(ProviderName::try_new("cloud").unwrap(), entry)],
            Arc::new(StaticEnvironments(BTreeMap::from([(
                EnvironmentName::try_new("cloud").unwrap(),
                environment,
            )]))),
            &registry,
            Arc::new(Secrets(key)),
            CatalogOptions {
                environment: BTreeMap::new(),
                ..CatalogOptions::default()
            },
        )
        .expect("valid catalog")
    }

    fn reference(id: &str) -> SandboxRef {
        SandboxRef {
            provider:  ProviderName::try_new("cloud").unwrap(),
            namespace: NamespaceId::try_new("daytona:org-42").unwrap(),
            id:        SandboxId::try_new(id).unwrap(),
        }
    }

    #[tokio::test]
    async fn the_catalog_reaches_daytona_through_the_entry_and_fences_admission_on_its_state() {
        let ours = sandbox(
            "sb-ours",
            &serde_json::json!({
                "sh.sandbox-driver.managed": "true",
                "sh.sandbox-driver.version": "v3",
                "sh.sandbox-driver.working-directory": "/workspace",
                "sh.sandbox-driver.docker-target": "virtual_machine",
                "job": "1842",
            }),
        );
        let foreign = sandbox("sb-foreign", &serde_json::json!({"job": "1842"}));
        let fake = FakeDaytona::start(move |_| {
            Arc::new(move |method, target| match (method, target) {
                ("GET", target) if target.ends_with("/api-keys/current") => {
                    Reply::Json(200, CURRENT_KEY.to_owned())
                }
                ("GET", target) if target.contains("/sandbox/sb-ours?") => {
                    Reply::Json(200, ours.clone())
                }
                ("GET", target) if target.contains("/sandbox/sb-foreign?") => {
                    Reply::Json(200, foreign.clone())
                }
                _ => Reply::Json(404, r#"{"message":"not found"}"#.to_owned()),
            })
        })
        .await;

        // Without the named secret nothing is contacted.
        let unconfigured = catalog(&fake, None);
        assert!(matches!(
            unconfigured.provider("cloud").unwrap().describe().await,
            Err(Error::MissingSecret { name, .. }) if name == API_KEY
        ));
        assert!(fake.requests().is_empty(), "{:?}", fake.requests());

        let sandboxes = catalog(&fake, Some("test-key"));
        let descriptor = sandboxes
            .provider("cloud")
            .unwrap()
            .describe()
            .await
            .unwrap();
        assert_eq!(descriptor.namespace.id.as_str(), "daytona:org-42");
        assert_eq!(descriptor.access, AccessScope::Shared);

        // A sandbox this provider does not manage exists, so it is not absent.
        assert!(matches!(
            sandboxes.attach(&reference("sb-foreign")).await,
            Err(Error::NotOwned { .. })
        ));
        assert!(matches!(
            sandboxes.attach(&reference("sb-gone")).await,
            Err(Error::NotFound { .. })
        ));

        let attached = sandboxes.attach(&reference("sb-ours")).await.unwrap();
        assert_eq!(
            attached.env(),
            &BTreeMap::from([("CI".to_owned(), "1".to_owned())])
        );
        assert_eq!(attached.working_directory(), Path::new("/workspace"));
        let status = attached.status().await.unwrap();
        assert_eq!(status.state, SandboxState::Stopped);
        assert_eq!(
            status.labels,
            BTreeMap::from([("job".to_owned(), "1842".to_owned())])
        );

        // A stopped sandbox admits nothing, and nothing reaches its toolbox.
        let refused = attached
            .exec(ExecSpec::argv(["true"]), ExecControls::default())
            .await;
        assert!(matches!(refused, Err(Error::Busy { .. })), "{refused:?}");
        // A one-shot takes no input; it is refused, not dropped.
        let one_shot = attached
            .containers()
            .expect("containers")
            .run(
                OneShotSpec::new(OneShotImage::Image("alpine".to_owned())),
                ExecControls {
                    stdin: Some(Box::pin(Cursor::new(b"input".to_vec()))),
                    ..ExecControls::default()
                },
            )
            .await;
        assert!(
            matches!(&one_shot, Err(Error::Unsupported { capability }) if capability == "containers.stdin"),
            "{one_shot:?}"
        );
        assert!(
            fake.requests()
                .iter()
                .all(|request| !request.contains("toolbox")),
            "{:?}",
            fake.requests()
        );
    }

    /// A sandbox version 2 created for a run is found by the run's label,
    /// attached with its stored directory and environment, and destroyed.
    #[tokio::test]
    async fn version_2_sandboxes_stay_reachable() {
        // As version 2 stored a nested workload: no version, and the
        // environment under its own names.
        let old = sandbox(
            "sb-old",
            &serde_json::json!({
                "sh.sandbox-driver.managed": "true",
                "sh.sandbox-driver.working-directory": "/workspace",
                "sh.sandbox-driver.docker-target": "container",
                "petri.run": "run-7",
            }),
        );
        let deleted = Arc::new(AtomicBool::new(false));
        let fake = FakeDaytona::start({
            let deleted = Arc::clone(&deleted);
            move |_| {
                Arc::new(move |method, target| match (method, target) {
                    ("GET", target) if target.ends_with("/api-keys/current") => {
                        Reply::Json(200, CURRENT_KEY.to_owned())
                    }
                    ("GET", target) if target.starts_with("/sandbox?") => {
                        Reply::Json(200, format!(r#"{{"items":[{old}],"nextCursor":null}}"#))
                    }
                    ("GET", target)
                        if target.starts_with("/sandbox/sb-old?")
                            && !deleted.load(Ordering::SeqCst) =>
                    {
                        Reply::Json(200, old.clone())
                    }
                    ("DELETE", target) if target.starts_with("/sandbox/sb-old") => {
                        deleted.store(true, Ordering::SeqCst);
                        Reply::Json(200, old.clone())
                    }
                    _ => Reply::Json(404, r#"{"message":"not found"}"#.to_owned()),
                })
            }
        })
        .await;
        let sandboxes = catalog(&fake, Some("test-key"));
        let cloud = sandboxes.provider("cloud").unwrap();

        let listed = cloud
            .list(&LabelFilter::eq("petri.run", "run-7"))
            .await
            .unwrap();
        assert_eq!(
            listed
                .iter()
                .map(|summary| (&summary.reference, &summary.labels))
                .collect::<Vec<_>>(),
            [(
                &reference("sb-old"),
                &BTreeMap::from([("petri.run".to_owned(), "run-7".to_owned())])
            )]
        );

        let attached = sandboxes.attach(&reference("sb-old")).await.unwrap();
        assert_eq!(attached.working_directory(), Path::new("/workspace"));
        assert_eq!(
            attached.env(),
            &BTreeMap::from([("CI".to_owned(), "1".to_owned())])
        );

        sandboxes.destroy(&reference("sb-old")).await.unwrap();
        assert!(deleted.load(Ordering::SeqCst), "{:?}", fake.requests());
    }

    /// Daytona can stop and restart a sandbox in about a second and then
    /// answer the dead command's output poll with 400. Only a changed
    /// record on a sandbox that is running again, not the 400 itself, may
    /// read as the stop that killed it; otherwise the started command's
    /// fate is unknown.
    #[tokio::test]
    async fn a_command_whose_sandbox_restarted_under_it_was_killed() {
        const ADMITTED: &str = "2026-11-10T19:22:08.169Z";
        const CHANGED: &str = "2026-11-10T19:22:18.690Z";
        // The sandbox as Daytona reports it once the command has failed.
        for (state, updated_at, expected) in [
            ("started", CHANGED, Termination::Killed),
            ("started", ADMITTED, Termination::Lost),
            // A changed record without a confirmed stop blames no stop.
            ("error", CHANGED, Termination::Lost),
        ] {
            let polled = Arc::new(AtomicBool::new(false));
            let fake = FakeDaytona::start({
                let polled = Arc::clone(&polled);
                move |address| {
                    Arc::new(move |method, target| match (method, target) {
                        ("GET", target) if target.ends_with("/api-keys/current") => {
                            Reply::Json(200, CURRENT_KEY.to_owned())
                        }
                        ("GET", target)
                            if target.starts_with("/sandbox/sb-1/toolbox-proxy-url") =>
                        {
                            Reply::Json(200, toolbox_url(&address))
                        }
                        ("GET", target) if target.starts_with("/sandbox/sb-1?") => Reply::Json(
                            200,
                            if polled.load(Ordering::SeqCst) {
                                direct(state, updated_at)
                            } else {
                                started(ADMITTED)
                            },
                        ),
                        ("POST", "/toolbox/sb-1/process/session") => {
                            Reply::Json(201, "{}".to_owned())
                        }
                        ("POST", target) if target.ends_with("/exec") => {
                            Reply::Json(200, r#"{"cmdId":"cmd-1"}"#.to_owned())
                        }
                        ("GET", target) if target.contains("/command/cmd-1") => {
                            polled.store(true, Ordering::SeqCst);
                            Reply::Json(400, r#"{"message":"bad request"}"#.to_owned())
                        }
                        ("DELETE", _) => Reply::Json(200, "{}".to_owned()),
                        _ => Reply::Json(404, "{}".to_owned()),
                    })
                }
            })
            .await;
            let sandbox = catalog(&fake, Some("test-key"))
                .attach(&reference("sb-1"))
                .await
                .expect("attach");
            let result = sandbox
                .exec(ExecSpec::argv(["sleep", "60"]), ExecControls {
                    kill: Some(CancellationToken::new()),
                    ..ExecControls::default()
                })
                .await;
            assert!(
                fake.requests().iter().any(|r| r.contains("/command/cmd-1")),
                "the command was polled: {:?}",
                fake.requests()
            );
            assert!(
                matches!(&result, Ok(outcome) if outcome.termination == expected),
                "{state} at {updated_at}: {result:?}"
            );
        }
    }

    /// A nested command's stdin is read before the command starts. A caller
    /// that keeps the stream open must still be able to end the command.
    #[tokio::test]
    async fn a_nested_command_waiting_on_open_stdin_can_be_killed() {
        let fake = FakeDaytona::start(|address| {
            Arc::new(move |method, target| match (method, target) {
                ("GET", target) if target.ends_with("/api-keys/current") => {
                    Reply::Json(200, CURRENT_KEY.to_owned())
                }
                ("GET", target) if target.starts_with("/sandbox/sb-1/toolbox-proxy-url") => {
                    Reply::Json(200, toolbox_url(&address))
                }
                ("GET", target) if target.starts_with("/sandbox/sb-1?") => {
                    let mut record: serde_json::Value = serde_json::from_str(&sandbox(
                        "sb-1",
                        &serde_json::json!({
                            "sh.sandbox-driver.managed": "true",
                            "sh.sandbox-driver.version": "v3",
                            "sh.sandbox-driver.working-directory": "/workspace",
                            "sh.sandbox-driver.docker-target": "container",
                        }),
                    ))
                    .expect("sandbox json");
                    record["state"] = "started".into();
                    Reply::Json(200, record.to_string())
                }
                _ => Reply::Json(404, "{}".to_owned()),
            })
        })
        .await;
        let sandbox = catalog(&fake, Some("test-key"))
            .attach(&reference("sb-1"))
            .await
            .expect("attach");
        // The writing half stays open, so the stream never ends.
        let (_writer, reader) = duplex(64);
        let kill = CancellationToken::new();
        let exec = sandbox.exec(ExecSpec::argv(["cat"]), ExecControls {
            stdin: Some(Box::pin(reader)),
            kill: Some(kill.clone()),
            ..ExecControls::default()
        });
        tokio::pin!(exec);
        let waiting = time::timeout(Duration::from_millis(200), &mut exec).await;
        assert!(waiting.is_err(), "stdin is still open: {waiting:?}");
        kill.cancel();
        let result = time::timeout(Duration::from_secs(10), exec)
            .await
            .expect("the kill ends the wait for stdin");
        assert!(
            matches!(&result, Ok(outcome) if outcome.termination == Termination::Killed),
            "{result:?}"
        );
        assert!(
            fake.requests()
                .iter()
                .all(|request| !request.contains("toolbox/")),
            "nothing was started: {:?}",
            fake.requests()
        );
    }

    /// An entry's `target` is the region its sandboxes run in, so the
    /// snapshot an image builds into is built there too, under a name of
    /// its own: an entry in another region never reuses it.
    #[tokio::test]
    async fn an_image_snapshot_is_built_in_the_entrys_region() {
        let fake = FakeDaytona::start(|_| {
            Arc::new(|method, target| match (method, target) {
                ("GET", target) if target.ends_with("/api-keys/current") => {
                    Reply::Json(200, CURRENT_KEY.to_owned())
                }
                ("GET", target) if target.starts_with("/snapshots?") => Reply::Json(
                    200,
                    r#"{"items":[],"total":0,"page":1,"totalPages":1}"#.to_owned(),
                ),
                // Building the snapshot fails, which ends the create there.
                _ => Reply::Json(500, r#"{"message":"unavailable"}"#.to_owned()),
            })
        })
        .await;
        for region in ["us", "eu"] {
            let sandboxes = catalog_with(
                &serde_json::json!({"api_url": fake.url(), "target": region}),
                Some("test-key"),
            );
            let created = sandboxes.builder("cloud").await.unwrap().create().await;
            assert!(created.is_err(), "the fake builds no snapshot");
        }
        let built: Vec<serde_json::Value> = fake
            .bodies("POST /snapshots")
            .iter()
            .map(|body| serde_json::from_str(body).expect("snapshot request"))
            .collect();
        assert_eq!(built.len(), 2, "{built:?}");
        assert_eq!(built[0]["regionId"], "us");
        assert_eq!(built[1]["regionId"], "eu");
        assert_ne!(built[0]["name"], built[1]["name"]);
    }

    /// Daytona sometimes fails the download of a file that exists while
    /// something appends to it. A read repeats the download and returns
    /// the whole file; a download that keeps failing is still reported.
    #[tokio::test]
    async fn a_file_that_is_still_being_written_reads_whole() {
        const CONTENT: &str = "tick\ntick\ntick\n";
        for (failures, expected) in [(2, Some(CONTENT)), (usize::MAX, None)] {
            let counted = Arc::new(AtomicUsize::new(0));
            let fake = FakeDaytona::start(move |address| {
                Arc::new(move |method, target| match (method, target) {
                    ("GET", target) if target.ends_with("/api-keys/current") => {
                        Reply::Json(200, CURRENT_KEY.to_owned())
                    }
                    ("GET", target) if target.starts_with("/sandbox/sb-1/toolbox-proxy-url") => {
                        Reply::Json(200, toolbox_url(&address))
                    }
                    ("GET", target) if target.starts_with("/sandbox/sb-1?") => {
                        Reply::Json(200, started("2026-11-10T19:22:08.169Z"))
                    }
                    ("GET", target) if target.contains("/files/info") => Reply::Json(
                        200,
                        serde_json::json!({
                            "name": "heartbeat", "isDir": false, "size": 10, "mode": "644",
                            "modTime": "2026-11-10T19:22:08Z",
                            "modifiedAt": "2026-11-10T19:22:08Z", "owner": "daytona",
                            "group": "daytona", "permissions": "-rw-r--r--",
                        })
                        .to_string(),
                    ),
                    ("GET", target) if target.contains("/files/download") => {
                        if counted.fetch_add(1, Ordering::SeqCst) < failures {
                            Reply::Json(500, r#"{"message":"download failed"}"#.to_owned())
                        } else {
                            Reply::Json(200, CONTENT.to_owned())
                        }
                    }
                    _ => Reply::Json(404, r#"{"message":"not found"}"#.to_owned()),
                })
            })
            .await;
            let sandbox = catalog(&fake, Some("test-key"))
                .attach(&reference("sb-1"))
                .await
                .expect("attach");
            let read = async {
                let mut bytes = Vec::new();
                sandbox
                    .files()
                    .get("heartbeat", None)
                    .await?
                    .read_to_end(&mut bytes)
                    .await
                    .expect("buffered bytes");
                Ok::<_, Error>(String::from_utf8(bytes).expect("utf-8"))
            };
            match (read.await, expected) {
                (Ok(content), Some(expected)) => assert_eq!(content, expected),
                (Err(Error::Unavailable { .. }), None) => {}
                (read, _) => panic!("failures {failures}: {read:?}"),
            }
        }
    }

    /// A write longer than the upload limit is refused before anything is
    /// uploaded, having read at most one byte past the limit.
    #[tokio::test]
    async fn an_oversized_write_is_refused_before_upload() {
        let fake = FakeDaytona::start(|address| {
            Arc::new(move |method, target| match (method, target) {
                ("GET", target) if target.ends_with("/api-keys/current") => {
                    Reply::Json(200, CURRENT_KEY.to_owned())
                }
                ("GET", target) if target.starts_with("/sandbox/sb-1/toolbox-proxy-url") => {
                    Reply::Json(200, toolbox_url(&address))
                }
                ("GET", target) if target.starts_with("/sandbox/sb-1?") => {
                    Reply::Json(200, started("2026-11-10T19:22:08.169Z"))
                }
                _ => Reply::Json(200, "{}".to_owned()),
            })
        })
        .await;
        let sandbox = catalog(&fake, Some("test-key"))
            .attach(&reference("sb-1"))
            .await
            .expect("attach");
        let limit = legacy::DEFAULT_BUFFER_BYTES as u64;
        let refused = sandbox
            .files()
            .put("big.bin", Box::pin(repeat(7).take(limit + 1)))
            .await;
        assert!(
            matches!(&refused, Err(Error::Unsupported { capability }) if capability.starts_with("file input")),
            "{refused:?}"
        );
        assert!(
            fake.requests()
                .iter()
                .all(|request| !request.contains("toolbox/")),
            "{:?}",
            fake.requests()
        );
    }

    /// Every chunk a sink received, with its stream.
    type Collected = Arc<StdMutex<Vec<(OutputStream, Vec<u8>)>>>;

    type Serve = Arc<dyn Fn(WebSocketStream<TcpStream>) -> BoxFuture<'static, ()> + Send + Sync>;

    /// A started direct workload whose toolbox serves each terminal with
    /// `serve`.
    async fn terminal_fake(serve: Serve) -> FakeDaytona {
        FakeDaytona::start(move |address| {
            Arc::new(move |method, target| match (method, target) {
                ("GET", target) if target.ends_with("/api-keys/current") => {
                    Reply::Json(200, CURRENT_KEY.to_owned())
                }
                ("GET", target) if target.starts_with("/sandbox/sb-1/toolbox-proxy-url") => {
                    Reply::Json(200, toolbox_url(&address))
                }
                ("GET", target) if target.starts_with("/sandbox/sb-1?") => {
                    Reply::Json(200, started("2026-11-10T19:22:08.169Z"))
                }
                ("GET", target)
                    if target.starts_with("/toolbox/sb-1/process/pty/create-connect") =>
                {
                    Reply::WebSocket(Arc::clone(&serve))
                }
                ("POST", target) if target.ends_with("/resize") => Reply::Json(
                    200,
                    serde_json::json!({
                        "active": true, "cols": 132, "rows": 50, "createdAt": "now",
                        "cwd": "/workspace", "envs": {}, "id": "pty", "lazyStart": false,
                    })
                    .to_string(),
                ),
                ("DELETE", target) if target.starts_with("/toolbox/sb-1/process/pty/") => {
                    Reply::Json(200, "{}".to_owned())
                }
                _ => Reply::Json(404, "{}".to_owned()),
            })
        })
        .await
    }

    /// The next input the terminal receives, as text.
    async fn typed(ws: &mut WebSocketStream<TcpStream>) -> String {
        loop {
            match ws.next().await {
                Some(Ok(Message::Binary(bytes))) => {
                    return String::from_utf8(bytes.to_vec()).expect("text input");
                }
                Some(Ok(_)) => {}
                other => panic!("expected input, got {other:?}"),
            }
        }
    }

    /// What the shell prints once it has read `line`: the startup marker.
    fn marker(line: &str) -> String {
        let nonce = line
            .split("sandbox-driver-ready- ")
            .nth(1)
            .and_then(|rest| rest.split(';').next())
            .expect("the line prints a marker");
        format!("sandbox-driver-ready-{nonce}")
    }

    async fn send(ws: &mut WebSocketStream<TcpStream>, message: Message) {
        ws.send(message).await.expect("terminal frame");
    }

    fn collecting(output: &Collected, first: &Arc<Notify>) -> OutputSink {
        let output = Arc::clone(output);
        let first = Arc::clone(first);
        Arc::new(move |stream, bytes| {
            output.lock().expect("output lock").push((stream, bytes));
            first.notify_one();
            Box::pin(async { Ok(()) })
        })
    }

    #[tokio::test]
    async fn a_command_runs_in_a_terminal_with_its_input_size_and_exit_status() {
        let typed_line = Arc::new(StdMutex::new(String::new()));
        let fake = terminal_fake({
            let typed_line = Arc::clone(&typed_line);
            Arc::new(move |mut ws| {
                let typed_line = Arc::clone(&typed_line);
                Box::pin(async move {
                    send(
                        &mut ws,
                        Message::text(r#"{"type":"control","status":"connected"}"#),
                    )
                    .await;
                    send(&mut ws, Message::binary(b"$ ".to_vec())).await;
                    let line = typed(&mut ws).await;
                    // The terminal echoes the line, and the marker arrives
                    // split across frames.
                    send(&mut ws, Message::binary(line.clone().into_bytes())).await;
                    let marker = marker(&line);
                    let (head, tail) = marker.split_at(10);
                    send(&mut ws, Message::binary(head.as_bytes().to_vec())).await;
                    send(
                        &mut ws,
                        Message::binary(format!("{tail}hello\r\n").into_bytes()),
                    )
                    .await;
                    *typed_line.lock().expect("line lock") = line;
                    let input = typed(&mut ws).await;
                    send(&mut ws, Message::binary(format!("<{input}>").into_bytes())).await;
                    send(
                        &mut ws,
                        Message::text(r#"{"type":"control","status":"exited","exitCode":3}"#),
                    )
                    .await;
                    let _ = ws.close(None).await;
                })
            })
        })
        .await;
        let sandbox = catalog(&fake, Some("test-key"))
            .attach(&reference("sb-1"))
            .await
            .expect("attach");
        let size = |rows, columns| TerminalSize {
            rows:    NonZeroU16::new(rows).unwrap(),
            columns: NonZeroU16::new(columns).unwrap(),
        };
        let (resize, resized) = watch::channel(size(40, 100));
        let (mut input, stdin) = duplex(64);
        let output = Arc::new(StdMutex::new(Vec::new()));
        let first = Arc::new(Notify::new());
        let sink = collecting(&output, &first);
        let mut spec = ExecSpec::argv(["make", "test"]);
        spec.tty = true;
        spec.working_directory = Some("sub".to_owned());
        spec.env.insert("TOKEN".to_owned(), "s3cret".to_owned());
        let exec = tokio::spawn(async move {
            sandbox
                .exec(spec, ExecControls {
                    stdin: Some(Box::pin(stdin)),
                    sink: Some(sink),
                    resize: Some(resized),
                    ..ExecControls::default()
                })
                .await
                .map(|outcome| (outcome, output))
        });
        first.notified().await;
        resize.send(size(50, 132)).expect("resize");
        input.write_all(b"typed").await.expect("input");
        let (outcome, output) = time::timeout(Duration::from_secs(10), exec)
            .await
            .expect("the command ends")
            .expect("task")
            .expect("exec");

        assert_eq!(outcome.termination, Termination::Exited);
        assert_eq!(outcome.exit_code, Some(3));
        let output = output.lock().expect("output lock").clone();
        assert!(
            output
                .iter()
                .all(|(stream, _)| *stream == OutputStream::Terminal),
            "{output:?}"
        );
        let text: Vec<u8> = output.into_iter().flat_map(|(_, bytes)| bytes).collect();
        // Neither the prompt nor the echoed line reaches the caller.
        assert_eq!(String::from_utf8_lossy(&text), "hello\r\n<typed>");
        let line = typed_line.lock().expect("line lock").clone();
        assert!(
            !line.contains("s3cret"),
            "the echoed line holds no value: {line}"
        );
        assert!(
            line.ends_with("'TOKEN='\"$SANDBOX_DRIVER_ENV_0\" 'make' 'test'\n"),
            "{line}"
        );
        let requests = fake.requests();
        assert!(
            requests
                .iter()
                .any(|request| request.contains("create-connect")
                    && request.contains("cols=100&rows=40&cwd=%2Fworkspace%2Fsub")),
            "{requests:?}"
        );
        assert!(
            requests
                .iter()
                .any(|request| request.starts_with("POST") && request.ends_with("/resize")),
            "{requests:?}"
        );
        assert!(
            requests
                .iter()
                .all(|request| !request.starts_with("DELETE")),
            "a command that exited is not killed: {requests:?}"
        );
    }

    #[tokio::test]
    async fn a_killed_terminal_command_is_killed_in_the_sandbox() {
        let fake = terminal_fake(Arc::new(|mut ws| {
            Box::pin(async move {
                send(
                    &mut ws,
                    Message::text(r#"{"type":"control","status":"connected"}"#),
                )
                .await;
                let line = typed(&mut ws).await;
                send(
                    &mut ws,
                    Message::binary(format!("{}ready", marker(&line)).into_bytes()),
                )
                .await;
                while let Some(Ok(_)) = ws.next().await {}
            })
        }))
        .await;
        let sandbox = catalog(&fake, Some("test-key"))
            .attach(&reference("sb-1"))
            .await
            .expect("attach");
        let output = Arc::new(StdMutex::new(Vec::new()));
        let first = Arc::new(Notify::new());
        let kill = CancellationToken::new();
        let mut spec = ExecSpec::argv(["sleep", "600"]);
        spec.tty = true;
        let exec = sandbox.exec(spec, ExecControls {
            sink: Some(collecting(&output, &first)),
            kill: Some(kill.clone()),
            ..ExecControls::default()
        });
        tokio::pin!(exec);
        tokio::select! {
            () = first.notified() => {}
            result = &mut exec => panic!("ended before it was killed: {result:?}"),
        }
        kill.cancel();
        let outcome = time::timeout(Duration::from_secs(10), exec)
            .await
            .expect("the kill ends the command")
            .expect("exec");
        assert_eq!(outcome.termination, Termination::Killed);
        fake.saw("DELETE /toolbox/sb-1/process/pty/sandbox-driver-")
            .await;
    }
}
