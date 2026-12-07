use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU16;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncRead;

use super::workload::{validate_env, validate_name};
use super::{
    Descriptor, Error, ExecControls, ExecOutcome, ExecSpec, PluginTrust, ProviderEntry,
    ProviderName, ProviderSchemas, SandboxRef, SandboxSpec, SandboxState, Status,
};
use crate::redact::EnvKeys;
use crate::{ProviderKind, SandboxId};

/// Streaming bytes with bounded buffering owned by the provider/adapter.
/// Read errors are transfer failures, never a successful truncated file.
pub type ByteStream = Pin<Box<dyn AsyncRead + Send>>;

/// Explicit application credential store. `None` is absence; failures retain
/// their error classification and must not be mistaken for missing secrets.
#[async_trait]
pub trait SecretResolver: Send + Sync {
    async fn resolve(&self, name: &str) -> Result<Option<String>, Error>;
}

/// Runtime-only secrets, deliberately neither serializable nor printable.
#[derive(Clone, Default)]
pub struct SecretValues(BTreeMap<String, String>);

impl SecretValues {
    pub fn new(values: BTreeMap<String, String>) -> Self {
        Self(values)
    }
    pub fn values(&self) -> &BTreeMap<String, String> {
        &self.0
    }
}

impl fmt::Debug for SecretValues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValues(<redacted>)")
    }
}

/// Only these inputs may reach credential-free metadata discovery. Runtime
/// config, arguments, environment and secrets are intentionally absent.
/// `entry` only names the selected entry in errors.
#[derive(Clone, Debug)]
pub struct PluginLocation {
    pub entry: ProviderName,
    pub kind:  ProviderKind,
    pub path:  Option<String>,
    pub trust: Option<PluginTrust>,
}

/// Frozen selected-entry inputs. Built-ins must not read ambient settings;
/// plugin launchers must clear their environment and use exactly `environment`
/// plus `secrets`. Conflicts are rejected before activation.
#[derive(Clone)]
pub struct Activation {
    pub name:        ProviderName,
    pub entry:       ProviderEntry,
    pub schemas:     ProviderSchemas,
    pub environment: BTreeMap<String, String>,
    pub secrets:     SecretValues,
}

impl fmt::Debug for Activation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            name,
            entry,
            schemas,
            environment,
            secrets,
        } = self;
        f.debug_struct("Activation")
            .field("name", name)
            .field("entry", entry)
            .field("schemas", schemas)
            .field("environment_keys", &EnvKeys(environment))
            .field("secrets", secrets)
            .finish()
    }
}

/// Adapter boundary shared by built-in registrations and the plugin loader.
/// Discovery verifies trust before executing code and caches by binary digest.
/// It must be bounded, backend-free, and credential-free. Activation
/// initializes exactly once and never replays a mutation after transport loss.
#[async_trait]
pub trait ProviderFactory: Send + Sync {
    async fn discover(&self, location: &PluginLocation) -> Result<ProviderSchemas, Error>;
    async fn activate(&self, activation: Activation) -> Result<Arc<dyn Provider>, Error>;
}

/// Fully resolved workload inputs. Secret values are separate from the saved
/// spec. Providers retain the admitted spec for start; they never reread an
/// environment template. Providers still validate backend-specific options.
#[derive(Clone, Debug)]
pub struct WorkloadAdmission {
    pub spec:        SandboxSpec,
    pub credentials: SecretValues,
}

/// A configured provider entry, shared by all its environments in one process.
/// `describe` reports current facts before reference routing. Handles must bind
/// to their original namespace/generation; a restart makes old handles `Stale`.
/// Stop/destroy fence every admitted workload/service/one-shot or return an
/// honest failure. No implementation may infer absence from failed contact.
#[async_trait]
pub trait Provider: Send + Sync {
    async fn describe(&self) -> Result<Descriptor, Error>;
    async fn health(&self) -> Result<Health, Error>;
    async fn create(&self, admission: WorkloadAdmission) -> Result<Box<dyn Sandbox>, Error>;
    async fn attach(&self, id: &SandboxId) -> Result<Box<dyn Sandbox>, Error>;
    async fn list(&self, filter: &LabelFilter) -> Result<Vec<SandboxSummary>, Error>;
    async fn destroy(&self, id: &SandboxId) -> Result<(), Error>;
    /// Ends owned runtime tasks with bounded cleanup; does not implicitly
    /// destroy durable sandboxes. Failure is never proof of stopped execution.
    async fn shutdown(&self) -> Result<(), Error>;
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Health {
    pub healthy: bool,
    pub message: Option<String>,
}

/// Conjunction of exact string comparisons, including empty strings.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LabelFilter(pub BTreeMap<String, String>);

impl LabelFilter {
    pub fn eq(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self(BTreeMap::from([(key.into(), value.into())]))
    }
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        self.0
            .iter()
            .all(|(key, value)| labels.get(key) == Some(value))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxSummary {
    pub reference: SandboxRef,
    pub name:      Option<String>,
    pub state:     SandboxState,
    pub labels:    BTreeMap<String, String>,
}

#[async_trait]
pub trait Sandbox: Send + Sync {
    fn reference(&self) -> SandboxRef;
    fn working_directory(&self) -> &Path;
    /// The environment a command starts from, before its own
    /// [`ExecSpec::env`] is laid over it: every variable the workload's image
    /// or host sets, with the sandbox spec's `env` on top. It is the
    /// workload's environment, not that of a runner or helper around it.
    ///
    /// It is read once, when the handle is created or attached. A provider
    /// that can only read a running workload, as Daytona does, returns the
    /// spec's `env` alone from a handle attached while the sandbox is
    /// stopped, and the whole environment once [`Sandbox::start`] succeeds on
    /// that handle.
    fn env(&self) -> &BTreeMap<String, String>;
    async fn status(&self) -> Result<Status, Error>;
    /// Uses the frozen admission, rechecks readiness, and refuses while an old
    /// generation is draining. Brings a sandbox the backend paused back to
    /// running. Success means execution can be admitted.
    async fn start(&self) -> Result<(), Error>;
    /// Success confirms termination of every previously admitted execution,
    /// service and one-shot across all handles/instances. Preserves workspace.
    async fn stop(&self) -> Result<(), Error>;
    async fn exec(&self, spec: ExecSpec, controls: ExecControls) -> Result<ExecOutcome, Error>;
    fn files(&self) -> &dyn Files;
    fn ports(&self) -> &dyn Ports;
    fn endpoints(&self) -> Option<&dyn Endpoints> {
        None
    }
    fn containers(&self) -> Option<&dyn Containers> {
        None
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRange {
    pub offset: u64,
    pub length: Option<u64>,
}

/// Kind of a directory entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FileKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub kind: FileKind,
    /// The byte length of a file. It is unspecified for every other kind, so
    /// read it only when `kind` is [`FileKind::File`].
    pub size: u64,
}

#[async_trait]
pub trait Files: Send + Sync {
    async fn get(&self, path: &str, range: Option<FileRange>) -> Result<ByteStream, Error>;
    /// Creates parents. Success confirms the complete stream was written.
    async fn put(&self, path: &str, bytes: ByteStream) -> Result<(), Error>;
    /// Lists what is under the directory `path`, never the directory itself.
    /// Depth zero returns its immediate children, and each increment adds
    /// one more level. Paths address the workload.
    async fn list(&self, path: &str, depth: u32) -> Result<Vec<FileEntry>, Error>;
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expose {
    pub signed: bool,
    pub ttl_ms: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Exposure {
    pub url:           String,
    pub headers:       BTreeMap<String, String>,
    /// Unix epoch milliseconds.
    pub expires_at_ms: Option<u64>,
}

impl fmt::Debug for Exposure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exposure")
            .field("url", &"<redacted>")
            .field("headers", &"<redacted>")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

#[async_trait]
pub trait Ports: Send + Sync {
    async fn expose(&self, port: NonZeroU16, options: Expose) -> Result<Exposure, Error>;
    async fn release(&self, port: NonZeroU16) -> Result<(), Error>;
}

#[async_trait]
pub trait Endpoints: Send + Sync {
    async fn ssh(&self, ttl_ms: u64) -> Result<SshAccessInfo, Error>;
    async fn ssh_revoke(&self, token: &str) -> Result<(), Error>;
    async fn shell_command(&self) -> Result<String, Error>;
    async fn vnc(&self) -> Result<VncConnection, Error>;
}

/// Minted SSH access.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SshAccessInfo {
    /// Ready-to-run command, e.g. `ssh user@gateway -p 2222`.
    pub command:    String,
    #[serde(default)]
    pub token:      Option<String>,
    #[serde(default, with = "crate::wire_time::option")]
    pub expires_at: Option<SystemTime>,
}

impl SshAccessInfo {
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            command:    command.into(),
            token:      None,
            expires_at: None,
        }
    }
}

/// How to reach a sandbox's VNC endpoint.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct VncConnection {
    pub url:      String,
    #[serde(default)]
    pub password: Option<String>,
}

impl VncConnection {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url:      url.into(),
            password: None,
        }
    }
}

/// Where a one-shot container's image comes from. This is never the
/// workload's own source: a one-shot runs its own image beside the workload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum OneShotImage {
    /// A registry reference, pulled when absent.
    Image(String),
    /// Built from a context directory in the workload workspace, resolved
    /// against the sandbox working directory, so the Dockerfile can copy files
    /// that sit beside it.
    Build {
        context:    String,
        /// Within the context; `None` is the context's own `Dockerfile`.
        #[serde(default)]
        dockerfile: Option<String>,
        /// The tag the build produces, and its cache key.
        tag:        String,
        /// Whether an image already carrying `tag` may run without a build.
        reuse:      bool,
    },
}

/// One container run to completion in the workload's world. Unlike exec,
/// it runs the image's own command: `entrypoint` replaces the image's
/// entrypoint, and non-empty `args` replace the image's command, so arguments
/// alone reach the image's entrypoint.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OneShotSpec {
    pub image:             OneShotImage,
    #[serde(default)]
    pub entrypoint:        Option<String>,
    #[serde(default)]
    pub args:              Vec<String>,
    #[serde(default)]
    pub env:               BTreeMap<String, String>,
    /// `None` is the sandbox working directory, where the workspace is shared.
    #[serde(default)]
    pub working_directory: Option<String>,
    #[serde(default)]
    pub timeout_ms:        Option<u64>,
}

impl OneShotSpec {
    pub fn new(image: OneShotImage) -> Self {
        Self {
            image,
            entrypoint: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            working_directory: None,
            timeout_ms: None,
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        match &self.image {
            OneShotImage::Image(reference) => validate_name("image", reference)?,
            OneShotImage::Build {
                context,
                dockerfile,
                tag,
                reuse: _,
            } => {
                validate_name("image.build.context", context)?;
                if let Some(dockerfile) = dockerfile {
                    validate_name("image.build.dockerfile", dockerfile)?;
                }
                validate_name("image.build.tag", tag)?;
            }
        }
        if let Some(entrypoint) = &self.entrypoint {
            validate_name("entrypoint", entrypoint)?;
        }
        if self.args.iter().any(|arg| arg.contains('\0')) {
            return Err(Error::invalid_spec(
                "args",
                "arguments must not contain NUL",
            ));
        }
        if let Some(path) = &self.working_directory {
            validate_name("working_directory", path)?;
        }
        validate_env("env", &self.env)
    }
}

// Arguments and env values can carry credentials, as on `ExecSpec`.
impl fmt::Debug for OneShotSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            image,
            entrypoint,
            args: _,
            env,
            working_directory,
            timeout_ms,
        } = self;
        f.debug_struct("OneShotSpec")
            .field("image", image)
            .field("entrypoint", entrypoint)
            .field("args", &"<redacted>")
            .field("env_keys", &EnvKeys(env))
            .field("working_directory", working_directory)
            .field("timeout_ms", timeout_ms)
            .finish()
    }
}

#[async_trait]
pub trait Containers: Send + Sync {
    /// Runs in this workload's workspace/network/service reachability and
    /// participates in its stop fence. Cleanup is confirmed before success.
    async fn run(&self, spec: OneShotSpec, controls: ExecControls) -> Result<ExecOutcome, Error>;
}
