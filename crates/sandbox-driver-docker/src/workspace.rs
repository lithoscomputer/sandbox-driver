//! A host directory bound at a sandbox's working directory stays its
//! owner's. Commands in the sandbox often run as root, and on a native
//! Linux daemon what they create is root's on the host too, which the
//! directory's owner then cannot remove. Stop and delete therefore hand
//! everything in the directory back to its owner once the sandbox's
//! processes have ended, so no caller has to.

use std::path::Path;
use std::time::Duration;

use bollard::Docker;
use bollard::container::{
    Config, CreateContainerOptions, StartContainerOptions, WaitContainerOptions,
};
use bollard::errors::Error as DockerApiError;
use bollard::models::{ContainerInspectResponse, HostConfig};
use futures_util::StreamExt;
use sandbox_driver::legacy::{Error, ProviderError, Result};
use tokio::time;

use crate::container::remove_container_forced;
use crate::daemon::{docker_error, docker_kind};

/// Where the helper container sees the directory.
const TARGET: &str = "/sandbox-driver-workspace";

/// Bounds a hand-back over a very large tree.
const HAND_BACK_DEADLINE: Duration = Duration::from_secs(300);

/// Gives every entry the directory's own owner, as the container sees it.
/// Under rootless Docker or Docker Desktop the sandbox's root already maps
/// to that owner, so nothing differs and nothing changes. Only POSIX tools,
/// which Docker already requires of a workload image: `ls -n` prints the
/// owner's numeric ids, and `-user` and `-group` take them (BusyBox `find`
/// has no `-uid`).
const HAND_BACK: &str = r#"set -e
set -- $(ls -ldn "$0")
find "$0" \( ! -user "$3" -o ! -group "$4" \) -exec chown -h "$3:$4" {} +"#;

/// The read-write host directory bound at a container's working directory,
/// with the image whose tools hand it back.
pub(crate) struct HostWorkspace {
    host:  String,
    image: String,
}

impl HostWorkspace {
    pub(crate) fn of(inspect: &ContainerInspectResponse) -> Option<Self> {
        let working_dir = inspect.config.as_ref()?.working_dir.as_deref()?;
        let host = inspect
            .host_config
            .as_ref()?
            .binds
            .as_ref()?
            .iter()
            .find_map(|bind| {
                let mut parts = bind.splitn(3, ':');
                let (host, container) = (parts.next()?, parts.next()?);
                let writable = parts
                    .next()
                    .is_none_or(|mode| !mode.split(',').any(|m| m == "ro"));
                (writable && container.trim_end_matches('/') == working_dir.trim_end_matches('/'))
                    .then(|| host.to_owned())
            })?;
        Some(Self {
            host,
            image: inspect.image.clone()?,
        })
    }

    /// Runs the hand-back in a short-lived root container that binds the
    /// directory and nothing else. A directory that is gone has nothing to
    /// hand back; binding it would make Docker create it as root.
    pub(crate) async fn hand_back(&self, docker: &Docker) -> Result<()> {
        if !Path::new(&self.host).is_dir() {
            return Ok(());
        }
        let config = Config {
            image: Some(self.image.clone()),
            entrypoint: Some(vec!["sh".to_owned()]),
            cmd: Some(vec![
                "-c".to_owned(),
                HAND_BACK.to_owned(),
                TARGET.to_owned(),
            ]),
            user: Some("0".to_owned()),
            network_disabled: Some(true),
            host_config: Some(HostConfig {
                binds: Some(vec![format!("{}:{TARGET}", self.host)]),
                network_mode: Some("none".to_owned()),
                ..HostConfig::default()
            }),
            ..Config::default()
        };
        let id = docker
            .create_container(None::<CreateContainerOptions<String>>, config)
            .await
            .map_err(|error| docker_error("creating the workspace hand-back container", error))?
            .id;
        let status = run_to_exit(docker, &id).await;
        remove_container_forced(docker, &id, "removing the workspace hand-back container").await?;
        match status? {
            0 => Ok(()),
            code => Err(Error::Provider(ProviderError::new(
                docker_kind(),
                format!(
                    "handing {} back to its owner failed with exit status {code}; the image needs \
                     sh, ls, find and chown",
                    self.host
                ),
            ))),
        }
    }
}

async fn run_to_exit(docker: &Docker, id: &str) -> Result<i64> {
    docker
        .start_container(id, None::<StartContainerOptions<String>>)
        .await
        .map_err(|error| docker_error("starting the workspace hand-back container", error))?;
    let mut wait = docker.wait_container(
        id,
        Some(WaitContainerOptions {
            condition: "not-running",
        }),
    );
    match time::timeout(HAND_BACK_DEADLINE, wait.next()).await {
        Ok(Some(Ok(response))) => Ok(response.status_code),
        // Bollard reports a non-zero status as an error that carries it.
        Ok(Some(Err(DockerApiError::DockerContainerWaitError { code, .. }))) => Ok(code),
        Ok(Some(Err(error))) => Err(docker_error("waiting for the workspace hand-back", error)),
        Ok(None) | Err(_) => Err(Error::Provider(ProviderError::new(
            docker_kind(),
            "the workspace hand-back did not finish",
        ))),
    }
}
