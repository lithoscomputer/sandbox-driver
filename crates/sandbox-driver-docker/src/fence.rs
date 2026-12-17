//! Operation bounds and failure classification for lifecycle changes.
//!
//! Nothing here serializes clients: two clients may change one sandbox at
//! once, and the daemon orders their requests. What keeps a stop a fence is
//! that it confirms every container it ended has stopped, and that no
//! request leaves anything behind that a later cleanup from any client
//! cannot remove.

use std::future::Future;
use std::time::Duration;

use futures_util::future::BoxFuture;
use sandbox_driver::legacy::{Error, ProviderError, Result};
use tokio::time::timeout;

use crate::daemon::docker_kind;

mod failure;

pub(crate) use failure::{Failure, WorkResult, combine, outcome_unknown};

const OPERATION_TIMEOUT: Duration = Duration::from_secs(60);
/// Creation and start wait on service readiness. Images are pulled before
/// the bound starts.
const PROVISIONING_TIMEOUT: Duration = Duration::from_secs(360);
/// Creation work after the primary exists. It is bounded inside creation so
/// that a timeout still runs failed-create cleanup; creation's own bound
/// leaves room for creating the primary and for that cleanup.
pub(crate) const PROVISIONING_WORK: Duration = Duration::from_secs(300);

/// A lifecycle change, which decides its time bound.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    Admit,
    Create,
    Start,
    Stop,
    Delete,
    Pause,
    Resume,
}

impl Operation {
    fn budget(self) -> Duration {
        match self {
            Self::Create | Self::Start => PROVISIONING_TIMEOUT,
            Self::Admit | Self::Stop | Self::Delete | Self::Pause | Self::Resume => {
                OPERATION_TIMEOUT
            }
        }
    }
}

/// Runs `work` within the operation's bound. A timeout leaves the outcome
/// unknown: the daemon may still be carrying out the request.
pub(crate) fn run<'a, T: Send + 'a>(
    id: &'a str,
    operation: Operation,
    work: impl Future<Output = WorkResult<T>> + Send + 'a,
) -> BoxFuture<'a, Result<T>> {
    // Boxed so that the operation's future does not inflate every caller.
    Box::pin(async move {
        timeout(operation.budget(), work)
            .await
            .map_err(|_| unconfirmed(id, "operation timed out; outcome is unknown"))?
            .map_err(Failure::into_error)
    })
}

fn unconfirmed(id: &str, message: &str) -> Error {
    let mut error = ProviderError::new(docker_kind(), message);
    error.code = Some("transport".to_owned());
    error.detail = Some(serde_json::json!({"sandbox_id": id, "outcome": "unknown"}));
    Error::Provider(error)
}
