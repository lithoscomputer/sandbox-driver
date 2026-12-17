//! Whether a failure left its outcome unknown travels alongside its
//! diagnostic, never inside it.

use std::error::Error as StdError;

use bollard::errors::Error as DockerApiError;
use sandbox_driver::legacy::{Error, ErrorReport, ProviderError, TransportError};
use serde_json::{Map, Value};

use crate::daemon::docker_kind;

/// Whether a failed operation established what the daemon did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disposition {
    /// The daemon answered; the failure is a definite refusal.
    Settled,
    /// The daemon's outcome is unknown, or termination is unconfirmed.
    Reconcile,
}

/// A private operation failure. Wrapping or combining its diagnostic cannot
/// erase the disposition decided when the failure was observed.
#[derive(Debug)]
pub(crate) struct Failure {
    error:       Box<Error>,
    disposition: Disposition,
}

pub(crate) type WorkResult<T> = Result<T, Failure>;

impl Failure {
    /// Termination was not established, even if all HTTP requests completed.
    pub(crate) fn reconcile(error: Error) -> Self {
        Self {
            error:       Box::new(error),
            disposition: Disposition::Reconcile,
        }
    }

    /// Combine dispositions before rendering the two diagnostics. The
    /// renderer may choose either source without changing the disposition.
    pub(crate) fn combine_with(
        self,
        other: Self,
        render: impl FnOnce(Error, Error) -> Error,
    ) -> Self {
        let disposition = if self.disposition == Disposition::Reconcile
            || other.disposition == Disposition::Reconcile
        {
            Disposition::Reconcile
        } else {
            Disposition::Settled
        };
        Self {
            error: Box::new(render(*self.error, *other.error)),
            disposition,
        }
    }

    /// Preserve both failures, preferring a reconciliation diagnostic for
    /// callers that branch on the existing public error code.
    pub(crate) fn combine(self, other: Self) -> Self {
        let (first, second) = if self.disposition == Disposition::Settled
            && other.disposition == Disposition::Reconcile
        {
            (other, self)
        } else {
            (self, other)
        };
        first.combine_with(second, |first, second| {
            let related = diagnostic(&second);
            let mut failure = match first {
                Error::Provider(failure) => failure,
                error => {
                    ProviderError::with_source(docker_kind(), "multiple operation failures", error)
                }
            };
            let mut detail = match failure.detail.take() {
                Some(Value::Object(detail)) => detail,
                Some(detail) => Map::from_iter([("original_detail".to_owned(), detail)]),
                None => Map::new(),
            };
            detail.insert("related_error".to_owned(), related);
            failure.detail = Some(Value::Object(detail));
            Error::Provider(failure)
        })
    }

    /// The public error. An unknown outcome is reported with provider code
    /// `transport` unless the diagnostic already says what remains
    /// (`fence_leaked` or `incomplete_cleanup`).
    pub(crate) fn into_error(self) -> Error {
        let error = *self.error;
        if self.disposition == Disposition::Settled {
            return error;
        }
        if let Error::Provider(failure) = &error {
            if matches!(
                failure.code.as_deref(),
                Some("fence_leaked" | "incomplete_cleanup")
            ) {
                return error;
            }
        }
        let cause = diagnostic(&error);
        let mut failure =
            ProviderError::with_source(docker_kind(), "daemon outcome is unknown", error);
        failure.code = Some("transport".to_owned());
        failure.detail = Some(serde_json::json!({"outcome": "unknown", "cause": cause}));
        Error::Provider(failure)
    }
}

/// Include structured provider detail as well as the shared report, so an
/// outer failure does not erase cleanup identities or earlier paired errors.
fn diagnostic(error: &Error) -> Value {
    let mut report =
        serde_json::to_value(ErrorReport::from(error)).expect("error report serializes");
    if let Error::Provider(failure) = error {
        report["code"] = serde_json::json!(failure.code);
        report["detail"] = serde_json::json!(failure.detail);
    }
    report
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        let disposition = if outcome_unknown(&error) {
            Disposition::Reconcile
        } else {
            Disposition::Settled
        };
        Self {
            error: Box::new(error),
            disposition,
        }
    }
}

/// Combine independently observed outcomes without short-circuiting either
/// failure. Successful observations do not erase a failure's disposition.
pub(crate) fn combine(first: WorkResult<()>, second: WorkResult<()>) -> WorkResult<()> {
    match (first, second) {
        (Err(first), Err(second)) => Err(first.combine(second)),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

/// Classify an infrastructure error on entry to an operation. An HTTP
/// response from a gateway is not proof of the upstream mutation's outcome.
pub(crate) fn outcome_unknown(error: &Error) -> bool {
    let mut cause: Option<&(dyn StdError + 'static)> = Some(error);
    while let Some(current) = cause {
        if matches!(current.downcast_ref::<Error>(), Some(Error::Transport(_)))
            || current.downcast_ref::<TransportError>().is_some()
        {
            return true;
        }
        if let Some(error) = current.downcast_ref::<DockerApiError>() {
            return match error {
                DockerApiError::DockerResponseServerError { status_code, .. } => {
                    matches!(status_code, 502 | 504)
                }
                _ => true,
            };
        }
        cause = current.source();
    }
    false
}
