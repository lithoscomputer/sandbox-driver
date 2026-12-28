# Docker lifecycle coordination

The Docker provider takes no lock. Any provider instance that connects to the
daemon can stop, start, and destroy any managed sandbox on it, which is the
`access: shared` that `DockerFactory`'s provider reports. Lifecycle calls from
different clients are not serialized: when two race, the daemon orders their
requests and each call reports only what it confirmed. In exchange, a worker
killed in the middle of a create, stop, or destroy leaves nothing that blocks
the next attempt, and any client can retry the cleanup.

Versions up to v2.2 serialized lifecycle calls through an unstarted claim
container labeled `sh.sandbox-driver.fence`. A claim whose holder died blocked
stop and destroy of its sandbox for good. This version neither creates nor
reads claims; any left by an earlier version are inert and can be removed
with `docker rm $(docker ps -aq --filter label=sh.sandbox-driver.fence)` once
no earlier version runs against the daemon. Until then, an earlier version
still honors such a claim and returns `busy`.

## How a stop stays a fence

The container run fences execs: the daemon refuses an exec in a stopped or
paused container (HTTP 409, which surfaces as `Busy`), and stopping the primary
ends every exec in it, including one that starts while the stop drains. No exec
from before a stop runs after the next start, and any number of execs can start
concurrently.

Stop stops the primary container, then removes the sandbox's one-shot
containers, then stops its services. It inspects the primary and services to
confirm they are no longer running; missing or still-running state returns
`fence_leaked`. A failure at one step does not skip the others, so a failed
one-shot sweep still leaves the primary and services stopped. Start sweeps
leftover one-shots before it restarts a stopped primary, and destroy removes
one-shots, services, the sidecar network, and the primary.

One-shots are separate containers, so the container run cannot end them. Each
carries `sh.sandbox-driver.one-shot` naming its sandbox, which is how stop,
start and destroy find it. Admission requires a running sandbox, and checks
again once the one-shot has started: if the run it was admitted to has ended,
the admission removes the one-shot and fails. Together with the sweep after the
primary stops, this ends every one-shot whose admission races a stop: one
created before the sweep is removed by it, and one created after the sweep
sees the stopped primary. Image preparation precedes admission.

One gap remains. If the admitting client dies between starting a one-shot
and its second check, a one-shot created after the stop's sweep keeps running
until the next stop, start of the stopped sandbox, or destroy sweeps it. Closing
that gap would need the one-shot to share the primary's PID namespace or a lock
across clients; neither is used.

## Failures and retries

Failures are old-API `ProviderError`s whose codes (`busy`, `fence_leaked`,
`transport`, `incomplete_cleanup`) and structured `detail` the paragraphs
below name. That error type is in the `sandbox_driver::legacy` module, which
is being removed. The `Sandboxes` API maps it to `Busy`, `FenceLeaked`,
`Transport` with an unknown outcome, and `IncompleteCleanup` with the
`remaining` resources. Other detail fields reach the caller only as diagnostic
text.

A transport failure, a deadline, or an HTTP 502 or 504 leaves the daemon's
outcome unknown: a gateway can return these after forwarding a mutation. The
caller receives `transport` with `detail.outcome` `unknown`, unless the error
already says what remains (`fence_leaked` or `incomplete_cleanup`). The provider
never replays a mutation whose outcome is unknown. A cancelled future cannot
return an error; labels on every dependent container and network are the
record a later cleanup works from.

Internally, operation failures carry whether their outcome is known separately
from their diagnostic error. Combining primary, one-shot and service outcomes,
or creation and cleanup outcomes, keeps an unknown outcome or unconfirmed
termination ahead of a definite refusal when choosing the public error.

One-shot admission attempts cleanup of a partial one-shot container once; it
does not retry a cleanup request whose outcome is unknown, and reports the
attach or start failure together with the cleanup failure.

One-shot admission, stop and destroy have a 60-second operation bound; create
and start have a six-minute bound to allow the service readiness budget. Create
pulls the primary and service images first. The work after the primary exists
is bounded to five minutes, and a timeout runs the same failed-create cleanup
as any other creation failure. Services are started together and share one
five-minute readiness deadline, on create and on start.

A failed create attempts dependent cleanup before removing the primary, with a
30-second cleanup budget. Unconfirmed cleanup uses `incomplete_cleanup` and
serializes the `IncompleteCleanup` error in `detail`, including resource
identifiers whose removal remains unconfirmed, plus the original creation
failure as an error report under `cause` and the cleanup failure under
`cleanup_cause`. Creation failures whose cleanup succeeds preserve their
original error. The primary records the caller's labels and its sidecar
network before any dependent exists, so an allocation whose worker died
mid-create is found by those labels and removed by destroy from any client.

## The provider

`sandbox_driver_docker::DockerFactory` registers Docker as a built-in with a
`sandbox_driver::Registry`. An entry's only `config` key is `host` (`unix://`,
`tcp://` or `http://`; default `unix:///var/run/docker.sock`); nothing is read
from the ambient environment.

The descriptor reports the namespace `docker:<engine ID>` (stable across daemon
restarts, different per daemon), `durability: machine`, `access: shared`, image
sources, cpu and memory, the `allow_all` and `block` network modes, every
`container` field except `platform` (set it in `provider_config.platform`),
services, one-shot containers, and the shell-command
endpoint. No timers are enforced, so any timer request is `Unsupported`, as are
disk, GPUs, other sources and allow-list networks. `start` on a container the
daemon paused out of band unpauses it, so its processes carry on.

- **Services** become sidecars on the workload's network, reachable by their
  service name. A readiness check runs as an exec-form Docker health check in
  the service, with its own deadline (at most five minutes), on create and
  again on start. Docker runs the first check one interval after the service
  starts, so `interval_ms` must be shorter than `deadline_ms`. A service
  without a check is only confirmed started, and its image's own
  `HEALTHCHECK` is turned off. `status.services` lists only services running
  now. A service `credential` names a secret whose value is a JSON object with
  `username`, `password` and an optional `server`.
- **`provider_config`** takes `auto_pull`, `platform`, `binds` and
  `host_network`, described by the descriptor's `spec_schema`. `binds` is
  refused unless the daemon is local (`unix://`), matching the descriptor's
  `mounts_host_paths`.
- **`host_workspace`** is bound at `working_directory` in place of the
  workspace volume, on a local daemon only, and must name an existing
  directory: Docker would create a missing one as root's. A `binds` entry at
  the same path is `InvalidSpec`, and so is a path containing `:`.
- **Workspace ownership.** A root workload's files in a host directory are
  root's on a native Linux daemon, and the directory's owner could not remove
  them. Once the container and its one-shots have stopped, `stop` and delete
  run a short-lived root
  container from the workload's image that binds only that directory and
  gives every entry the directory's own owner, as that container sees it. It
  covers `host_workspace` and a `binds` entry at the working directory alike.
  Under rootless Docker or Docker Desktop the workload's root already maps to
  the owner, so nothing changes. A failed hand-back fails the stop or delete
  with `Unhealthy`; the image needs the POSIX `sh`, `ls`, `find` and `chown`.
- **Labels** under `sh.sandbox-driver.` are reserved. Docker merges an image's
  own labels into the container's, so the caller's keys are recorded in
  `sh.sandbox-driver.labels` and only those are reported by `status` and
  `list` or matched by a label filter. Sandboxes created before that label
  existed report every label the provider did not write.
- **Exec** runs argv without a shell; `tty` is unsupported. A command on a
  sandbox that is not running is refused, never reported as an outcome. A
  command that loses its stream, or exits with a signal status, reports
  `killed` only once its container run is confirmed ended, waiting up to two
  seconds for Docker to report a stop that is ending it; otherwise its own
  outcome stands. `files.list` uses POSIX `sh` and `find`, so it needs no
  `bash`; a directory that exists but cannot be read fails the listing
  instead of reporting `NotFound`.
- **Ports** are exposed as unsigned local forwards without a TTL; signed or
  expiring exposure is `Unsupported`.
- **Errors:** a daemon 404 maps to `NotFound` only when the primary is gone;
  a missing image or service is `Unhealthy`, so callers do not treat the
  sandbox as removed.
- **Reconciliation:** sidecars and their network carry
  `sh.sandbox-driver.sandbox=<full sandbox ID>`. Destroying a sandbox whose
  primary is already gone removes them by that label before reporting success.
  Inventory reports neither sidecars nor one-shots as sandboxes.

## Verification

Run the Docker verification path against a real daemon:

```sh
mise run test:docker
```

An unreachable daemon fails this task instead of silently skipping live
coverage. It runs the provider's tests (`--test provider`): the shared
conformance suite, with a second activated catalog for the cross-instance
stop fence; services and one-shots sharing the workload; label round-trip and
exec on a stopped sandbox; start after an out-of-band pause; refusal before
admission; reconciliation of a vanished primary; cleanup by a second client
after a create and a stop whose worker was killed; and one-shots admitted
around a stop ending with it. It runs the same provider over protocol 3 as the
`test-docker` fixture plugin, the lifecycle failure-injection tests, and the
old API's conformance suite (`--test conformance`). It also runs the
`lithos-sandbox` CLI workflow, with the Docker provider linked into the CLI.

The lifecycle failure-injection tests (`--test lifecycle`) need no daemon. They
cover dependent cleanup order, unconfirmed termination, combined stop
outcomes, incomplete creation cleanup, and one-shot admission racing a stop.
They and `--test conformance` still drive the old provider API and are being
ported or removed with it.

For a direct manual CLI check after `mise run dev`:

```sh
sb=$(target/debug/lithos-sandbox create docker \
  --image ghcr.io/lithoscomputer/ubuntu-24.04:slim-df708f910111)
target/debug/lithos-sandbox exec "$sb" -- uname -a
target/debug/lithos-sandbox stop "$sb"
target/debug/lithos-sandbox start "$sb"
target/debug/lithos-sandbox destroy "$sb"
```
