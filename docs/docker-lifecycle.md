# Docker lifecycle coordination

The Docker provider takes no lock. Any provider instance that connects to the
daemon can stop, start, pause, resume, and delete any managed sandbox on it.
Lifecycle calls from different clients are not serialized: when two race, the
daemon orders their requests and each call reports only what it confirmed. In
exchange, a worker killed in the middle of a create, stop, or delete leaves
nothing that blocks the next attempt, and any client can retry the cleanup.
Existing library calls and protocol v2 use this implementation; it does not
declare that the Docker provider implements the entire next API.

Versions up to v2.2 serialized lifecycle calls through an unstarted claim
container labeled `sh.sandbox-driver.fence`. A claim whose holder died blocked
stop and delete of its sandbox for good. This version neither creates nor reads
claims; any left by an earlier version are inert and can be removed with
`docker rm $(docker ps -aq --filter label=sh.sandbox-driver.fence)` once no
earlier version runs against the daemon. Until then, an earlier version still
honors such a claim and returns `busy`.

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
leftover one-shots before it restarts a stopped primary, and delete removes
one-shots, services, the sidecar network, and the primary.

One-shots are separate containers, so the container run cannot end them. Each
carries `sh.sandbox-driver.one-shot` naming its sandbox, which is how stop,
start and delete find it. Admission requires a running sandbox, and checks
again once the one-shot has started: if the run it was admitted to has ended,
the admission removes the one-shot and fails. Together with the sweep after the
primary stops, this ends every one-shot whose admission races a stop: one
created before the sweep is removed by it, and one created after the sweep
sees the stopped primary. Image preparation precedes admission.

One gap remains. If the admitting client dies between starting a one-shot
and its second check, a one-shot created after the stop's sweep keeps running
until the next stop, start of the stopped sandbox, or delete sweeps it. Closing
that gap would need the one-shot to share the primary's PID namespace or a lock
across clients; neither is used.

## Failures and retries

A transport failure, a deadline, or an HTTP 502 or 504 leaves the daemon's
outcome unknown: a gateway can return these after forwarding a mutation. The
error uses code `transport` with `detail.outcome` `unknown`, unless it already
says what remains (`fence_leaked` or `incomplete_cleanup`). The provider never
replays a mutation whose outcome is unknown. A cancelled future cannot return
an error; labels on every dependent container and network are the record a
later cleanup works from.

Internally, operation failures carry whether their outcome is known separately
from their diagnostic error. Combining primary, one-shot and service outcomes,
or creation and cleanup outcomes, keeps an unknown outcome or unconfirmed
termination ahead of a definite refusal when choosing the public error. Both
stop failures remain available, including over the plugin protocol, using
`related_error` in provider detail (nested under `cause` when wrapped as a
transport failure).

One-shot admission attempts cleanup of a partial one-shot container once; it
does not retry a cleanup request whose outcome is unknown, and reports the
attach or start failure together with the cleanup failure.

One-shot admission, stop, pause, resume, and delete have a 60-second operation
bound; create and start have a six-minute bound to allow the service readiness
budget. Create pulls the primary and service images first. The work after the
primary exists is bounded to five minutes, and a timeout runs the same
failed-create cleanup as any other creation failure. Services are started
together and share one five-minute readiness deadline, on create and on start.

A failed create attempts dependent cleanup before removing the primary, with a
30-second cleanup budget. Unconfirmed cleanup uses `incomplete_cleanup` and
serializes the shared contract's `IncompleteCleanup` error in `detail`, including
resource identifiers whose removal remains unconfirmed, plus the original
creation failure as an error report under `cause` and the cleanup failure under
`cleanup_cause`. Creation failures whose cleanup succeeds preserve their
original error. The primary records the caller's labels and its sidecar network
before any dependent exists, so an allocation whose worker died mid-create is
found by those labels and removed by delete from any client.

## Verification and migration scope

Run the Docker verification path against a real daemon:

```sh
mise run test:docker
```

This builds the provider executables, runs failure injection and concurrent
in-process/wire conformance, explicitly enables the live tests below, and runs
the `lithos-sandbox` CLI workflow with live Docker required. The CLI launches the
actual `sandbox-driver-docker` executable; the separate-process stop test also
starts two independent driver executables against the same sandbox. An
unreachable daemon fails this task instead of silently skipping live coverage.

To run only the real-daemon lifecycle tests:

```sh
cargo test --locked -p sandbox-driver-docker --test fence -- --ignored
```

They exercise a stop from one client against another client's command,
one-shot and services, in one process and across two driver executables, with
the old command staying dead after restart; one-shots admitted around a stop
ending with it; cleanup by a fresh client after a create and a stop whose worker
was killed; and execs started at once or dropped while starting. The lifecycle
failure-injection tests cover dependent cleanup order, unconfirmed termination,
combined stop outcomes, incomplete creation cleanup, and one-shot admission
racing a stop.

For a direct manual CLI check after `mise run dev`:

```sh
export SANDBOX_DRIVER_PLUGIN_DEV=1
id=$(target/debug/lithos-sandbox --provider docker --output id sandbox create \
  --image ghcr.io/lithoscomputer/ubuntu-24.04:slim-df708f910111)
target/debug/lithos-sandbox --provider docker sandbox exec "$id" -- uname -a
target/debug/lithos-sandbox --provider docker sandbox stop "$id" --wait
target/debug/lithos-sandbox --provider docker sandbox start "$id" --wait
target/debug/lithos-sandbox --provider docker sandbox delete "$id"
```

## Shared contract runtime

`sandbox_driver_docker::DockerFactory` registers Docker as a built-in with a
`contract::Registry`. An entry's only `config` key is `host` (`unix://`,
`tcp://` or `http://`; default `unix:///var/run/docker.sock`); nothing is read
from the ambient environment. The runtime drives the same container plan and
stop fence described above, so legacy and new-contract clients can operate and
clean up the same sandboxes on one daemon.

The descriptor reports the namespace `docker:<engine ID>` (stable across daemon
restarts, different per daemon), `durability: machine`, `access: shared`, image
sources, cpu and memory, the `allow_all` and `block` network modes, every
`container` field, services, one-shot containers, pause and resume, and the
shell-command endpoint. No timers are enforced, so any timer request is
`unsupported`, as are disk, GPUs, other sources and allow-list networks.

- **Services** become sidecars on the workload's network, reachable by their
  service name. A readiness check runs as an exec-form Docker health check in
  the service, with its own deadline (at most five minutes), on create and
  again on start. Docker runs the first check one interval after the service
  starts, so `interval_ms` must be shorter than `deadline_ms`. A service
  without a check is only confirmed started, and its image's own
  `HEALTHCHECK` is turned off. `status.services` lists only services running
  now. A service
  `credential` names a secret whose value is a JSON object with `username`,
  `password` and an optional `server`.
- **`provider_config`** takes `auto_pull`, `platform`, `binds` and
  `host_network`, described by the descriptor's `spec_schema`. `binds` is
  refused unless the daemon is local (`unix://`), matching the descriptor's
  `mounts_host_paths`.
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
  instead of reporting `not_found`.
- **Errors:** a daemon 404 maps to `not_found` only when the primary is gone;
  a missing image or service is `unhealthy`, so callers do not treat the
  sandbox as removed.
- **Reconciliation:** sidecars and their network carry
  `sh.sandbox-driver.sandbox=<full sandbox ID>`. Destroying a sandbox whose
  primary is already gone removes them by that label before reporting success.
  Neither inventory reports sidecars or one-shots as sandboxes.

`cargo test -p sandbox-driver-docker --test contract -- --ignored` runs the
shared conformance suite (with a second activated catalog for the
cross-instance fence), the services and one-shot workload, label round-trip
and exec on a stopped sandbox, refusal before admission, and reconciliation
of a vanished primary against a live daemon.
Ports are exposed as unsigned local forwards without a TTL; signed or expiring
exposure is `unsupported`. Plugin-protocol transport for this runtime is the
plugin lane's work.
