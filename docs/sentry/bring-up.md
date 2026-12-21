# Bring-up: Moca Harness on a laptop (container tier)

These steps run Moca Harness from the `s-and-p-team/moca` fork, branch
`moca_integration`, on the container tier, with a model behind an
Anthropic-compatible gateway. They are the base for the Sentry
integration work in s-and-p-team/aiac-intent#240. The Firecracker tier
needs a KVM host and is not covered here.

Tested on macOS (Apple silicon) with a podman machine (8 CPUs, 32 GiB)
and `docker compose` backed by `docker-compose`.

## 1. Clone

```sh
git clone https://github.com/s-and-p-team/moca.git
cd moca
git checkout moca_integration
git remote add upstream https://github.com/rossoctl/moca.git
git submodule update --init
```

## 2. Write `deploy/compose/.env`

The file is git-ignored. Make it mode 0600 and never commit it.

| Name                    | Value                                                                                  |
| ----------------------- | -------------------------------------------------------------------------------------- |
| `SH_RELAY_TOKEN`        | a random token, e.g. `openssl rand -hex 32`                                            |
| `MOCA_RELAY_EXEC_TOKEN` | another random token                                                                   |
| `SH_TURNS_PER_WORKER`   | `4`                                                                                    |
| `ANTHROPIC_BASE_URL`    | the gateway URL                                                                        |
| `ANTHROPIC_API_KEY`     | the gateway key                                                                        |
| `SH_MODEL`              | `claude-haiku-4-5-20251001` (the agent model, decided in s-and-p-team/aiac-intent#241) |
| `SH_MODEL_CUSTOM`       | `1` (the gateway's model name is not in the built-in catalog)                          |

## 3. Build and start

Compose reads variables from the shell before it reads `.env`. A shell
that runs inside Claude Code has its own `ANTHROPIC_*` values, and these
would replace the ones in `.env`. Unset them for this command:

```sh
cd deploy/compose
env -u ANTHROPIC_AUTH_TOKEN -u ANTHROPIC_API_KEY -u ANTHROPIC_BASE_URL -u ANTHROPIC_MODEL \
  docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
docker compose ps    # redis, sandbox, sandbox-relay, supervisor: Up
```

Pass both `-f` files to every `docker compose` command that creates or
recreates a container (`up`, `up --force-recreate`), not only the first
build. Without `docker-compose.build.yml`, Compose falls back to the
published `ghcr.io/rossoctl/moca:latest`, which has none of this branch's
changes. `docker compose ps --format '{{.Service}} {{.Image}}'` shows which
image runs: `supervisor` and `sandbox-relay` must show `dev.local/moca:compose`.

The first build takes several minutes. It builds `dev.local/moca:compose`
(with the pi fork) and `dev.local/remote-worker:compose`.

## 4. Run a turn with a `bash` and a `read` tool call

```sh
curl -s -H 'Content-Type: application/json' \
  -d '{"prompt":"Run uname -a with bash, then read /etc/os-release with the read tool, and tell me both outputs."}' \
  http://127.0.0.1:8080/turn
```

The answer has `"stopReason":"stop"` and both outputs. The host name that
`uname -a` prints is the id of the `serverless-harness-sandbox-1`
container (`docker compose ps -q sandbox`), so both calls ran in the
sandbox, not in the worker.

## Troubleshooting

- `403 ... team_model_access_denied` for a model the gateway lists: the
  containers got a different key from the shell. Check with
  `docker compose exec supervisor env | grep ^ANTHROPIC_ | cut -d= -f1`
  that only `ANTHROPIC_BASE_URL` and `ANTHROPIC_API_KEY` are set, and
  restart as in step 3.

## Sentry's check of each tool call

`harness/src/sentry-extension.ts` sends each user turn to Sentry's policy
service, which infers the task's policy from them, and asks the service
before each call of `bash` and of a file tool (`read`, `write`, `edit`, `grep`, `find`,
`ls`). It is off unless `SH_SENTRY_URL` is set (a blank value is off too).
To turn it on, add to `.env` and recreate the supervisor (step 3):

| Name                   | Value                                                                                 |
| ---------------------- | ------------------------------------------------------------------------------------- |
| `SH_SENTRY_URL`        | the service, e.g. `http://host.containers.internal:8765` for one on the host (podman) |
| `SH_SENTRY_TOKEN`      | the service's bearer token                                                            |
| `SH_SENTRY_TIMEOUT_MS` | optional; default `50000`                                                             |

Sentry fails closed: a call that the service does not allow, or cannot
decide, is refused, and the reason goes to the model as the tool's error.

### When Sentry asks the user: the approval gate

Some calls are the user's to decide: a script or an interpreter (Sentry
cannot read the code it runs, so the task's grants do not settle it), or
a call that the task does not cover. With Sentry on, these stop the turn
at Moca's approval gate on both the container and the microVM tiers.
(On a scoped microVM tier, a script that is refused only because Sentry
cannot read it is allowed in its scoped VM, so it opens no gate.)

1. The harness sends each call with `"asks": true`, and the service
   answers `{"decision": "ask", "reason", "ask_id"}`. The call does not
   run. Its result tells the model that the user was asked. A durable
   `gate-request` entry (`source: "sentry"`, with the ask id and
   Sentry's reason) opens the gate. The run is aborted once the call has
   ended, so the turn stops there without the model's cooperation.
2. The turn ends with `"stopReason": "paused"` and its `gate`:
   `{gateId, summary, proposed_action, reason, askId}` (in the SSE
   `done` frame too). Until the gate is answered, a turn of the session
   runs nothing and returns the same `paused` result.
3. The user answers on the next `/turn` with Moca's gate decision, the
   prompt being optional:

   ```sh
   curl -s -H 'Content-Type: application/json' \
     -d '{"sessionId":"<id>","gateDecision":{"gateId":0,"action":"reject","feedback":"not that script"}}' \
     http://127.0.0.1:8080/turn
   ```

   For `approve` or `reject`, the harness sends the answer to the service
   (`POST /v1/sessions/<id>/answers {"ask_id", "decision": "allow" | "deny"}`)
   before the agent runs. For every action it then writes a
   `gate-decision` entry. The
   service learns the answer for exactly that call:
   - `approve`: the call runs on the retry. A file call stays allowed
     for the rest of the task; a script is asked again the next time,
     since its code can change.
   - `reject`: a later identical call is refused as "the user denied
     this call when Sentry asked".
   - `abort`: no decision. The service is not told, so no rule is
     written, and the call stays refused as before (a retry asks
     again).

   With no prompt, the agent continues with Moca's own note of the
   answer. That note is not sent to Sentry as a user turn.

A decision that answers no pending Sentry gate gets `422
gate_decision_refused`. If the service does not take the answer, the
turn gets `503 sentry_unavailable` and the gate stays open, so the same
decision can be sent again. The service answers a repeated identical
answer with 200 and changes nothing. A gate of a leaf job is answered as
before; only a Sentry gate holds a `/turn` session.

## Stop

```sh
docker compose down
```
