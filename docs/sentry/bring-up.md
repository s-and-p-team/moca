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

| Name | Value |
|---|---|
| `SH_RELAY_TOKEN` | a random token, e.g. `openssl rand -hex 32` |
| `MOCA_RELAY_EXEC_TOKEN` | another random token |
| `SH_TURNS_PER_WORKER` | `4` |
| `ANTHROPIC_BASE_URL` | the gateway URL |
| `ANTHROPIC_API_KEY` | the gateway key |
| `SH_MODEL` | `claude-haiku-4-5-20251001` (the agent model, decided in s-and-p-team/aiac-intent#241) |
| `SH_MODEL_CUSTOM` | `1` (the gateway's model name is not in the built-in catalog) |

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
before each call of a file tool (`read`, `write`, `edit`, `grep`, `find`,
`ls`). It is off unless `SH_SENTRY_URL` is set (a blank value is off too).
To turn it on, add to `.env` and recreate the supervisor (step 3):

| Name | Value |
|---|---|
| `SH_SENTRY_URL` | the service, e.g. `http://host.containers.internal:8765` for one on the host (podman) |
| `SH_SENTRY_TOKEN` | the service's bearer token |
| `SH_SENTRY_TIMEOUT_MS` | optional; default `50000` |

Sentry fails closed: a call that the service does not allow, or cannot
decide, is refused, and the reason goes to the model as the tool's error.

## Stop

```sh
docker compose down
```
