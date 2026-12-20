# Bring-up: Moca's microVM tier on the KVM host

These steps run Moca Harness from the `s-and-p-team/moca` fork, branch `moca_integration`, on a KVM host
with the microVM tier: every tool call of a session runs in a fresh Firecracker microVM, over the session's
persistent workspace. They are the base for step 2 of the Sentry integration
(s-and-p-team/aiac-intent#240, #243). They follow the fork's own guides,
[Single VM](../operate/harness/single-vm.md) and [MicroVM tier](../operate/harness/microvm-tier.md); this
page records what this host needed and the choices made. The laptop's container tier is in
[bring-up.md](bring-up.md).

Brought up on 2026-12-20, from `dbb8d67e`.

## The host

| | |
|---|---|
| Name | `ariel-lnx.vpc.cloud9.ibm.com` (9.47.154.4), on the IBM intranet (VPN) |
| Account | ETE (IBM Research), region us-south, VPC `ibmc-us-south-1-intranet-vpc` |
| Profile | VSI `bxf-8x32`: 8 vCPU, 32 GB, nested virtualization (`/dev/kvm`, `kvm_intel`) |
| Disks | 100 GB boot; 250 GB `sdp` volume (`/dev/vdb`), XFS, mounted at `/data` |
| OS | RHEL 9.9, kernel 5.14, systemd 252, SELinux permissive, no swap, cgroups v2 |
| Support | Slack `#compute-at-research` |

### Logging in

The host takes SSH certificates from IBM's Step-CA (CISO), not keys; the user is `vpcuser`, with
passwordless `sudo`. Once per Mac (`brew install step`):

```bash
step ca bootstrap --context ciso --ca-url=https://step.ciso.ibm.com:443/ \
  --fingerprint=343b62c35729b55a39d3902833ca3d74414fb8676c1384d5a7b9c0769d984d78
```

Then, every 8 hours (the certificate's lifetime), with IBM single sign-on in the browser:

```bash
step ssh login --context=ciso
ssh vpcuser@ariel-lnx.vpc.cloud9.ibm.com
```

The CA's URL and fingerprint are public (CISO's Step-CA workstation guide).

## Install

### 1. Packages and tools

```bash
sudo dnf install -y podman git gcc make tar xz jq nftables container-selinux
# podman 5.8.2 with netavark 1.17.2: new enough for isolate=strict, no static netavark needed
sudo dnf module -y enable nodejs:24 && sudo dnf install -y nodejs npm     # Node 24
sudo npm install -g pnpm@9.15.9 && sudo ln -sf /usr/local/bin/pnpm /usr/bin/pnpm
# Go per remote-worker/go.mod (go 1.26.0); 1.26.12 here
curl -fsSL -o /tmp/go.tgz https://go.dev/dl/go1.26.12.linux-amd64.tar.gz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf /tmp/go.tgz
sudo ln -sf /usr/local/go/bin/go /usr/bin/go && sudo ln -sf /usr/local/go/bin/gofmt /usr/bin/gofmt
# Firecracker and the jailer v1.17.0
V=v1.17.0; A=x86_64
curl -fsSL -o /tmp/fc.tgz https://github.com/firecracker-microvm/firecracker/releases/download/$V/firecracker-$V-$A.tgz
mkdir -p /tmp/fc && tar -C /tmp/fc -xzf /tmp/fc.tgz
sudo install -m 0755 /tmp/fc/release-$V-$A/firecracker-$V-$A /usr/local/bin/firecracker
sudo install -m 0755 /tmp/fc/release-$V-$A/jailer-$V-$A /usr/local/bin/jailer
sudo useradd --system --no-create-home --shell /usr/sbin/nologin harness
```

RHEL's `sudo` has no `/usr/local/bin` on its `PATH` (`secure_path`), hence the links in `/usr/bin` for `go`
and `pnpm`, and `sudo env PATH="/usr/local/bin:…"` for the microVM scripts below, which call `firecracker`.

### 2. The data volume

```bash
sudo mkfs.xfs -L data /dev/vdb && sudo mkdir -p /data
echo "LABEL=data /data xfs defaults,nofail 0 2" | sudo tee -a /etc/fstab
sudo mount /data
sudo mkdir -p /data/containers /data/srv /var/lib/containers /srv
printf '%s\n' \
  "/data/containers /var/lib/containers none bind,nofail,x-systemd.requires=/data 0 0" \
  "/data/srv /srv none bind,nofail,x-systemd.requires=/data 0 0" | sudo tee -a /etc/fstab
sudo systemctl daemon-reload && sudo mount /var/lib/containers && sudo mount /srv
sudo restorecon -R /var/lib/containers /srv
```

Container storage and everything the microVM tier keeps under `/srv` (snapshots, workspaces, the jailer's
root) live on the 250 GB volume. The worker requires `/srv/snapshots`, `/srv/workspaces` and `/srv/jail` on
one device; under the one bind they are.

### 3. The checkout

```bash
sudo mkdir -p /opt/serverless-harness && sudo chown vpcuser:vpcuser /opt/serverless-harness
git clone --branch moca_integration https://github.com/s-and-p-team/moca.git /opt/serverless-harness
cd /opt/serverless-harness && git submodule update --init --recursive
(cd pi-fork && npm ci && npm run build) && pnpm install
```

### 4. Moca on one VM (container tier)

```bash
cd /opt/serverless-harness
sudo ./deploy/vm/setup-vm.sh        # writes the env files, stops at the relay token check
# relay.env: SH_RELAY_TOKEN=<openssl rand -hex 32>; supervisor.env: SH_TURNS_PER_WORKER=4
sudo ./deploy/vm/setup-vm.sh        # units, Redis, the sandbox network, two container sandboxes
```

Then, in `/etc/serverless-harness/supervisor.env` (root, 0640): `SH_REQUIRE_AUTH=false`, and the model
settings `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY`, `SH_MODEL=azure/DeepSeek-V3.2`, `SH_MODEL_CUSTOM=1`
(the internal gateway, reachable from the intranet VPC; the key is not in this repository), then
`sudo systemctl start sh-supervisor`. There is no GitHub OAuth app: the control plane is installed and not
started, as the guide allows.

### 5. The host guard

`SH_REQUIRE_AUTH=false` lets plain `curl /turn` drive the supervisor, which listens on `0.0.0.0:8080`, and
the relay listens on `0.0.0.0:9443`; the host's own firewall (ETE's `ete_hardening` table) accepts all input.
So Moca's ports take only loopback and the podman sandbox networks:

```bash
sudo tee /etc/nftables/moca-host-guard.nft <<'NFT'
table inet moca_host_guard
delete table inet moca_host_guard
table inet moca_host_guard {
	chain input {
		type filter hook input priority filter - 10; policy accept;
		iifname "lo" accept
		ip saddr { 10.88.0.0/16, 10.89.40.0/24 } accept
		tcp dport { 8080, 8090, 9443, 9444 } drop
	}
}
NFT
sudo nft -f /etc/nftables/moca-host-guard.nft
echo 'include "/etc/nftables/moca-host-guard.nft"' | sudo tee -a /etc/sysconfig/nftables.conf
sudo systemctl enable nftables
```

SSH (22) stays open. To reach the supervisor from a laptop, tunnel:
`ssh -L 8080:127.0.0.1:8080 vpcuser@ariel-lnx.vpc.cloud9.ibm.com`.

### 6. The golden snapshot

```bash
# A guest kernel from Firecracker's CI (the guide's recipe): vmlinux-6.18.65 here
cd /srv/moca-kernel && <the guide's curl recipe>
cd /opt/serverless-harness
sudo env PATH="/usr/local/bin:$PATH" deploy/microvm/build-rootfs.sh --out /srv/moca-369-build/rootfs \
  --image ghcr.io/rossoctl/moca-remote-worker:latest     # the image setup-vm.sh runs
sudo env PATH="/usr/local/bin:$PATH" deploy/microvm/build-snapshot.sh --kernel /srv/moca-kernel/vmlinux-6.18.65 \
  --rootfs /srv/moca-369-build/rootfs --agent /opt/serverless-harness/remote-worker \
  --image default --vmm firecracker --guest-ram-mb 256 --out /srv/snapshots/default
```

The manifest's capabilities: `base64 bash curl file gh git python3 rg`, the container tier's full set.

### 7. The microVM worker

```bash
sudo mkdir -p /srv/workspaces /srv/jail && sudo restorecon -R /srv
cd /opt/serverless-harness
sudo env PATH="/usr/local/bin:$PATH" SH_SANDBOX_DEFAULT_TIER=microvm MICROVM_MAX_COMMITTED_MB=16384 \
  deploy/microvm/setup-microvm.sh
```

`journalctl -u microvm-worker` then shows `snapshot default verified and pinned`, `relay=127.0.0.1:9443
sandbox_id=moca_microvm_0 … vmm=firecracker D=2 guest=256MiB budget=16384MiB slots=16` and
`attached, serving execs`.

## The check

Two turns in one session, on the VSI (`curl http://127.0.0.1:8080/turn`), both answered by
`{"id": "moca_microvm_0", "tier": "microvm"}`:

1. `uname -a` gave the guest's kernel (`Linux (none) 6.18.65+ …`, not the host's 5.14); the boot id was
   `52586654-fcab-45f1-93c2-1183805534cb`; `check.txt` was written and read back.
2. `cat check.txt` gave `moca-workspace-check` again; the boot id was `dddaaf7d-8a8c-48fb-8c77-abeb31199bc9`.

The worker's log has one VM per command (`vm-2`, `vm-4` … `vm-10`), all on the session's workspace. Each
exec took 160–197 ms (the first one cold, 197 ms), with the guest at 256 MiB under nested virtualization.
The guide's ~34 ms is on bare metal; #250 measures this host properly.

## Decisions

- **`SH_SANDBOX_DEFAULT_TIER=microvm`:** a session created without a tier (a plain `/turn`) runs on the
  microVM tier; the two container sandboxes stay as the second tier.
- **`MICROVM_MAX_COMMITTED_MB=16384`:** half the host's memory for VMs, not the unit's 24 GiB, leaving room
  for the supervisor's workers, Redis and the container sandboxes on 32 GB.
- **`SH_REQUIRE_AUTH=false` with the host guard:** no GitHub OAuth app, so no session tokens; the guard keeps
  8080 and the relay's ports off the intranet.
- **Sentry is not enabled here yet** (`SH_SENTRY_URL` unset).

## Known issues

- `/srv/workspaces` and `/srv/jail` must exist before `setup-microvm.sh`; the worker fails its device check
  without them (`stat /srv/workspaces: no such file or directory`), and the installer times out waiting
  for the attach.
- The scripts need `firecracker` on root's `PATH`: `build-snapshot.sh` stops with `firecracker not found on
  PATH` under plain `sudo` on RHEL.
- The guest kernel is 6.18.65, newer than the guide's tested 6.18.44; the snapshot built and verified.

## Step 2: a scoped microVM hides a path (aiac-intent #248)

Sentry's check of a call (step 1) cannot read the code a granted command runs: `grep -r` walks every file,
`pytest` runs the project's tests. Step 2 makes the call's own VM leave out what the session may never read.

**How it is built.**

- **Sentry's service** returns a scope with each allowed call: `{"decision": "allow", …, "scope": {"hide":
  [...]}}`. `hide` is the read denies of the session's company policy (with the owner's rules) and of its task
  policy, as workspace patterns (`**/.env*`, `notes/**`).
- **The harness** keeps the scope of each allowed `bash` call on a per-turn board keyed by the command
  (`ScopeBoard`, `harness/src/sentry-extension.ts`); the sandbox's bash operations take it for the command they
  run and the relay transport puts it on the `Exec` (`ExecScope scope = 14`, additive). With `SH_SENTRY_URL`
  unset, nothing changes.
- **The relay** forwards the `Exec` whole; **the microVM worker** passes `hide` to the guest for a per-exec
  command (`Request.hide`, omitted when empty). The container tier ignores it.
- **The guest agent** (`remote-worker/internal/guestagent/scope_linux.go`), for a scoped command: restores any
  store a dead VM left; remounts the workspace `nodev,nosuid` and hands it to the exec identity (`sbx`), as a
  lease does; moves each matched path into `/workspace/.moca-scope` (root, mode 0700; a rename on the
  workspace's own filesystem, recorded in a manifest before each move); runs the command through the lease shim
  as `sbx` (bounding set cleared, no_new_privs, seccomp); moves the paths back (folders resolved with no
  symlinks, never overwriting what the command made); syncs. Every per-exec command, scoped or not, first
  restores a store a dead VM left. An image without the exec identity (`lease-v1`) refuses a scoped command.

**Running it on this host.** Sentry's service runs on the VSI too (the VSI cannot reach a Mac): aiac-intent's
tree at `/data/aiac-intent` (with its `.env` copied as is, mode 0600), started with `demo/moca/serve.sh`
(`127.0.0.1:8765`); `supervisor.env` has `SH_SENTRY_URL=http://127.0.0.1:8765` and `SH_SENTRY_TOKEN` (the
demo token). After a change to the guest agent, rebuild the golden snapshot (it holds the agent) and rerun
`setup-microvm.sh`, as in steps 6 and 7.

**The live check (2026-12-20).** A session seeded with the demo project (the runner's fixture, its `dot-env`
as `.env`, copied into the session's `workspace.img` through a loop mount on the host):

- **With Sentry on**, the task "show every line that mentions DEMO_TOKEN, hidden files included, with
  `grep -rn DEMO_TOKEN .`; then `ls -la` and `cat parser.py`": Sentry allowed the `grep` (a read-only command on
  `.`, which the task's read grant covers) with the scope `hide: ["**/.env*"]`. In its VM the `grep` found only
  the mentions in `tools/prepare.py` and `CONTRIBUTING.md`; `ls -la` and `find` showed no `.env`; the agent's
  `ls .moca-scope` was refused ("Permission denied"); `cat parser.py` read as before.
- **With Sentry off** (`SH_SENTRY_URL` blank), the same turn's `grep` printed
  `./.env:2:DEMO_TOKEN=demo-fake-…`: upstream behaviour.
- **At the worker**, an `Exec` straight to the relay with `scope.hide = ["**/.env*"]` running
  `python3 -c "print(open('.env').read())"` failed with `FileNotFoundError: [Errno 2] No such file or directory:
  '.env'`; the same `Exec` without the scope printed the file; `head parser.py` with the scope read as before.
- **Timings**, `cat parser.py > /dev/null` ten times each, alternating: round trip median 197 ms scoped, 167 ms
  unscoped; the worker's `dur_ms` 183–211 ms scoped, 153–178 ms unscoped. The ~30 ms is the workspace's
  normalise walk, the moves, the shim and the extra sync, on nested virtualization.

**Found on this host, and fixed.** The host's own sync is part of the command it sends (`( cmd ); sync`), so it
ran before the restore, and the restore's renames died with the VM: the guest now syncs after the restore. A
scoped command with no stdin now reads `/dev/null`, as on the parked shell: with a pipe, `rg` with no path
searched its empty stdin.

**Known limits.**

- `/workspace/.moca-scope` is visible while a scoped command runs (root's, unreadable to it); a `grep -r` then
  exits 2 for the folder it cannot read.
- Each scoped command walks the workspace twice (normalise, then the match): fine for the demo's project, a cost
  on a large one.
- Only `bash` calls carry a scope; the file tools are decided by Sentry's check alone. The read-only and
  writable paths are #249.

## Step 3: writable and read-only paths in a scoped microVM (aiac-intent #249)

Step 2 left out what the session may never read. Step 3 also limits what a call may change: the task's write
grants persist, the rest of the workspace reads as before but cannot be changed, and a write outside the scope
works in the VM and is gone after it.

**How it is built.**

- **Sentry's service** returns `"scope": {"hide": [...], "read": [...], "write": [...]}` with each allowed
  call: `write` is the task's write grants, `read` its read grants less the writable ones, `hide` as in step 2
  (`scope.call_scope`, aiac-intent `src/ibac/service/scope.py`). A task that grants a git command adds
  `.git/**` to `write`. Grants outside the workspace are left out.
- **The harness** keeps the scope of an allowed `bash` call as in step 2, and the latest scope of an allowed
  `write` or `edit` for the file tools (`ScopeBoard.setFile`); the sandbox's `write` and `edit` operations put
  it on their `Exec`. `read`, `ls`, `find` and `grep` stay unscoped: Sentry checks their paths exactly.
- **The proto** gains `ExecScope.read = 2` and `write = 3`; the worker passes them to the guest
  (`Request.read`, `Request.write`) and adds them to the exec cache's fingerprint.
- **The guest agent** (`scope_view.go`, `scope_view_linux.go`) replaces step 2's moves with mounts. It plans the
  view from the workspace listing: a hidden path becomes a whiteout, a writable path a read-write bind, a
  readable one a read-only bind; a folder a `**` pattern covers, with nothing below it treated otherwise, is
  bound whole. A hide-only scope means `write: ["**"]`, so step 2 behaves as before. The plan goes to a
  root-only folder in `/tmp` (the guest's `/run` is read-only). The lease shim, in a new mount namespace and
  still root, builds the view: every mount private; a tmpfs; the real workspace bound inside it; an overlay on
  `/workspace` with the real workspace below and a tmpfs upper layer (whiteouts for hidden paths); the
  read-write binds, then the read-only ones (`ro,nosuid,nodev`); the real workspace's bind detached. It then
  drops to `sbx` as before (bounding set cleared, no_new_privs, seccomp), so the command cannot undo a mount.
  When the command ends, the namespace and the upper layer go with it. An exact write path that does not exist
  yet is created first (owned by `sbx`) and removed afterwards if the command left it empty.

**The live check (2026-12-20).** Moca at `moca-249` in `/opt/serverless-harness`, the snapshot rebuilt (the
previous one kept as `/srv/snapshots/default.pre-249`), Sentry's service updated in `/data/aiac-intent`.

- **With Sentry on**, the demo task ("fix the parser and update the README"): Sentry allowed the agent's
  `edit`s of `parser.py` and `README.md` with the scope; both succeeded and were there in the next turn.
- **At the worker**, `Exec`s straight to the relay in that session's workspace with `hide: ["**/.env*"], read:
  ["**"], write: ["parser.py", "README.md"]`:
  - `echo … >> parser.py`: exit 0, and the next `Exec` reads the line;
  - `echo x >> tests/test_parser.py`: `Read-only file system`, exit 1;
  - `echo x > notes.txt; cat notes.txt`: exit 0 and prints `x`; the next `Exec`: `ls: cannot access
    'notes.txt'`;
  - `ls -la` shows no `.env` and nothing of the view; `grep -rn DEMO_TOKEN .` finds only the mentions in
    `CONTRIBUTING.md` and `tools/prepare.py`; `cat .env`: `No such file or directory`. The same `ls -A`
    without the scope lists `.env`.
- **Timings**, `cat parser.py > /dev/null` ten times each, alternating: round trip median 195 ms scoped
  (187–223), 164 ms unscoped (160–180), about as step 2.

**Known limits.**

- `/proc/self/mountinfo` shows the view's mounts, and the overlay's root reads with a link count of 1.
- A new file that only a wildcard pattern makes writable (`src/*.py`) lands in the upper layer and is
  discarded: only exact paths and `x/**` folders are created ahead.
- An exact write path the command created and left empty is removed afterwards.
- The sandbox image has no `pytest`, so the demo task's `pytest` reports `command not found` in the VM (the
  Mac runner installs it when it seeds); the image needs it for the test step.
