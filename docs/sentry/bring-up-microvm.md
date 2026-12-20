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
