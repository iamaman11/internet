# INTERNET S2 Windows candidate

This is part of the existing S2 task in issue #16; no separate deployment plan.

The only supported installation root is `C:\internet`. Windows sing-box runs
under a single on-demand Task Scheduler task, `INTERNET-SingBox`. The Rust
`internet.exe` is short-lived; it does not supervise the dataplane. Windows bootstrap
registers the native task exactly once with SYSTEM identity, disabled initially,
with the existing native recovery trigger. The
normal `internet start` only starts that pre-existing verified task: it never
creates persistence, services or scheduler entries.

The candidate workflow emits `internet-windows-x64.zip`, `install.ps1` and
`release-receipt.json` (version, exact Git commit, CI run, both SHA-256 values).
The v0.2.9 installer resolves a stable Release tag through GitHub, verifies the
independently reported asset size and SHA-256 before extraction, and checks
the manifest version/commit plus actual CLI version. An explicit tag pins
the version. Offline `-PackagePath` may be paired with the independently
obtained `-ExpectedSha256`. The installer verifies every packaged file against
`manifest.json`, preserves `config/` and `state/`, refuses a foreign
installation root, never changes WARP, firewall, DNS or routes, and registers the on-demand task without starting it automatically. The first command is
`C:\internet\internet.exe status --json`. Without restored Vault configuration,
`NOT_CONFIGURED` is correct, **not** a functioning network.

Once a release is published, run the official `install.ps1` with the
same-tag GitHub Release or the offline `-PackagePath`. No Rust, Git or GitHub
CLI is necessary on the target Windows.

## Existing native Vault, no new secret service

Restore the existing native Vault at C:\vault using its supported full backup.
The confirmed Windows CLI supports `doctor --json`, `inspect NAME --json` and
`run-stdin --field value --json NAME -- COMMAND...`.
The existing record internet.vm.dataplane-auth has field value, described metadata
and resource identity 2639d7c9-89f1-4381-a8b2-e1c3c69ef0d6.
The restore script verifies the local Vault and metadata card before requesting
the selected field. Vault directly pipes it to the native Rust restore child.
No credentials are exported to PowerShell, command arguments, or temporary files.
The native Rust renderer validates the existing auth schema, derives Reality
public keys and restores the two selectors and chosen apps with TUN inactive.
The script independently verifies actual native configuration and Task state.
No Python, Git, Rust or Ubuntu is required on the target Windows.

Before installation, obtain the current IPv4 by authenticated Vultr readback of
the exact VM identity above; pass it as the non-secret VmIpv4 parameter. Do not
reuse a historical IP or infer the provider identity from DNS. The actual
native Vault child invocation and HTTPS egress remain physical acceptance
checks. CI uses a separate disposable contract double (not distributed) to
test the exact Vault argv, unavailable/locked/foreign record, false success,
native child stdin and independent readback of all 23 canonical apps.

## Moving to a fresh Windows installation

The existing Vault is transferred **separately**. INTERNET does **not**
encrypt, export or upload its contents, and there is no GitHub secret backup.
The repository and Release are the canonical software source. The operator
explicitly authorized publication of the **non-secret** recovery snapshot at
`settings/internet-settings.json` (29 November 2026; 23 selected EXE paths).
It is included in every newly built Release, verified by the installer manifest,
and copied to `C:\internet\settings\internet-settings.json`. Some public EXE
paths identify the original Windows username. No credentials or private keys
are included.

When Windows settings change, export an updated snapshot and publish it through
the normal reviewed GitHub workflow before replacing the old Windows:

```powershell
& 'C:\internet\internet.exe' backup export 'D:\internet-settings-transfer' --json
& 'C:\internet\internet.exe' backup verify 'D:\internet-settings-transfer' --json
```

The exported directory contains exactly `internet-settings.json`: two selectors,
the saved Windows TUN state and all Selected Applications identities. It does **not** contain
the native sing-box credentials, the Windows/Ubuntu WireGuard runtime private
keys, or the Vault. An absolute EXE path may change on the new Windows; the
backup verifier counts these paths for review rather than silently redirecting
traffic to a same-named executable. The GitHub snapshot is a **versioned
recovery snapshot**, not continuous synchronization with the running machine.

On the new Windows, as administrator:

1. Transfer the existing native C:\vault separately by its supported full
   backup/restore procedure; check its doctor and metadata-only inspect.
2. Obtain the current public VM IPv4 by authenticated Vultr readback.
3. Download the official matching Release installer, run as administrator:

```powershell
.\install.ps1 -ReleaseTag v0.2.9 -VmIpv4 '<verified-current-VM-IPv4>'
```

The single installer invocation verifies the package, installs the native
binaries, and calls the packaged restore script with GitHub settings. No
network process starts. For a previously installed but unconfigured host,
the same command completes restore on the unchanged install. For offline
installation supply -PackagePath and the independently verified -ExpectedSha256.
A non-default existing native Vault executable can be specified by absolute
-VaultCli. No additional Vault storage or encryption is introduced.
An install without VmIpv4 deliberately installs files only, not a configured
network. If restore fails, the verified installed files remain; inspect state
before attempting further actions.

Do not repeat the bootstrap blindly after an interrupted restore. If native
configuration now exists, inspect it and continue with `internet restore`
only after verifying ownership; the script refuses to overwrite it.

Explicitly run `internet start`, test HTTPS/VM IPv4, and activate
`internet tun on` if the saved mode requires it. INTERNET does not require
WindowsAdminMCP, a remote-control process, or an active control connection
to start, change Windows mode, or recover its own dataplane. Remote callers
are responsible for their own connection continuity during explicit network
changes. New TUN configurations exclude only the upstream VM IPv4 to avoid
a routing loop. Existing v0.2.8 exclusions remain readable; a normal OFF/ON
transition generates the new native graph. No extra autonomous mode. Review exact EXE paths in menu item 2 before enabling
Selected Applications. WSL kernel WireGuard needs its **separately restored
native runtime keys**, current NAT peer/firewall provisioning (`internet wsl
sync` while Windows Task is stopped), and an independent `wsl tun on` check;
this first migration entry point does not claim to re-provision those keys or
automatically activate WSL TUN. A clean second-host physical test remains open.

No backup + no Vault means `NOT_CONFIGURED`, not automatic regeneration.

Desktop is loopback-only on 2080. The WSL listener is authenticated on port 2081.
At explicit `internet start`, the native adapter discovers the current WSL NAT
gateway, binds only that Windows interface, and installs/updates exactly one
application-owned inbound firewall rule restricted to the observed WSL IPv4.
No other ports, host routes, WARP or control resources are changed. An absent
WSL instance keeps 2081 on loopback without opening a firewall rule. The
actual WSL-to-Windows connection is checked separately; a TCP connection alone
does not prove the remote egress.
No firewall or NAT modification is permitted as a silent workaround.

## Acceptance boundary

No S2 `PHYSICAL_PASS` until the packaged EXE is installed on the actual
Windows host, native Task Scheduler works after CLI exit, each route's egress
and selectors are verified, repeat install NOOP, failed update rolls back,
Vault-backed scoped restore succeeds, and real HTTPS egress is confirmed without any required remote-control client.
Actual clean Windows reinstall on a second host remains NOT_TESTED.

## WSL WireGuard desired state after Ubuntu restart

After updating the verified Windows `internet.exe`, a successful
`internet wsl tun on` installs INTERNET's one-shot Ubuntu boot hook and saves
`desired_state=ON` only **after** a real handshake, guest routes/DNS/IPv6
readback and native HTTPS egress verification. Repeating ON against an already
verified live tunnel also arms boot restoration, without rebuilding Windows.
`internet wsl tun off` persists `desired_state=OFF` first; OFF survives a
subsequent Ubuntu restart.

Only the INTERNET-owned `[boot] command` entry in `/etc/wsl.conf` is added;
an existing foreign boot command is a hard conflict, not overwritten. The
boot hook invokes a detached, bounded **one-shot** Ubuntu process using the
same native guest WireGuard implementation. It creates no new service,
Windows Task Scheduler task, Windows sing-box, controller, or secret store.
The current `systemd=true` and DNS policy are preserved.

On cold Ubuntu boot the one-shot action reads the existing native Windows
endpoint/peer and WSL selection without modifying them, verifies current NAT
peer identity and DNS ownership, probes a real WireGuard handshake, applies
only its owned Ubuntu routes, and requires IPv4 HTTPS (matching the configured
VM address for DIRECT). Failures leave Ubuntu NAT unchanged, or roll back
owned changes. No silent Windows restart, firewall change, WSL instance
shutdown, or repeated background retry occurs. Check the separate saved
state, actual live state and last boot result using `internet wsl tun status
--json`; a saved ON alone is **not** a physical egress proof.

Changes to the Linux boot policy take effect at the **next natural Ubuntu
start**. Installing an EXE does not start or terminate Ubuntu. The first
successful explicit ON with the updated EXE is the one-time hook enrollment.
