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
The v0.2.8 installer resolves a stable Release tag through GitHub, verifies the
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

## Existing secret store, no new secret service

With WSL Ubuntu and the **full** portable Secret Vault folder (including
`vault/` and `keys/`) restored to its existing path, use the vault's
`doctor`/`status`/`inspect`/`verify` before binding credentials.
Before the Vault-backed configuration step, obtain the **current IPv4** by
authenticated Vultr readback of the exact INTERNET VM UUID and supply it as
INTERNET_VM_IPV4 to the trusted child. A missing/private/invalid IPv4 fails
closed; no previous VM address is embedded in the renderer or Rust validator.
The four native outbound endpoints must match one public IPv4. This input is
configuration (not a secret), not a new discovery service or state store.

The trusted child `windows/configure_from_vault.py` consumes the existing
`internet.vm.dataplane-auth` record through `secret-vault run-file`;
it hands native configuration via stdin directly to `internet.exe configure
--stdin`. Never display the generated native JSON or pipe it through a
user-visible log. It is necessary to verify `miu.alegria.by` TLS and all
12 selector routes physically after configuration.

## Native auth renderer (v0.2.8 development)

The native Rust CLI now accepts the existing strict `internet-vm-auth-v1`
record on protected stdin via
`restore <directory> --auth-stdin <verified-public-ipv4>`.
This is an internal trusted-child boundary, not a manual secret export step.
It validates the saved settings first, requires the existing native Task to be
disabled and no previous configuration, derives only Reality public keys using
a pinned standard Curve25519 library, validates the address, and restores both
configuration and selected apps with TUN inactive using the existing owners.
An interrupted or repeated fresh restore is explicitly refused.
The disposable Windows package CI compares the whole installed config with the
previous Python reference using ephemeral fixture auth. The Windows Vault
invocation contract is still unverified; this renderer alone does **not**
make the old restore script independent of WSL. The old bridge remains only
until the native Vault contract is confirmed. Do not publish v0.2.8 as a
complete native migration release before that integration passes.
Windows restore CI runs the installed CLI with a native-only PATH;
Python creates fake auth and independently compares output. This does not
claim that the real native Vault has been tested.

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

1. Download the official `install.ps1` and matching Release ZIP from GitHub,
   or use `install.ps1 -PackagePath <verified-local-zip>` offline. Installation
   leaves Windows TUN and the sing-box Task **inactive**.
2. Restore your existing WSL Ubuntu/Secret Vault using its own supported
   procedure, including `vault/` and `keys/`. Ensure its `doctor --json` reports
   healthy. This is not done by INTERNET and requires your separately carried
   Vault backup.
3. Obtain the *current* public INTERNET VM IPv4 from an authenticated Vultr
   readback of the exact VM identity; never infer it from a historical IP.
4. Run the thin orchestration script from the verified installation; it uses
   the GitHub-packaged settings automatically:

```powershell
& 'C:\internet\windows\restore.ps1' -VmIpv4 '<current-VM-IPv4>'
```

The script verifies settings with the Rust CLI **before** invoking the Vault,
then invokes the existing `secret-vault run-file --require-complete` with the
trusted Python child, calls Rust `configure --stdin` and `restore`, and returns
`INTERNET_RESTORE=PASS` only after the inactive settings readback. Credentials
never enter PowerShell, CLI arguments, GitHub or the settings backup. For a
Vault installed in another location, supply `-VaultCli <absolute-WSL-path>`;
if the distro is not named `Ubuntu`, supply `-WslDistribution <name>`.
To restore a newer externally saved snapshot instead of the GitHub-packaged
one, use `-SettingsDirectory <directory>` explicitly.

Do not repeat the bootstrap blindly after an interrupted restore. If native
configuration now exists, inspect it and continue with `internet restore`
only after verifying ownership; the script refuses to overwrite it.

Only **after** confirming the independent control route, explicitly run
`internet start`, test HTTPS/VM IPv4, and activate `internet tun on` if the
saved mode requires it. Review exact EXE paths in menu item 2 before enabling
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
Vault-backed scoped restore succeeds, and OpenAI control stays connected.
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
