# Native Windows Vault owns credentials; Rust owns all config and routing.
[CmdletBinding()]
param(
    [string]$SettingsDirectory = 'C:\internet\settings',
    [Parameter(Mandatory)][string]$VmIpv4,
    [string]$VaultCli = 'C:\vault\vault.exe'
)
$ErrorActionPreference = 'Stop'
$exe = 'C:\internet\internet.exe'
$config = 'C:\internet\config\sing-box.json'
$marker = 'C:\internet\.internet-owned'

if (-not (Test-Path -LiteralPath $exe -PathType Leaf) -or
    -not (Test-Path -LiteralPath $marker -PathType Leaf) -or
    (Get-Content -LiteralPath $marker -Raw).Trim() -cne 'iamaman11/internet:s2-windows-x64') {
    throw 'INTERNET_OWNED_INSTALL_REQUIRED'
}
if (-not (Test-Path -LiteralPath $SettingsDirectory -PathType Container)) {
    throw 'RESTORE_SETTINGS_DIRECTORY_NOT_FOUND'
}
$address = $null
if (-not [Net.IPAddress]::TryParse($VmIpv4, [ref]$address) -or
    $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
    $address.ToString() -cne $VmIpv4) {
    throw 'RESTORE_VM_IPV4_INVALID'
}
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'INTERNET_ADMIN_REQUIRED'
}

# Verification does not require native config, a running WSL distro or network.
$verifiedJson = & $exe backup verify $SettingsDirectory --json
if ($LASTEXITCODE -ne 0) { throw 'RESTORE_SETTINGS_BACKUP_INVALID' }
$verified = $verifiedJson | ConvertFrom-Json -ErrorAction Stop
if ($verified.ok -ne $true -or $verified.contains_secrets -ne $false -or
    $verified.network_mutation -cne 'NONE') {
    throw 'RESTORE_SETTINGS_BACKUP_UNVERIFIED'
}
if (Test-Path -LiteralPath $config) {
    # An interrupted prior restore must be inspected, not silently replaced.
    throw 'RESTORE_CONFIG_ALREADY_PRESENT_USE_NATIVE_RESTORE'
}
$task = Get-ScheduledTask -TaskName 'INTERNET-SingBox' -TaskPath '\' -ErrorAction Stop
if ([string]$task.State -ne 'Disabled') { throw 'RESTORE_REQUIRES_STOP' }

# Verify the existing Vault card using its documented metadata-only commands.
# No auth values enter PowerShell, process arguments, files or logs.
if (-not [IO.Path]::IsPathFullyQualified($VaultCli) -or
    -not (Test-Path -LiteralPath $VaultCli -PathType Leaf)) {
    throw 'RESTORE_NATIVE_VAULT_NOT_FOUND'
}
if ((Get-Item -LiteralPath $VaultCli).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'RESTORE_VAULT_EXECUTABLE_REPARSE_FORBIDDEN'
}
$doctor = & $VaultCli doctor --json 2>$null
if ($LASTEXITCODE -ne 0) { throw 'RESTORE_VAULT_NOT_HEALTHY' }
try { $health = $doctor | ConvertFrom-Json -ErrorAction Stop }
catch { throw 'RESTORE_VAULT_DOCTOR_RESPONSE_INVALID' }
if ($health.ok -ne $true -or $health.result.healthy -eq $false) {
    throw 'RESTORE_VAULT_NOT_HEALTHY'
}
$record = 'internet.vm.dataplane-auth'
$cardJson = & $VaultCli inspect $record --json 2>$null
if ($LASTEXITCODE -ne 0) { throw 'RESTORE_VAULT_RECORD_UNAVAILABLE' }
try { $card = $cardJson | ConvertFrom-Json -ErrorAction Stop }
catch { throw 'RESTORE_VAULT_CARD_INVALID' }
$m = $card.result
if ($card.ok -ne $true -or $m.name -cne $record -or
    $m.archived -ne $false -or $m.metadata_state -cne 'described' -or
    $m.resource -cne '2639d7c9-89f1-4381-a8b2-e1c3c69ef0d6' -or
    $m.provider -cne 'local' -or $m.purpose -cne 'dataplane-auth' -or
    $m.projects -cnotcontains 'internet' -or
    $m.fields -cnotcontains 'value') {
    throw 'RESTORE_VAULT_CARD_MISMATCH'
}
# Confirmed native contract: Vault launches the trusted child and pipes
# exactly the chosen field. Never print the Vault/child response; independently
# read back the actual native state rather than relying on wrapper JSON shape.
& $VaultCli run-stdin --field value --json $record -- $exe restore $SettingsDirectory --auth-stdin $VmIpv4 --json 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'RESTORE_VAULT_CHILD_FAILED_INSPECT_STATE_BEFORE_RETRY'
}
$restoredJson = & $exe restore verify $SettingsDirectory $VmIpv4 --json
if ($LASTEXITCODE -ne 0) { throw 'RESTORE_NATIVE_READBACK_FAILED_INSPECT_STATE' }
$restored = $restoredJson | ConvertFrom-Json -ErrorAction Stop
if ($restored.ok -ne $true -or $restored.managed_tun_restored -ne $false -or
    $restored.native_check -cne 'PASS' -or $restored.network_mutation -cne 'NONE') {
    throw 'RESTORE_INACTIVE_STATE_UNVERIFIED'
}
Write-Output 'INTERNET_RESTORE=PASS'
Write-Output 'NETWORK_ACTIVATION=NONE'
Write-Output "EXACT_APP_PATHS_TO_REVIEW=$($restored.exact_paths_to_review)"
Write-Output 'NEXT_ACTION=C:\internet\internet.exe start; verify native HTTPS; then enable TUN explicitly if required'
