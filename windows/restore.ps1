# Restore INTERNET on a fresh Windows host after the existing WSL Vault was
# transferred separately. Only the Rust CLI owns native configuration/state.
[CmdletBinding()]
param(
    [string]$SettingsDirectory = 'C:\internet\settings',
    [Parameter(Mandatory)][string]$VmIpv4,
    [string]$VaultCli = '/home/bose/projects/secret-vault/bin/secret-vault',
    [string]$WslDistribution = 'Ubuntu'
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
if ($VaultCli -cnotmatch '^/[A-Za-z0-9_./-]+$' -or $VaultCli.Contains('..') -or
    $WslDistribution -cnotmatch '^[A-Za-z0-9_.-]{1,64}$') {
    throw 'RESTORE_VAULT_LOCATION_INVALID'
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
if ([string]$task.State -eq 'Running') { throw 'RESTORE_REQUIRES_STOP' }
$wsl = Join-Path $env:SystemRoot 'System32\wsl.exe'
if (-not (Test-Path -LiteralPath $wsl -PathType Leaf)) { throw 'RESTORE_WSL_NOT_INSTALLED' }

# Vault remains its own owner and was restored independently by the operator.
# Run-file creates the short-lived credential file in WSL and removes it on
# exit. No secrets enter GitHub, a PowerShell variable, stdout or arguments.
$doctor = & $wsl -d $WslDistribution -- $VaultCli doctor --json 2>$null
if ($LASTEXITCODE -ne 0) { throw 'RESTORE_VAULT_NOT_HEALTHY' }
try {
    $doctorResult = $doctor | ConvertFrom-Json -ErrorAction Stop
    if ($doctorResult.ok -ne $true -or $doctorResult.result.healthy -ne $true) {
        throw 'RESTORE_VAULT_NOT_HEALTHY'
    }
} catch {
    throw 'RESTORE_VAULT_NOT_HEALTHY'
}

$configured = @(& $wsl -d $WslDistribution -- /usr/bin/env "INTERNET_VM_IPV4=$VmIpv4" `
    $VaultCli run-file --require-complete --suffix .json `
    internet.vm.dataplane-auth INTERNET_VM_AUTH_FILE -- `
    /usr/bin/python3 /mnt/c/internet/windows/configure_from_vault.py 2>$null)
if ($LASTEXITCODE -ne 0 -or $configured -notcontains 'WINDOWS_NATIVE_CONFIGURE=CODE_PASS') {
    throw 'RESTORE_VAULT_CONFIGURE_FAILED_CHECK_NATIVE_CONFIG_BEFORE_RETRY'
}

$restoredJson = & $exe restore $SettingsDirectory --json
if ($LASTEXITCODE -ne 0) { throw 'RESTORE_SETTINGS_FAILED_CHECK_NATIVE_CONFIG_BEFORE_RETRY' }
$restored = $restoredJson | ConvertFrom-Json -ErrorAction Stop
if ($restored.ok -ne $true -or $restored.managed_tun_restored -ne $false) {
    throw 'RESTORE_INACTIVE_STATE_UNVERIFIED'
}
Write-Output 'INTERNET_RESTORE=PASS'
Write-Output 'NETWORK_ACTIVATION=NONE'
Write-Output "EXACT_APP_PATHS_TO_REVIEW=$($restored.exact_paths_to_review)"
Write-Output 'NEXT_ACTION=C:\internet\internet.exe start; verify native HTTPS; then enable TUN explicitly if required'
