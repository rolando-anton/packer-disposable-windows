# Reseal the image for OOBE first-boot, with a REAL /generalize.
#
# Runs sysprep from a PACKER PROVISIONER (not from shutdown_command) so its
# output and the Sysprep Panther logs are streamed to the packer console.
#
# Root-cause fix (2026-12-15): sysprep /generalize was failing with 0x3cf2
# ("package was installed for a user but not provisioned") because of OneDrive
# and provisioned Store Appx packages. The previous version then fell back to an
# OOBE reseal WITHOUT /generalize and still shipped the image -> the golden was
# NOT generalized, kept the builder's hardware binding, and on a different
# hypervisor (Fabric Studio KVM) surfaced as licensing error 0xC004F00F /
# "Windows License is expired".
#
# This version:
#   1. Removes the Appx packages that block /generalize BEFORE sysprep.
#   2. Verifies the generalize actually completed (GeneralizationState == 7 and
#      a clean setuperr.log), not just sysprep.exe's exit code.
#   3. Makes a failed generalize FATAL (no silent non-generalized fallback), so
#      a broken eval golden can never ship unnoticed again.

$ErrorActionPreference = 'Stop'
$sysprep  = Join-Path $Env:SystemRoot 'System32\Sysprep\sysprep.exe'
$unattend = 'C:\Windows\packer\unattended.xml'
$panther  = Join-Path $Env:SystemRoot 'System32\Sysprep\Panther'

function Dump-PantherLogs {
    Write-Host '===== Sysprep Panther setuperr.log ====='
    if (Test-Path "$panther\setuperr.log") { Get-Content "$panther\setuperr.log" }
    Write-Host '===== Sysprep Panther setupact.log (tail 120) ====='
    if (Test-Path "$panther\setupact.log") { Get-Content "$panther\setupact.log" -Tail 120 }
}

# --- 1. Strip the Appx/OneDrive packages that make /generalize fail (0x3cf2) ---
Write-Host '== Pre-sysprep Appx cleanup (fixes generalize 0x3cf2) =='

Write-Host 'Uninstalling OneDrive...'
foreach ($od in @("$Env:SystemRoot\SysWOW64\OneDriveSetup.exe","$Env:SystemRoot\System32\OneDriveSetup.exe")) {
    if (Test-Path $od) {
        try { Start-Process $od -ArgumentList '/uninstall' -Wait -ErrorAction Stop } catch {}
    }
}
# Kill any lingering OneDrive and remove its leftover per-user staging
Get-Process OneDrive -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

Write-Host 'Removing per-user Appx packages (the usual 0x3cf2 culprits)...'
Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | ForEach-Object {
    $pkg = $_.PackageFullName
    try { Remove-AppxPackage -Package $pkg -AllUsers -ErrorAction Stop; Write-Host "  removed (allusers): $pkg" }
    catch {
        try { Remove-AppxPackage -Package $pkg -ErrorAction Stop; Write-Host "  removed: $pkg" }
        catch { Write-Host "  skip (in use): $pkg" }
    }
}

Write-Host 'Removing provisioned Appx packages...'
Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | ForEach-Object {
    $pn = $_.PackageName
    try { Remove-AppxProvisionedPackage -Online -PackageName $pn -ErrorAction Stop; Write-Host "  deprovisioned: $pn" }
    catch { Write-Host "  skip provisioned: $pn" }
}

# Stop the content-delivery re-install of consumer apps so they don't reappear
$cd = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'
if (!(Test-Path $cd)) { New-Item -Path $cd -Force | Out-Null }
New-ItemProperty -Path $cd -Name 'DisableWindowsConsumerFeatures' -Value 1 -PropertyType DWord -Force | Out-Null

# --- 2. Run sysprep /generalize and WAIT ---
$common = @('/oobe', '/quiet', '/quit', "/unattend:$unattend")
Write-Host "Running: sysprep.exe /generalize $($common -join ' ')"
$p = Start-Process -FilePath $sysprep -ArgumentList (@('/generalize') + $common) -Wait -PassThru
$code = $p.ExitCode
Write-Host "sysprep.exe returned exit code: $code"

# sysprep.exe can return 0 while /generalize actually bailed. Trust the
# in-registry GeneralizationState and setuperr.log, not the exit code alone.
$genState = (Get-ItemProperty -Path 'HKLM:\SYSTEM\Setup\Status\SysprepStatus' -Name GeneralizationState -ErrorAction SilentlyContinue).GeneralizationState
Write-Host "GeneralizationState = $genState (7 = generalized OK)"

$errText = ''
if (Test-Path "$panther\setuperr.log") { $errText = (Get-Content "$panther\setuperr.log" -Raw) }
$hasErr = $errText -match '\[0x'   # Panther logs real failures as [0x....]

if ($code -ne 0 -or $genState -ne 7 -or $hasErr) {
    Dump-PantherLogs
    throw "sysprep /generalize did NOT complete (exit=$code, GeneralizationState=$genState, setuperr=$([bool]$hasErr)). Build aborted so a non-generalized eval golden is never shipped."
}

Write-Host 'sysprep /generalize completed (GeneralizationState=7, setuperr clean).'
Write-Host 'Reseal complete; packer will power off via shutdown_command.'
