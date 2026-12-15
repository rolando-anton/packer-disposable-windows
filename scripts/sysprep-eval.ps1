# Reseal the image for OOBE first-boot, with a REAL /generalize.
#
# Runs sysprep from a PACKER PROVISIONER so its output and the Sysprep Panther
# logs stream to the packer console.
#
# Root cause of the appliance "Windows License is expired" (0xC004F00F):
# sysprep /generalize failed with 0x3cf2 and the old script silently fell back
# to an OOBE reseal WITHOUT /generalize -> non-generalized golden -> hardware-ID
# binding kept from the builder -> licensing Notification on the Fabric Studio
# KVM.
#
# sysprep's generalize-validate fails when a package is "installed for a user
# but not provisioned for all users". In practice the only offender on this
# image is Microsoft.DesktopAppInstaller (winget), which OOBE auto-updates to a
# newer version than the provisioned one. The fix is surgical:
#   - Remove ONLY per-user Store apps whose exact installed version is not in
#     the provisioned set (DesktopAppInstaller).
#   - DO NOT deprovision frameworks (VCLibs, UI.Xaml) or system packages: they
#     are provisioned as-is and must stay that way, otherwise THEY become
#     "installed but not provisioned" blockers (the mistake a broader cleanup
#     made).
# Then verify the generalize actually completed and make failure FATAL.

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

Write-Host '== Pre-sysprep cleanup (surgical: only unprovisioned per-user Store apps) =='

# 0) Stop + disable the servicing/Store background services. On a fresh Win11
#    eval these keep running (wuauserv/dosvc/bits downloading, AppXSvc/ClipSVC
#    staging Store apps). If any is active when sysprep runs the generalize
#    Appx pass, generalize churns one core for 40+ min and effectively hangs.
#    Stopping them makes generalize complete in minutes.
$svc = 'wuauserv','bits','dosvc','AppXSvc','ClipSVC','wlidsvc','InstallService'
foreach ($s in $svc) {
    try { Stop-Service -Name $s -Force -ErrorAction Stop; Write-Host "  stopped: $s" } catch { Write-Host "  (skip ${s}: $($_.Exception.Message))" }
}
foreach ($s in 'wuauserv','dosvc','InstallService') {
    try { Set-Service -Name $s -StartupType Disabled -ErrorAction Stop } catch {}
}
# Block Store auto-update + content delivery so nothing re-stages mid-generalize.
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
if (!(Test-Path $wu)) { New-Item -Path $wu -Force | Out-Null }
New-ItemProperty -Path $wu -Name 'NoAutoUpdate' -Value 1 -PropertyType DWord -Force | Out-Null
$st = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore'
if (!(Test-Path $st)) { New-Item -Path $st -Force | Out-Null }
New-ItemProperty -Path $st -Name 'AutoDownload' -Value 2 -PropertyType DWord -Force | Out-Null
Start-Sleep -Seconds 3

# 1) Uninstall OneDrive (classic per-user straggler).
foreach ($od in @("$Env:SystemRoot\SysWOW64\OneDriveSetup.exe","$Env:SystemRoot\System32\OneDriveSetup.exe")) {
    if (Test-Path $od) { try { Start-Process $od -ArgumentList '/uninstall' -Wait -ErrorAction Stop } catch {} }
}
Get-Process OneDrive -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# 2) Stop the shell/broker processes that keep Store apps "in use" so removal
#    does not fail with a sharing violation. They respawn; removal happens in
#    the gap.
$holders = 'StartMenuExperienceHost','ShellExperienceHost','SearchApp','SearchHost',
           'RuntimeBroker','TextInputHost','AppInstaller','WinStore.App','GameBar',
           'PhoneExperienceHost','Widgets','WidgetService'
foreach ($h in $holders) {
    Get-Process -Name $h -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Seconds 3

# 3) Remove ONLY per-user packages that are not frameworks, not system-signed,
#    and whose exact installed version is NOT provisioned. That is precisely the
#    "installed for a user but not provisioned" set that blocks generalize.
#    Frameworks (VCLibs/UI.Xaml) stay provisioned and untouched.
$provFFN = @((Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue).PackageName)
$removed = 0
Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object {
    -not $_.IsFramework -and
    -not $_.NonRemovable -and
    $_.SignatureKind -ne 'System' -and
    ($provFFN -notcontains $_.PackageFullName)
} | ForEach-Object {
    $fn = $_.PackageFullName
    try { Remove-AppxPackage -Package $fn -AllUsers -ErrorAction Stop; Write-Host "  removed(allusers): $fn"; $removed++ }
    catch {
        try { Remove-AppxPackage -Package $fn -ErrorAction Stop; Write-Host "  removed(user): $fn"; $removed++ }
        catch { Write-Host "  FAILED: $fn :: $($_.Exception.Message)" }
    }
}
Write-Host "Removed $removed unprovisioned per-user package(s)."

# Stop content-delivery re-install of consumer apps.
$cd = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'
if (!(Test-Path $cd)) { New-Item -Path $cd -Force | Out-Null }
New-ItemProperty -Path $cd -Name 'DisableWindowsConsumerFeatures' -Value 1 -PropertyType DWord -Force | Out-Null

# 4) Report any remaining installed-but-not-provisioned package (the exact
#    generalize blocker set) so the console shows we are clear before sysprep.
$provFFN = @((Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue).PackageName)
$blockers = Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object {
    -not $_.IsFramework -and -not $_.NonRemovable -and $_.SignatureKind -ne 'System' -and
    ($provFFN -notcontains $_.PackageFullName)
}
if ($blockers) {
    Write-Host 'WARNING - still installed-but-not-provisioned (potential blockers):'
    $blockers | ForEach-Object { Write-Host "  STILL PRESENT: $($_.PackageFullName)" }
} else {
    Write-Host 'No unprovisioned per-user Store apps remain (clear for generalize).'
}

# --- Run sysprep /generalize and WAIT ---
$common = @('/oobe', '/quiet', '/quit', "/unattend:$unattend")
Write-Host "Running: sysprep.exe /generalize $($common -join ' ')"
$p = Start-Process -FilePath $sysprep -ArgumentList (@('/generalize') + $common) -Wait -PassThru
$code = $p.ExitCode
Write-Host "sysprep.exe returned exit code: $code"

$genState = (Get-ItemProperty -Path 'HKLM:\SYSTEM\Setup\Status\SysprepStatus' -Name GeneralizationState -ErrorAction SilentlyContinue).GeneralizationState
Write-Host "GeneralizationState = $genState (7 = generalized OK)"

$errText = ''
if (Test-Path "$panther\setuperr.log") { $errText = (Get-Content "$panther\setuperr.log" -Raw) }
$hasErr = $errText -match '\[0x'

if ($code -ne 0 -or $hasErr) {
    Dump-PantherLogs
    throw "sysprep /generalize did NOT complete (exit=$code, setuperr=$([bool]$hasErr)). Build aborted so a non-generalized eval golden is never shipped."
}

Write-Host 'sysprep /generalize completed (setuperr clean).'
Write-Host 'Reseal complete; packer will power off via shutdown_command.'
