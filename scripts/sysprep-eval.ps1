# Pre-sysprep preparation for an Enterprise *Eval* golden.
#
# This script does NOT run sysprep. The actual reseal runs from the builder's
# shutdown_command as:
#   Sysprep.exe /generalize /oobe /shutdown /unattend:C:\Windows\packer\unattended.xml
# so sysprep performs the reseal AND the power-off itself. That is the only
# capture that leaves the disk in the correct generalized state:
#   SetupType=2, CmdLine=oobe\windeploy.exe, State.ini=IMAGE_STATE_GENERALIZE_RESEAL_TO_OOBE,
#   Sysprep_succeeded.tag present.
# Running sysprep in a provisioner (or with /quit) is wrong: /quit leaves
# SetupType=0 (the clone boots straight to the desktop, SID + eval NOT reset),
# and a /shutdown in a provisioner powers the VM off mid-run and fails the build.
#
# Why this prep is needed (two generalize failures this guards against):
#   1) 0x3cf2 at generalize-validate: a per-user Store app is "installed for a
#      user but not provisioned for all users" (OneDriveSync, DesktopAppInstaller).
#      Remove ONLY per-user packages that are not frameworks, not system-signed,
#      and not in the provisioned set. Deprovisioning frameworks/system packages
#      makes THEM the blockers.
#   2) multi-hour generalize hang: the PnP generalize pass tears down the NIC, so
#      every later network provider (iphlpsvc/dmenrollengine/nlmsprep/slc) blocks
#      on serial timeouts. The fix is in the unattend
#      (Microsoft-Windows-PnpSysprep / PersistAllDeviceInstalls=true); this script
#      hard-requires it so the build fails fast if the unattend is wrong.
#
# Does NOT touch the RearmWindowsEval scheduled task or SetupComplete.cmd: those
# are the boot-time eval-rearm mechanism and must survive into the golden.

$ErrorActionPreference = 'Continue'
$unattend = 'C:\Windows\packer\unattended.xml'

Write-Host '== MDM / dmenroll neutralization (belt-and-suspenders for generalize) =='
try { Get-ScheduledTask -TaskPath '\Microsoft\Windows\EnterpriseMgmt\*' -ErrorAction SilentlyContinue | Disable-ScheduledTask -ErrorAction SilentlyContinue | Out-Null } catch {}
foreach ($s in 'dmwappushservice','DmEnrollmentSvc') { try { Stop-Service $s -Force -EA Stop } catch {}; try { Set-Service $s -StartupType Disabled -EA Stop } catch {} }
$mdm='HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM'
if(!(Test-Path $mdm)){New-Item $mdm -Force|Out-Null}; New-ItemProperty $mdm -Name DisableRegistration -Value 1 -PropertyType DWord -Force|Out-Null

Write-Host '== Stop servicing/Store background services so nothing re-stages mid-generalize =='
$svc='wuauserv','bits','dosvc','AppXSvc','ClipSVC','wlidsvc','InstallService'
foreach($s in $svc){ try{Stop-Service $s -Force -EA Stop; Write-Host "  stopped: $s"}catch{Write-Host "  (skip ${s})"} }
foreach($s in 'wuauserv','dosvc'){ try{Set-Service $s -StartupType Disabled -EA Stop}catch{} }
$wu='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'; if(!(Test-Path $wu)){New-Item $wu -Force|Out-Null}
New-ItemProperty $wu -Name NoAutoUpdate -Value 1 -PropertyType DWord -Force|Out-Null
$st='HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore'; if(!(Test-Path $st)){New-Item $st -Force|Out-Null}
New-ItemProperty $st -Name AutoDownload -Value 2 -PropertyType DWord -Force|Out-Null
Start-Sleep 3

Write-Host '== Pre-sysprep cleanup (surgical: only unprovisioned per-user Store apps) =='
foreach($od in @("$Env:SystemRoot\SysWOW64\OneDriveSetup.exe","$Env:SystemRoot\System32\OneDriveSetup.exe")){ if(Test-Path $od){try{Start-Process $od -ArgumentList '/uninstall' -Wait -EA Stop}catch{}} }
Get-Process OneDrive -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue
$holders='StartMenuExperienceHost','ShellExperienceHost','SearchApp','SearchHost','RuntimeBroker','TextInputHost','AppInstaller','WinStore.App','GameBar','PhoneExperienceHost','Widgets','WidgetService'
foreach($h in $holders){ Get-Process -Name $h -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue }
Start-Sleep 3
$provFFN=@((Get-AppxProvisionedPackage -Online -EA SilentlyContinue).PackageName); $removed=0
Get-AppxPackage -AllUsers -EA SilentlyContinue | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable -and $_.SignatureKind -ne 'System' -and ($provFFN -notcontains $_.PackageFullName) } | ForEach-Object {
  $fn=$_.PackageFullName
  try{Remove-AppxPackage -Package $fn -AllUsers -EA Stop; Write-Host "  removed: $fn"; $removed++}catch{try{Remove-AppxPackage -Package $fn -EA Stop; Write-Host "  removed(user): $fn"; $removed++}catch{Write-Host "  FAILED: $fn"}}
}
Write-Host "Removed $removed unprovisioned per-user package(s)."
$cd='HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; if(!(Test-Path $cd)){New-Item $cd -Force|Out-Null}
New-ItemProperty $cd -Name DisableWindowsConsumerFeatures -Value 1 -PropertyType DWord -Force|Out-Null

$provFFN=@((Get-AppxProvisionedPackage -Online -EA SilentlyContinue).PackageName)
$blockers=Get-AppxPackage -AllUsers -EA SilentlyContinue | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable -and $_.SignatureKind -ne 'System' -and ($provFFN -notcontains $_.PackageFullName) }
if($blockers){ Write-Host 'WARNING - still installed-but-not-provisioned:'; $blockers|ForEach-Object{Write-Host "  STILL PRESENT: $($_.PackageFullName)"} } else { Write-Host 'No unprovisioned per-user Store apps remain (clear for generalize).' }

# Hard-require the unattend NIC-persist flag, or the shutdown_command generalize
# would hang for hours on the PnP NIC teardown.
$uatext = Get-Content $unattend -Raw -EA SilentlyContinue
if ($uatext -notmatch 'PersistAllDeviceInstalls>\s*true') {
    throw "unattend ($unattend) missing PersistAllDeviceInstalls=true; aborting (generalize would hang on the PnP NIC teardown)."
}

# Clear any stale Panther logs so the shutdown_command sysprep run starts clean.
$panther = Join-Path $Env:SystemRoot 'System32\Sysprep\Panther'
Remove-Item "$panther\setupact.log","$panther\setuperr.log" -Force -EA SilentlyContinue
Write-Host 'Cleanup done. sysprep /generalize /oobe /shutdown will run from shutdown_command.'
