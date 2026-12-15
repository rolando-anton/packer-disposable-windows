# Reseal the image for OOBE first-boot with a REAL /generalize.
#
# Runs from a PACKER PROVISIONER so sysprep output + the Sysprep Panther logs
# stream to the packer console.
#
# Root cause of the appliance "Windows License is expired" (0xC004F00F):
# sysprep /generalize never completed, so the golden kept its builder hardware
# binding -> licensing Notification on the Fabric Studio KVM clones.
#
# Two independent failures were fixed (2026-12-15):
#   1) 0x3cf2 "installed for a user but not provisioned": a few per-user Store
#      apps (OneDriveSync, DesktopAppInstaller, ...) block generalize-validate.
#      Fix = surgical cleanup: remove ONLY per-user packages that are not
#      frameworks, not system-signed, and not in the provisioned set. Do NOT
#      deprovision frameworks (VCLibs/UI.Xaml) or system packages, or THEY
#      become the blockers.
#   2) multi-minute/hours HANG in the generalize providers. The real cause is
#      the PnP generalize pass (sppnp) tearing down the NIC mid-phase; every
#      subsequent network-touching provider (iphlpsvc, dmenrollengine, nlmsprep,
#      slc, ...) then blocks on serial network timeouts. Fix lives in the
#      unattend: Microsoft-Windows-PnpSysprep / PersistAllDeviceInstalls=true
#      (see autounattend/sysprep/unattended.xml) keeps the NIC, so generalize
#      completes in ~30s. For a builder-KVM -> appliance-KVM (same virtio) golden
#      persisting device installs is also desirable. This script hard-requires
#      that flag and aborts if it is missing.
#
# Authoritative success = sysprep exit 0 AND GeneralizationState=7. The
# "BCD: BiUpdateEfiEntry/BiExport* ... c000000d" lines in setuperr are a benign
# BCD->EFI NVRAM export warning on this qemu/OVMF build and are NOT fatal.

$ErrorActionPreference = 'Continue'
$sysprep  = Join-Path $Env:SystemRoot 'System32\Sysprep\sysprep.exe'
$unattend = 'C:\Windows\packer\unattended.xml'
$panther  = Join-Path $Env:SystemRoot 'System32\Sysprep\Panther'

Write-Host '== MDM / dmenroll neutralization (belt-and-suspenders for generalize) =='
try { Get-ScheduledTask -TaskPath '\Microsoft\Windows\EnterpriseMgmt\*' -ErrorAction SilentlyContinue | Disable-ScheduledTask -ErrorAction SilentlyContinue | Out-Null } catch {}
foreach ($s in 'dmwappushservice','DmEnrollmentSvc') { try { Stop-Service $s -Force -EA Stop } catch {}; try { Set-Service $s -StartupType Disabled -EA Stop } catch {} }
$mdm='HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM'
if(!(Test-Path $mdm)){New-Item $mdm -Force|Out-Null}; New-ItemProperty $mdm -Name DisableRegistration -Value 1 -PropertyType DWord -Force|Out-Null

Write-Host '== Stop servicing/Store background services so nothing re-stages mid-generalize =='
$svc='wuauserv','bits','dosvc','AppXSvc','ClipSVC','wlidsvc','InstallService'
foreach($s in $svc){ try{Stop-Service $s -Force -EA Stop; Write-Host "  stopped: $s"}catch{Write-Host "  (skip ${s})"} }
foreach($s in 'wuauserv','dosvc','InstallService'){ try{Set-Service $s -StartupType Disabled -EA Stop}catch{} }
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

# Hard-require the unattend NIC-persist flag, or generalize would hang for hours.
$uatext = Get-Content $unattend -Raw -EA SilentlyContinue
if ($uatext -notmatch 'PersistAllDeviceInstalls>\s*true') {
    throw "unattend ($unattend) missing PersistAllDeviceInstalls=true; aborting (generalize would hang on the PnP NIC teardown)."
}

Remove-Item "$panther\setupact.log","$panther\setuperr.log" -Force -EA SilentlyContinue

$common=@('/oobe','/quiet','/quit',"/unattend:$unattend")
Write-Host "Running: sysprep.exe /generalize $($common -join ' ')"
$p = Start-Process -FilePath $sysprep -ArgumentList (@('/generalize')+$common) -Wait -PassThru
$code=$p.ExitCode
$gs=(Get-ItemProperty 'HKLM:\SYSTEM\Setup\Status\SysprepStatus' -Name GeneralizationState -EA SilentlyContinue).GeneralizationState
$tag = Test-Path (Join-Path (Split-Path $panther -Parent) 'Sysprep_succeeded.tag')
Write-Host "sysprep exit=$code GeneralizationState=$gs Sysprep_succeeded.tag=$tag"
Write-Host '===== setuperr (informational; BCD c000000d is benign) ====='
if(Test-Path "$panther\setuperr.log"){ Get-Content "$panther\setuperr.log" }

# Authoritative success: exit 0 AND GeneralizationState=7 (fully generalized).
if ($code -ne 0 -or $gs -ne 7) {
    Write-Host '===== setupact tail 40 ====='; if(Test-Path "$panther\setupact.log"){Get-Content "$panther\setupact.log" -Tail 40}
    throw "sysprep /generalize did NOT complete (exit=$code GeneralizationState=$gs, want exit=0 state=7). Build aborted so a non-generalized eval golden is never shipped."
}
Write-Host "sysprep /generalize completed (exit=0, GeneralizationState=7). Packer will power off via shutdown_command."
