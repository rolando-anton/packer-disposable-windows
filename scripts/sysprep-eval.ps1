# Reseal the image for OOBE first-boot, with a REAL /generalize.
#
# Runs sysprep from a PACKER PROVISIONER so its output and the Sysprep Panther
# logs stream to the packer console.
#
# Root cause of the appliance "Windows License is expired" (0xC004F00F):
# sysprep /generalize failed with 0x3cf2 because packages (notably
# Microsoft.DesktopAppInstaller / winget) were "installed for a user but not
# provisioned for all users", and the old script silently fell back to an OOBE
# reseal WITHOUT /generalize -> non-generalized golden -> hardware-ID binding
# kept from the builder -> licensing Notification on the Fabric Studio KVM.
#
# This version removes the blocking Appx packages reliably (stops the shell
# processes that hold them open, deprovisions first, logs the REAL error),
# verifies the generalize actually completed (clean Panther setuperr.log), and
# makes failure FATAL so a broken eval golden can never ship unnoticed.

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

function Remove-AppxForAll {
    param([string]$Label)
    Write-Host "-- Appx removal pass: $Label --"
    Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | ForEach-Object {
        $fn = $_.PackageFullName
        # Skip genuinely non-removable system packages to cut noise.
        if ($_.NonRemovable -eq $true) { return }
        try {
            Remove-AppxPackage -Package $fn -AllUsers -ErrorAction Stop
            Write-Host "  removed(allusers): $fn"
        } catch {
            $m1 = $_.Exception.Message
            try {
                Remove-AppxPackage -Package $fn -ErrorAction Stop
                Write-Host "  removed(user): $fn"
            } catch {
                Write-Host "  FAILED: $fn :: $m1 || $($_.Exception.Message)"
            }
        }
    }
}

Write-Host '== Pre-sysprep Appx cleanup (fixes generalize 0x3cf2) =='

# 1) Uninstall OneDrive (a classic per-user straggler).
foreach ($od in @("$Env:SystemRoot\SysWOW64\OneDriveSetup.exe","$Env:SystemRoot\System32\OneDriveSetup.exe")) {
    if (Test-Path $od) { try { Start-Process $od -ArgumentList '/uninstall' -Wait -ErrorAction Stop } catch {} }
}
Get-Process OneDrive -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# 2) Stop the shell/broker processes that keep Appx packages "in use" so
#    Remove-AppxPackage does not fail with a sharing violation. They respawn,
#    but the removal happens in the gap.
$holders = 'StartMenuExperienceHost','ShellExperienceHost','SearchApp','SearchHost',
           'RuntimeBroker','TextInputHost','AppInstaller','WinStore.App','GameBar',
           'PhoneExperienceHost','Widgets','WidgetService','explorer'
foreach ($h in $holders) {
    Get-Process -Name $h -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Seconds 3

# 3) Deprovision EVERYTHING first so provisioned/user state is consistent, then
#    remove the per-user copies (two passes: dependents free up after pass 1).
Write-Host 'Deprovisioning all provisioned Appx packages...'
Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | ForEach-Object {
    try { Remove-AppxProvisionedPackage -Online -PackageName $_.PackageName -ErrorAction Stop; Write-Host "  deprovisioned: $($_.PackageName)" }
    catch { Write-Host "  deprov FAILED: $($_.PackageName) :: $($_.Exception.Message)" }
}
Remove-AppxForAll -Label 'pass 1'
Remove-AppxForAll -Label 'pass 2'

# Stop content-delivery re-install of consumer apps.
$cd = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'
if (!(Test-Path $cd)) { New-Item -Path $cd -Force | Out-Null }
New-ItemProperty -Path $cd -Name 'DisableWindowsConsumerFeatures' -Value 1 -PropertyType DWord -Force | Out-Null

# Report any package still "installed for a user but not provisioned" (the exact
# generalize blocker) so the console shows whether we are clear before sysprep.
Write-Host 'Remaining packages installed-but-not-provisioned (generalize blockers):'
$prov = (Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue).PackageName
Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object {
    $_.NonRemovable -ne $true -and ($prov -notcontains $_.PackageFullName)
} | ForEach-Object { Write-Host "  STILL PRESENT: $($_.PackageFullName)" }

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
