<#
  rearm-eval.ps1 — keep a Windows Evaluation image alive forever.

  Runs at every boot (scheduled task "RearmWindowsEval", SYSTEM). Checks the
  evaluation grace period; when it is below the threshold (or already expired):
    1. Sets HKLM\...\SoftwareProtectionPlatform\SkipRearm = 1 so the upcoming
       rearm does NOT consume the limited rearm count — this is the "reset the
       rearm counter" trick, so the image can be rearmed indefinitely.
    2. Runs slmgr /rearm.
    3. Reboots once to apply.
  When plenty of time is left it does nothing (so a normal boot is untouched —
  no reboot loop).

  Works the same on Windows 10/11 Enterprise Evaluation and Windows Server
  Evaluation (2016/2019/2022): identical SLMGR + SoftwareProtectionPlatform
  mechanism.
#>

$ErrorActionPreference = "Stop"
$LogDir = "C:\Windows\packer"
$Log    = Join-Path $LogDir "rearm-eval.log"
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
function Log($m) { "{0}  {1}" -f (Get-Date -Format s), $m | Out-File -Append -Encoding utf8 $Log }

# Rearm when fewer than this many days of evaluation remain.
$ThresholdDays = 2

try {
    # Windows OS licensing product (well-known ApplicationID), with a product key installed.
    $p = Get-CimInstance -ClassName SoftwareLicensingProduct `
            -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" |
         Where-Object { $_.Description -match 'Windows' } |
         Select-Object -First 1

    if (-not $p) { Log "No licensed Windows product found (not an eval build?); nothing to do."; exit 0 }

    $minsLeft = [int]$p.GracePeriodRemaining
    $daysLeft = [math]::Round($minsLeft / 1440, 1)
    Log ("GracePeriodRemaining={0} min ({1} days), LicenseStatus={2}" -f $minsLeft, $daysLeft, $p.LicenseStatus)

    # LicenseStatus 1 = Licensed with lots of time; only act when the eval window is short/expired.
    if ($minsLeft -gt ($ThresholdDays * 1440)) {
        Log ("{0} days left (> {1}); no rearm needed." -f $daysLeft, $ThresholdDays)
        exit 0
    }

    # SkipRearm=1 -> the next /rearm does NOT decrement the remaining rearm count.
    $spp = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform"
    New-ItemProperty -Path $spp -Name "SkipRearm" -Value 1 -PropertyType DWord -Force | Out-Null
    Log "Set SkipRearm=1 (rearm count will not be consumed)."

    Log "Running slmgr /rearm ..."
    $out = & cscript //nologo "$env:SystemRoot\System32\slmgr.vbs" /rearm 2>&1
    Log ("slmgr /rearm output: " + (($out | Out-String).Trim()))

    Log "Rearm applied; rebooting in 15s."
    & shutdown.exe /r /t 15 /c "Rearming Windows evaluation period" | Out-Null
}
catch {
    Log ("ERROR: " + $_.Exception.Message)
    exit 1
}
