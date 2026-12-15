<#
  rearm-eval.ps1 — keep a Windows Evaluation image alive forever, WITHOUT a boot loop.

  Registered as scheduled task "RearmWindowsEval" (SYSTEM) with a start delay so
  the Software Protection service has populated the licensing WMI before this runs.
  It rearms ONLY when the evaluation window is genuinely short.

  Loop-safety: at early boot GracePeriodRemaining reads 0 before the service
  evaluates it. This script waits for a VALID reading, NEVER reboots on a 0
  reading, and keeps a cooldown marker so it can never reboot more than once
  per hour even in pathological cases.
#>
$ErrorActionPreference = "Stop"
$Dir  = "C:\Windows\packer"
$Log  = Join-Path $Dir "rearm-eval.log"
$Mark = Join-Path $Dir "last-rearm.txt"
if (-not (Test-Path $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
function Log($m) { "{0}  {1}" -f (Get-Date -Format s), $m | Out-File -Append -Encoding utf8 $Log }

$ThresholdDays = 2
$appId = "55c92734-d682-4d71-983e-d6ec3f16059f"
function Get-WinSlp {
  Get-CimInstance -ClassName SoftwareLicensingProduct `
    -Filter "ApplicationID='$appId' AND PartialProductKey IS NOT NULL" |
    Where-Object { $_.Description -match "Windows" } | Select-Object -First 1
}

try {
  # Cooldown: never rearm+reboot more than once per hour (hard loop guard).
  if (Test-Path $Mark) {
    $last = Get-Content $Mark -ErrorAction SilentlyContinue | Select-Object -First 1
    $lastDt = [datetime]::MinValue
    if ([datetime]::TryParse($last, [ref]$lastDt)) {
      if (((Get-Date) - $lastDt).TotalMinutes -lt 60) { Log "Rearmed <60 min ago; skipping (loop guard)."; exit 0 }
    }
  }

  # Wait up to 90s for a usable licensing reading.
  $p = $null; $minsLeft = 0
  for ($i = 0; $i -lt 18; $i++) {
    $p = Get-WinSlp
    if ($p) {
      $minsLeft = [int]$p.GracePeriodRemaining
      if ($minsLeft -gt 0 -or $p.LicenseStatus -eq 5) { break }
    }
    Start-Sleep -Seconds 5
  }

  if (-not $p) { Log "No licensed Windows product found; nothing to do."; exit 0 }
  $daysLeft = [math]::Round($minsLeft / 1440, 1)
  Log ("GracePeriodRemaining={0} min ({1} days), LicenseStatus={2}" -f $minsLeft, $daysLeft, $p.LicenseStatus)

  # Never act on an unreadable/zero grace unless the status is explicitly expired (5).
  if ($minsLeft -le 0 -and $p.LicenseStatus -ne 5) { Log "Grace unreadable (0) and not expired; skip (avoid loop)."; exit 0 }

  # Plenty of time left -> nothing to do.
  if ($minsLeft -gt ($ThresholdDays * 1440)) { Log ("{0} days left; no rearm needed." -f $daysLeft); exit 0 }

  # Short/expired -> rearm without consuming the rearm count, then reboot once.
  $spp = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform"
  New-ItemProperty -Path $spp -Name "SkipRearm" -Value 1 -PropertyType DWord -Force | Out-Null
  (Get-Date).ToString("s") | Out-File -Encoding ascii $Mark
  $out = & cscript //nologo "$env:SystemRoot\System32\slmgr.vbs" /rearm 2>&1
  Log ("slmgr /rearm: " + (($out | Out-String).Trim()))
  Log "Rearm applied; rebooting in 15s."
  & shutdown.exe /r /t 15 /c "Rearming Windows evaluation period" | Out-Null
}
catch { Log ("ERROR: " + $_.Exception.Message); exit 1 }
