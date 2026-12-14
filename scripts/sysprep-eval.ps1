# Reseal the image for OOBE first-boot.
#
# Runs sysprep from a PACKER PROVISIONER (not from shutdown_command) so its
# output and the Sysprep Panther logs are streamed to the packer console. This
# makes a sysprep failure diagnosable instead of surfacing only as packer's
# opaque "Timeout while waiting for machine to shut down".
#
# Tries /generalize first (resets the machine SID, correct for a golden image
# that gets cloned into multiple domain members). If /generalize fails, the
# Panther logs are dumped and we fall back to an OOBE reseal WITHOUT
# /generalize, so the build still produces a usable image. The image is then
# powered off by packer's shutdown_command (plain `shutdown /s`).

$ErrorActionPreference = 'Stop'
$sysprep  = Join-Path $Env:SystemRoot 'System32\Sysprep\sysprep.exe'
$unattend = 'C:\Windows\packer\unattended.xml'
$panther  = Join-Path $Env:SystemRoot 'System32\Sysprep\Panther'

function Dump-PantherLogs {
    Write-Host '===== Sysprep Panther setuperr.log ====='
    if (Test-Path "$panther\setuperr.log") { Get-Content "$panther\setuperr.log" }
    Write-Host '===== Sysprep Panther setupact.log (tail 80) ====='
    if (Test-Path "$panther\setupact.log") { Get-Content "$panther\setupact.log" -Tail 80 }
}

function Invoke-Sysprep([string[]]$spArgs) {
    Write-Host "Running: sysprep.exe $($spArgs -join ' ')"
    $p = Start-Process -FilePath $sysprep -ArgumentList $spArgs -Wait -PassThru
    return $p.ExitCode
}

$common = @('/oobe', '/quiet', '/quit', "/unattend:$unattend")

$code = Invoke-Sysprep (@('/generalize') + $common)
Write-Host "sysprep /generalize exit code: $code"
if ($code -ne 0) {
    Dump-PantherLogs
    Write-Host '################################################################'
    Write-Host '# sysprep /generalize FAILED - retrying reseal WITHOUT generalize'
    Write-Host '# Image will NOT be generalized (machine SID not reset).'
    Write-Host '################################################################'
    $code = Invoke-Sysprep $common
    Write-Host "sysprep (no generalize) exit code: $code"
    if ($code -ne 0) {
        Dump-PantherLogs
        throw "sysprep failed even without /generalize (exit $code)"
    }
}
Write-Host 'sysprep reseal complete; packer will power off via shutdown_command.'
