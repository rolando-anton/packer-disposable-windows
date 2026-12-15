# Copy the Windows UEFI bootloader to the removable-media fallback path so a
# blank-NVRAM OVMF (e.g. a fresh Fabric Studio VM) boots the image without a
# pre-existing NVRAM boot entry.
$ErrorActionPreference = 'Stop'
cmd /c "mountvol S: /S"
New-Item -ItemType Directory -Force -Path 'S:\EFI\BOOT' | Out-Null
Copy-Item 'S:\EFI\Microsoft\Boot\bootmgfw.efi' 'S:\EFI\BOOT\bootx64.efi' -Force
Write-Host 'UEFI fallback bootloader installed: S:\EFI\BOOT\bootx64.efi'
cmd /c "mountvol S: /D"
