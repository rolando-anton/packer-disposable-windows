# Windows disposable goldens — UEFI build + evaluation licensing

How the Windows 11 / Server 2022 **Enterprise Evaluation** goldens are built (UEFI/GPT),
how the boot-time perpetual-eval reset works (extracted from MAS TSforge), and what to
expect when the golden is deployed on a Fabric Studio / FortiPoC appliance.

---

## 1. UEFI / GPT goldens

The stock Packer 1.6.6 `qemu` *builtin* builder has **no EFI options**, so the original
BIOS/MBR goldens fall back to the UEFI shell on an appliance that boots with blank NVRAM.
Fix:

1. **Upgrade Packer to >= 1.7** (built with 1.11.2; `packer plugins install
   github.com/hashicorp/qemu` -> v1.1.3 brings the `efi_*` options). A `.bak` of the old
   1.6.6 binary is kept on the builder.
2. In the `qemu` builder block (`windows-base-eval.json`):
   ```json
   "machine_type": "q35",
   "efi_boot": true,
   "efi_firmware_code": "/usr/share/OVMF/OVMF_CODE_4M.fd",
   "efi_firmware_vars": "/usr/share/OVMF/OVMF_VARS_4M.fd"
   ```
   `CODE` and `VARS` **must match size** (4M with 4M). `VARS` is a template Packer copies
   per build.
3. **Do NOT** add a raw `-drive if=pflash` through `qemuargs` — it silently drops Packer's
   own `-drive` entries (disk + ISO + floppy), leaving OVMF with no CD, which falls to the
   UEFI shell (its busy-poll shows ~96% CPU and looks like a hang).
4. GPT disk layout in `autounattend.xml` (both win11 and 2022):
   ESP 260 MB FAT32 + MSR 16 MB + Windows NTFS, `InstallTo` partition 3.
5. Bake a **fallback bootloader** (`scripts/uefi-fallback.ps1`): copies
   `bootmgfw.efi` -> `\EFI\BOOT\bootx64.efi`. The appliance boots with blank NVRAM
   ("No UEFI nvram defined. Using standard UEFI loader OVMF_CODE_4M.fd"); without the
   fallback it would also drop to the shell.

Importing to Fabric Studio: upload the qcow2 with a **new** filename over SFTP (admin
cannot overwrite the old file — not its owner), then `home_repository_refresh` registers
the firmware with default UEFI meta.

---

## 2. Perpetual evaluation — MAS TSforge reset at boot (r2)

Enterprise Eval / Server Eval images run a **TIMEBASED_EVAL** 90/180-day clock. The boot
task `RearmWindowsEval` (SYSTEM, `AtStartup` + `PT3M` delay, lives in
`C:\Windows\System32\Tasks\RearmWindowsEval`) runs `C:\Windows\packer\rearm-eval.ps1`.

Since the **r2** goldens the script embeds the **reset** path from
Microsoft-Activation-Scripts (MAS) v3.14 AIO-KL — `MAS_AIO.cmd` sha256
`fdb7d70ae8a9577c5c6b0b2947ed93e664ac4e2c7a58bbf3db9abe9d2f6b9f01`, i.e. what
`MAS_AIO.cmd /Z-Reset` runs — extracted as a standalone PowerShell + LibTSforge C# script
(no MAS menu, Office/ESU, activation, HWID/Ohook/KMS38 or network code). Offline: it
compiles the embedded C# with .NET `Add-Type` and edits the SPP TrustedStore directly.
Functions used (verbatim from MAS v3.14):

- `TamperedFlagsDelete` — clear tamper state
- `RearmReset` — reset remaining rearm counter
- `GracePeriodReset` — delete `msft:sl/timer` blocks -> restart the eval grace period
- `KeyChangeLockDelete` — clear the key-change lock
- `SLApi.RefreshLicenseStatus`, `SPPUtils` kill/restart of `sppsvc`

### Boot logic

- Waits until `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State` = `ImageState`
  is `IMAGE_STATE_COMPLETE` (never touches SPP during specialize/OOBE).
- Waits up to 90 s for a valid licensing WMI reading (`GracePeriodRemaining > 0` or
  `LicenseStatus = 5`); never acts on an unreadable zero.
- Configurable mode via optional `C:\Windows\packer\eval-reset.cfg`:
  ```
  mode=auto          # default: reset when grace <= threshold_days, expired or Notification
  mode=always        # reset at every boot
  threshold_days=2
  ```
  (script parameters `-Mode`, `-ThresholdDays`, `-Force`, `-DryRun` override it)
- One automatic reset per boot (`last-reset.txt` stores `LastBootUpTime`), so no boot loop.
  The reset itself kills/restarts `sppsvc` and does not reboot.
- Disables the `wlms` service if present (eval hourly auto-shutdown insurance).
- Logs BEFORE/AFTER `GracePeriodRemaining`, `LicenseStatus` and `slmgr /dlv` summary lines
  to `C:\Windows\packer\rearm-eval.log`.

### Why not `slmgr /rearm` anymore

The previous r1 approach (SkipRearm + `slmgr /rearm` + reboot) fixed the builder but on the
Fabric Studio appliance the image arrived in `Notification` with
`Notification Reason: 0xC004F00F` (hardware ID binding beyond tolerance) and `slmgr /rearm`
did not clear it. MAS TSforge reset works at the SPP store level and also clears tamper /
key locks, so r2 uses it instead. Two earlier bugs remain fixed in the r2 script:
never reboot on grace=0 during early boot, and `SetupComplete_noaws.cmd` preserves
`C:\Windows\packer\rearm-eval.ps1` (`del /Q` only the `SetupComplete_*.cmd` copies).

**Note:** the current goldens were resealed **without `/generalize`** (sysprep generalize
failed on the OneDrive/Appx validation, error `0x3cf2`, and the build fell back to the
no-generalize reseal). `SetupComplete.cmd` is not executed on those images, so the boot
script must not depend on it — and it does not.

### Offline patch of already-built goldens (no rebuild)

`qemu-nbd -c /dev/nbd0 -f qcow2 <golden>` + `ntfs-3g /dev/nbd0p3 /mnt/win`, replace
`C:\Windows\packer\rearm-eval.ps1` (and edit `C:\Windows\Setup\Scripts\SetupComplete.cmd`
if needed). The nbd device can hang as a zombie (bound, no process, `rmmod` "in use") ->
reboot the builder to clear it.

### r2 goldens and builder boot-test results (2026-12-15)

Files on the builder (`~/packer-disposable-windows/output/`):

- `windows-11-eval-rearm-r2.qcow2`
- `windows-2022-eval-rearm-r2.qcow2`

Validated in qemu (q35 + OVMF 4M, `-cpu host`, real disk copies, not snapshots):

| Image | Mode | BEFORE | AFTER | Result |
|---|---|---|---|---|
| Win11 22000 | auto, threshold 120 d | 89.7 d, Licensed, rearm count 2 | 90 d, Licensed, rearm count 2 | reset ran, WLMS disabled |
| Win11 22000 (2nd boot) | auto, threshold 2 d | 90 d, Licensed | no action | "no reset needed" |
| Server 2022 20348 | auto, threshold 120 d | 179.7 d, Licensed, rearm count 6 | no action | "no reset needed" |
| Server 2022 20348 | always | 179.7 d, Licensed, rearm count 6 | 180 d, Licensed, rearm count 6 | reset ran |

---

## 3. Deploying on a Fabric Studio / FortiPoC appliance

Measured on the earlier (r1) Win11 golden deployed on cl0p-oss (`slmgr /dlv`):

| Field | Builder (qemu) | Appliance (Fabric Studio KVM) |
|---|---|---|
| License Status | Licensed | **Notification** |
| Notification Reason | — | `0xC004F00F` |
| GracePeriodRemaining | 89.8 days | **0** (from first boot) |
| Remaining rearm count | n/a | 2 |

`0xC004F00F` is "hardware ID binding is beyond the level of tolerance" (hardware changed).
The r2 goldens run the MAS TSforge reset on first boot (mode `auto` triggers on expired /
Notification) and log the before/after state in `rearm-eval.log`; validate on the appliance
by reading that log / `slmgr /dlv` after the first boot.

### Alternative: activate via KMS (legitimate volume licensing)

If the lab needs permanent activation independent of the eval timer, convert the eval
edition to a KMS client and activate against a corporate KMS (lab needs TCP 1688):

```cmd
dism /online /set-edition:Enterprise /productkey:NPPR9-FWDCX-D2C8J-H872K-2YT43 /accepteula
cscript //nologo C:\Windows\System32\slmgr.vbs /skms <kms-host>:1688
cscript //nologo C:\Windows\System32\slmgr.vbs /ato
```

(`NPPR9-FWDCX-D2C8J-H872K-2YT43` is Microsoft's public GVLK for Windows 10/11 Enterprise.)
For Server 2022 Eval use the `ServerStandard`/`ServerDatacenter` GVLK with
`dism /online /set-edition:ServerStandard`. If the lab is isolated from the corporate KMS,
options are a pre-activated volume-license image from cloud ops or keep the eval + r2 reset.

## sysprep /generalize: the NIC-teardown hang (fixed 2026-12-15)

The eval goldens were never truly generalized, so Fabric Studio KVM clones showed
"Windows License is expired" (0xC004F00F). Two independent failures were fixed:

### 1. 0x3cf2 at generalize-validate
`sysprep /generalize` aborts in `SysprepGeneralizeValidate` (AppxSysprep.dll) with
`0x80073cf2` when a per-user Store app is "installed for a user but not provisioned
for all users" (OneDriveSync, DesktopAppInstaller/winget, ...). `scripts/sysprep-eval.ps1`
removes **only** per-user packages that are not frameworks, not system-signed, and not
in the provisioned set. Do **not** deprovision frameworks (VCLibs/UI.Xaml) or
system-signed packages — doing so makes *them* the "installed but not provisioned"
blockers.

### 2. The multi-hour "hang" = NIC teardown mid-generalize
With 0x3cf2 cleared, generalize appeared to hang 40-90 min. Root cause: the PnP
generalize pass (`sppnp.dll`) removes the network drivers in the middle of the
generalize phase; every later provider that touches the network
(`iphlpsvc`, `dmenrollengine`, `nlmsprep`, `slc`, ...) then blocks on serial network
timeouts. It surfaced at different providers run-to-run, which looked like several
different bugs.

**Fix (one line of intent):** keep the NIC alive during generalize via
`autounattend/sysprep/unattended.xml`:

```xml
<component name="Microsoft-Windows-PnpSysprep" ...>
    <PersistAllDeviceInstalls>true</PersistAllDeviceInstalls>
    <DoNotCleanUpNonPresentDevices>true</DoNotCleanUpNonPresentDevices>
</component>
```

With the NIC persisted, every provider returns immediately and **generalize completes
in ~30 s**. For a builder-KVM -> appliance-KVM golden (same virtio hardware) persisting
device installs is also desirable. `scripts/sysprep-eval.ps1` is **cleanup-only** (appx
+ MDM prep) and hard-requires this flag; it does NOT run sysprep.

### 3. Run sysprep from `shutdown_command`, with `/shutdown` (not `/quit`, not a provisioner)
This is where the golden is actually captured correctly, and it is easy to get wrong:

- **`/quit` is not enough.** `Sysprep.exe /generalize /oobe /quit` generalizes
  (`GeneralizationState` advances) but does NOT arm the OOBE reseal: the captured disk
  has `SetupType=0`, `CmdLine=""`, `State.ini=IMAGE_STATE_COMPLETE` — the clone boots
  straight to the desktop and the SID + eval are NOT reset. Only `/shutdown` writes the
  reseal state on the way down.
- **Sysprep cannot run in a provisioner with `/shutdown`**, because it powers the VM off
  mid-provisioner and packer fails the build. It must be the builder's `shutdown_command`:
  `Sysprep.exe /generalize /oobe /shutdown /unattend:C:\Windows\packer\unattended.xml`
  (shutdown_timeout 35m). Packer then waits for the qemu power-off, not for WinRM.

### Success criterion — verify the captured disk, not just the live run
A correctly generalized golden has, read offline from the SYSTEM hive + State.ini:
`GeneralizationState` in {4,7}, **`SetupType=2`**, **`CmdLine=oobe\windeploy.exe`**,
**`State.ini=IMAGE_STATE_GENERALIZE_RESEAL_TO_OOBE`**, and `Sysprep_succeeded.tag`
present. `SetupType=2` + `windeploy.exe` is the decisive pair (the clone runs OOBE on
next boot). The `SYSPRP BCD: BiUpdateEfiEntry/BiExport* ... c000000d` lines in
`setuperr.log` are a benign BCD->EFI-NVRAM export warning on the qemu/OVMF build and are
**not** fatal.

### Diagnosing a golden offline (no boot)
```
sudo qemu-nbd --read-only --connect=/dev/nbdN output/<golden>.qcow2
sudo mount -t ntfs-3g -o ro,norecover /dev/nbdNp3 /mnt/win
cat /mnt/win/Windows/System32/Sysprep/Panther/setupact.log   # last provider reached
cat /mnt/win/Windows/Setup/State/State.ini                   # want IMAGE_STATE_GENERALIZE_RESEAL_TO_OOBE
# decisive: read the SYSTEM hive offline (apt-get install libhivex-bin)
H=/mnt/win/Windows/System32/config/SYSTEM
sudo hivexget $H '\Setup' SetupType        # want 2 (0 = clone boots to desktop, NOT reset)
sudo hivexget $H '\Setup' CmdLine          # want oobe\windeploy.exe
sudo hivexget $H '\Setup\Status\SysprepStatus' GeneralizationState
```
