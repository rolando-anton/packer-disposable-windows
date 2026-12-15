# Windows disposable goldens — UEFI build + evaluation licensing

How the Windows 11 / Server 2022 **Enterprise Evaluation** goldens are built (UEFI/GPT),
how the perpetual-eval rearm task works, and — important — **why the rearm approach is
not enough once the golden is deployed on a Fabric Studio / FortiPoC appliance**, and what
to do instead (KMS).

---

## 1. UEFI / GPT goldens

The stock Packer 1.6.6 `qemu` *builtin* builder has **no EFI options**, so the original
BIOS/MBR goldens fall back to the UEFI shell on an appliance that boots with blank NVRAM.
Fix:

1. **Upgrade Packer to ≥ 1.7** (built with 1.11.2; `packer plugins install
   github.com/hashicorp/qemu` → v1.1.3 brings the `efi_*` options). A `.bak` of the old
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
   `bootmgfw.efi` → `\EFI\BOOT\bootx64.efi`. The appliance boots with blank NVRAM
   ("No UEFI nvram defined. Using standard UEFI loader OVMF_CODE_4M.fd"); without the
   fallback it would also drop to the shell.

Importing to Fabric Studio: upload the qcow2 with a **new** filename over SFTP (admin
cannot overwrite the old file — not its owner), then `home_repository_refresh` registers
the firmware with default UEFI meta.

---

## 2. Perpetual evaluation — the rearm task

Enterprise Eval / Server Eval images run a **TIMEBASED_EVAL** 90/180-day clock. The idea
was to re-arm it automatically so goldens never have to be rebuilt when the eval lapses.

`scripts/rearm-eval.ps1` runs at boot via scheduled task `RearmWindowsEval`
(SYSTEM, BootTrigger). It reads `GracePeriodRemaining` (WMI `SoftwareLicensingProduct`),
and when the grace is low it sets
`HKLM\...\SoftwareProtectionPlatform\SkipRearm = 1` (so `slmgr /rearm` does **not** consume
the rearm counter → unlimited rearms), runs `slmgr /rearm`, and reboots.

Task lives in `C:\Windows\System32\Tasks\RearmWindowsEval` (survives sysprep); the script
in `C:\Windows\packer\`.

### Two bugs that broke it (fixed)

1. **Boot loop on Win11.** An `AtStartup` trigger fires *before* `sppsvc` populates WMI →
   `GracePeriodRemaining` reads **0** → "≤ 2 days" → rearm + reboot on **every** boot =
   infinite loop that killed `SetupComplete`. Server 2022 finished OOBE and survived;
   Win11 always lost the race.
   **Fix:** the script now waits up to 90 s for a *valid* reading (grace > 0 **or**
   `LicenseStatus = 5`), **never reboots on grace = 0** unless the status is actually
   expired, plus a `last-rearm.txt` cooldown marker (1 h hard loop-guard). The template
   also sets `$trigger.Delay = 'PT3M'` after `New-ScheduledTaskTrigger -AtStartup`.
2. **The script deleted itself.** The last line of `SetupComplete_noaws.cmd` was
   `rd /S /Q "C:\Windows\packer\"`, which at OOBE completion deleted `rearm-eval.ps1`; the
   task then pointed at a missing file → **never rearmed** (eval expired at 90 days).
   Ironically the loop from bug 1 was what *prevented* this delete (SetupComplete never
   finished).
   **Fix:** that line now only `del /Q` the `SetupComplete_*.cmd` files and **preserves**
   `rearm-eval.ps1`.

### Offline patch of already-built goldens (no rebuild)

When there are no ISOs on the builder to rebuild, patch the qcow2 in place:
`qemu-nbd -c /dev/nbd0 -f qcow2 <golden>` + `ntfs-3g /dev/nbd0p3 /mnt/win`, replace
`rearm-eval.ps1` and edit `C:\Windows\Setup\Scripts\SetupComplete.cmd`. The nbd device can
hang as a zombie (bound, no process, `rmmod` "in use") → reboot the builder to clear it.

---

## 3. IMPORTANT — rearm is NOT enough on a Fabric Studio / FortiPoC appliance

**The rearm task fixes the eval for local qemu builds, but the same qcow2 lands with an
already-expired eval when deployed on the Fabric Studio KVM.**

Measured on a deployed Win11 VM (`slmgr /dlv`):

| Field | Builder (qemu) | Appliance (Fabric Studio KVM) |
|---|---|---|
| License Status | **Licensed** | **Notification** |
| Notification Reason | — | `0xC004F00F` |
| GracePeriodRemaining | 89.8 days | **0** (from the first boot) |
| Remaining rearm count | n/a | **2** (SkipRearm works, not consumed) |

Key points:

- It arrives expired on the appliance **before the rearm script runs at all** — the same
  state shows up even with a no-op (`exit 0`) rearm script, so **this is not a bug in the
  script**.
- The rearm counter is intact (2) and `SkipRearm` works, so the rearm *mechanism* is fine,
  but `slmgr /rearm` reports success and **does not clear the `Notification` state** after
  reboot. Rearm resets the *grace timer*, not the `0xC004F00F` reason.
- Working hypothesis (unconfirmed): the appliance KVM does not re-run the OOBE/specialize
  pass that resets the eval (the raw qemu boot does), or a boot-time clock blip
  (`sppsvc` trusted time latched ~2.5 h ahead of real).

### Do this instead: activate via KMS (legitimate)

For a Fortinet lab the correct fix is **volume licensing**, not rearm and **not** MAS /
activation-circumvention scripts. Convert the eval edition to a KMS client and activate
against the corporate KMS:

```cmd
dism /online /set-edition:Enterprise /productkey:NPPR9-FWDCX-D2C8J-H872K-2YT43 /accepteula
cscript //nologo C:\Windows\System32\slmgr.vbs /skms <kms-host>:1688
cscript //nologo C:\Windows\System32\slmgr.vbs /ato
```

`NPPR9-FWDCX-D2C8J-H872K-2YT43` is Microsoft's **public GVLK** (generic KMS client setup
key) for Windows 10/11 Enterprise — a published setup key, not a product key. Once
activated against the KMS, the VM no longer depends on the eval timer or the watermark.

**Requirement:** the lab VM must reach the KMS server on TCP **1688**. If the lab network
is isolated from the corporate KMS, the options are: request a pre-activated volume-license
image from cloud ops, or accept the 90-day eval and rebuild/redeploy before it lapses.

**Bottom line:** keep the rearm task for local qemu builds, but treat KMS activation as the
answer for VMs deployed on Fabric Studio.
