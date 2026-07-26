# PMU NVS wipe / factory reset (`pcat-pmu-updater --wipe-nvs`)

## TL;DR

`pcat-pmu-updater --wipe-nvs` tells the PMU (the RA2E1 MCU) to **factory-reset its
non-volatile storage** and reboot. It erases everything the MCU has learned or
accumulated about the battery:

- learned full capacity
- charge-cycle count
- learned internal resistance
- the state-of-charge (SoC) snapshot
- the cumulative-runtime odometer

Use it when the battery gauge is stuck on stale or corrupted learned data (for
example wrong SoC after a battery swap, or a bad capacity estimate that survives
reboots).

```sh
pcat-pmu-updater --wipe-nvs      # or the short form:
pcat-pmu-updater -W
```

On success the MCU plays a **cheerful ~5 s melody**, then reboots. On an
internal erase failure it plays a **somber ~3 s melody**. The result is signalled
by the melody on the device, because the MCU reboots immediately after erasing
and cannot report the erase result back over the wire.

> **This is destructive and not undoable.** After the wipe the gauge starts from
> nominal defaults and has to relearn capacity/cycle data over subsequent
> charge/discharge cycles. Only run it when you actually want to discard the
> learned battery data.

---

## Usage

| Command | Effect |
|---|---|
| `pcat-pmu-updater --wipe-nvs` | Send the wipe command, wait for the PMU to accept it, exit. |
| `pcat-pmu-updater -W` | Same (short form). |

No firmware file is required for this action (unlike a normal firmware update).

The tool talks to the PMU over `/dev/pcat-pm-ctl`. It only runs on a matching
board (device-tree compatible `ariaboard,photonicat2`); on any other device it
exits with an error.

### What you will see

```
Stopping pcat-manager service...
Opened the PM device successfully.
Sending the NVS wipe (factory reset) command to the PMU...
The PMU accepted the NVS wipe command and is now erasing its data and rebooting.
Listen to the PMU: a cheerful melody means the wipe succeeded, a somber one means it failed.
```

Then listen to the device:

| Melody | Meaning |
|---|---|
| Cheerful, rising, ~5 s | NVS erase **succeeded**; MCU is rebooting. |
| Somber, falling, ~3 s | NVS erase **failed** (data-flash error); MCU is rebooting. |

Note the tool exits as soon as the PMU **accepts** the command. "Accepted" is not
the same as "erase finished" — the melody is the authoritative
success/failure indicator for the erase itself.

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The PMU accepted the wipe command. |
| `1` | Not running on a compatible device (or failed to read device-tree compatible). |
| `4` | Failed to open the PM device `/dev/pcat-pm-ctl`. |
| `0x20` (32) | The PMU did not acknowledge within ~5 s — usually a rejected key or an unresponsive PMU. |

(Codes `2`/`3` relate to the firmware-file path of a normal update and do not
apply to `--wipe-nvs`.)

---

## How it works

### Wire protocol

The wipe is MCU command **171** (`0xAB`); its acknowledgement is command
**172** (`0xAC`). The command payload is an **8-byte key**. The MCU **silently
drops** any factory-reset frame whose length is wrong or whose key does not
match — it does not reply and does not error. The tool therefore treats "no ack
within ~5 s" as failure (exit `0x20`).

The frame the tool sends looks like:

```
A5 | 01 81 | <frame#(2)> | len_LE(2) | cmd_LE(2)=00AB | key(8) | ack(1)=01 | crc16_LE(2) | 5A
```

- `len` = payload(8) + command(2) + ack(1) = **11** (`0B 00`).
- CRC-16/MODBUS over everything from the address bytes through the ack byte.
- The MCU validates `length == FACTORY_RESET_KEY_LENGTH + 3` and `memcmp(key)`,
  then returns command 172 with a status byte (`0` = accepted).

The tool's generic ack-matching rule is "reply id = request id + 1", so 171 → 172
matches automatically; the new parser case reads the status byte at
`extra_data[0]`.

### Why the melody instead of a status reply

The MCU sends the 172 acknowledgement **before** it erases and resets. The erase
+ reboot happens right after, so there is no opportunity to report the erase
result back over UART. Instead the MCU plays a melody just before
`__NVIC_SystemReset()`:

- **euphoric** (~5 s) when `battery_nv_erase()` returns success, or
- **somber** (~3 s) when it fails.

Playback is blocking and finishes before the reset; the watchdog keeps being fed
during the melody.

### The key and where it lives

The 8-byte key is defined in `src/pcat-pmu-updater.c` as
`g_pcat_pmu_wipe_nvs_key`. Note this key is only a **speed bump**, not a security
boundary: both the command number and the key are also present in the MCU
firmware binary and can be recovered from a firmware dump. It exists mainly so a
generic "pass any command id to the MCU" channel cannot trivially brute-force the
factory-reset command by scanning command numbers.

---

## Building / installing

`pcat-pmu-updater` is built by Meson (`src/meson.build`, `install: true`) and
depends on GLib 2.0 and zlib. It installs as a normal executable; run it as root
on the device (it needs access to `/dev/pcat-pm-ctl` and stops the
`pcat-manager` service first).

---

## Related

- A normal PMU firmware update is `pcat-pmu-updater <firmware-file>` (see
  `--force` and `--pmu-fw-version-get`). A successful firmware update plays its
  own ~3 s "update OK" melody before the MCU reboots.
- The MCU-side factory-reset handler and the melody definitions live in the
  firmware repo (private), not in this repository.
