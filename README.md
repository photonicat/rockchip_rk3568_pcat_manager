# PCat Manager

PCat Manager is a power management and device control system for photonicat2 devices.
For photonicat (v1) device, use v1 branch.

## Building Dependencies

libglib2.0-dev libusb-1.0-0-dev libjson-c-dev libgpiod-dev

## Interfaces

### Socket API Documentation

**Socket Type:** Unix Domain Socket  
**Socket Path:** `/tmp/pcat-manager.sock`  
**Protocol:** JSON over stream socket  
**Message Format:** JSON string terminated with null byte (`\0`)

#### Connection Example:
```python
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect('/tmp/pcat-manager.sock')
s.send(b"{'command':'pmu-status'}\0")
response = s.recv(1024)
```

#### Available Commands:

**Power Management Commands:**
- `pmu-status` - Get PMU status (battery voltage, charger voltage, battery percentage, board temperature)
- `pmu-fw-version-get` - Get PMU firmware version
- `pmu-io-get` - Get PMU I/O states (LED, beeper)
- `pmu-io-set` - Set PMU I/O states
- `power-on-mode-set` / `power-on-mode-get` - Configure auto power-on when the device is powered
- `charge-threshold-set` / `charge-threshold-get` - Charge SOC limit
- `battery-info-get` - Get learned battery capacity and charge cycle count (requires MCU firmware >= RA2E1260715004)

**Power Scheduling Commands:**
- `schedule-power-event-set` - Set power schedule events
- `schedule-power-event-get` - Get power schedule events

**Charger Commands:**
- `charger-on-auto-start-set` - Configure charger auto-start
- `charger-on-auto-start-get` - Get charger auto-start configuration

**Modem Commands:**
- `modem-status-get` - Get modem status (mode, SIM state, signal strength, ISP info)
- `modem-rfkill-mode-set` - Set RF kill mode
- `modem-network-setup` - Configure modem network settings
- `modem-network-get` - Get modem network configuration

**System Commands:**
- `network-route-mode-get` - Get current network routing mode

#### Response Format:
All responses are JSON objects containing:
- `command` - Echo of the command sent
- `code` - Response code (0 = success)
- Additional fields specific to each command

#### Example:

**pmu-status**
Request:
```json
{
  "command": "pmu-status"
}
```

Response:
```json
{
  "command": "pmu-status",
  "code": 0,
  "battery-voltage": 4200,
  "charger-voltage": 5000,
  "on-battery": 0,
  "charge-percentage": 85,
  "board-temperature": 35
}
```

**modem-status-get**
Request:
```json
{
  "command": "modem-status-get"
}
```

Response:
```json
{
  "command": "modem-status-get", 
  "code": 0,
  "mode": "LTE",
  "sim-state": "ready",
  "interface-enabled": 1,
  "rfkill-state": 0,
  "signal-strength": -75,
  "isp-name": "Carrier",
  "isp-plmn": "12345"
}
```
Note: sim-state, signal-strength, isp-name, isp-plmn are only available when interface-enabled is not 0.

**pmu-io-set**
Request:
```json
{
  "command": "pmu-io-set",
  "status-led-v2-enabled": 1,
  "beeper-enabled": 1
}
```

Response:
```json
{
  "command": "pmu-io-set", 
  "code": 0
}
```

**pmu-io-get**
Request:
```json
{
  "command": "pmu-io-get"
}
```

Response:
```json
{
  "command": "pmu-io-set", 
  "code": 0,
  "status-led-v2-enabled": 1,
  "beeper-enabled": 1
}
```

**pmu-beep-play**
Actively plays a beep sequence on the MCU buzzer. Unlike `beeper-enabled` in
`pmu-io-set` (which only enables/disables the beeper), this command makes the
buzzer sound immediately. The beeper must be enabled for a tone to be heard.

`tones` is an optional array of steps, each a tone of `hz` frequency held for
`ms` milliseconds (`hz` 0 is a rest); if omitted, a single 2700Hz/300ms beep is
played. At most 20 steps per request. `loop` (0 or 1, default 0): 0 plays the
sequence once, 1 repeats it until another sequence is played or the beeper is
disabled via `pmu-io-set`.

Request:
```json
{
  "command": "pmu-beep-play",
  "tones": [
    { "hz": 2700, "ms": 300 },
    { "hz": 2000, "ms": 300 },
    { "hz": 3200, "ms": 400 }
  ],
  "loop": 0
}
```

Response:
```json
{
  "command": "pmu-beep-play",
  "code": 0
}
```

**modem-network-setup**
Request:
```json
{
  "command": "modem-network-setup",
  "apn": "",
  "user": "",
  "password": "",
  "auth": "",
  "disable-connection-5g-fail-auto-reset": 0,
  "modem-iface-auto-stop-if-wired": 1
}
```

- auto: default, need to set "modem-iface-auto-stop-if-wired": 1
- 4g/5g only: just set wan disabled and set "modem-iface-auto-stop-if-wired": 0
- ethernet only: just set wwan disabled and set "modem-iface-auto-stop-if-wired": 0

Response:
```json
{
  "command": "modem-network-setup", 
  "code": 0
}
```

**modem-network-get**
Request:
```json
{
  "command": "modem-network-get"
}
```

Response:
```json
{
  "command": "modem-network-get", 
  "code": 0,
  "device-type": "5g",
  "apn": "",
  "user": "",
  "password": "",
  "auth": "",
  "disable-connection-5g-fail-auto-reset": 0,
  "modem-iface-auto-stop-if-wired": 1
}
```
**power-on-mode-set**
Request:
```json
{
  "command": "power-on-mode-set",
  "mode": 1
}
```

Response:
```json
{
  "command": "power-on-mode-set", 
  "code": 0
}
```

mode:
- 1: auto power-on if device powered
- 0: do nothing if device powered

**power-on-mode-get**
Request:
```json
{
  "command": "power-on-mode-get"
}
```

Response:
```json
{
  "command": "power-on-mode-get", 
  "code": 0,
  "mode": 1
}
```

**charge-threshold-set**
Request:
```json
{
  "command": "charge-threshold-set",
  "value": 80
}
```

Response:
```json
{
  "command": "charge-threshold-set", 
  "code": 0
}
```

**charge-threshold-get**
Request:
```json
{
  "command": "charge-threshold-get"
}
```

Response:
```json
{
  "command": "charge-threshold-get", 
  "code": 0,
  "value": 80
}
```

**battery-info-get**

Reports the battery capacity the MCU has learned by measuring a full discharge,
along with the accumulated charge cycle count. Both are kept in the MCU's data
flash, so they survive a power cycle.

Request:
```json
{
  "command": "battery-info-get"
}
```

Response:
```json
{
  "command": "battery-info-get",
  "code": 0,
  "supported": true,
  "full-capacity": 5500,
  "cycle-count": 137,
  "nominal-capacity": 6800,
  "capacity-learned": true,
  "learning-active": false
}
```

- `supported` - `false` when the MCU has not reported battery info. This is
  expected on MCU firmware older than `RA2E1260715004`, which does not implement
  the query; `code` is then non-zero and the value fields are omitted.
- `full-capacity` - Capacity in mAh currently used by the fuel gauge.
- `nominal-capacity` - Capacity in mAh the battery is rated for. Comparing it
  against `full-capacity` shows how far the pack has aged (the example above is
  a pack down to 81% of its rating).
- `capacity-learned` - `true` once the MCU has measured the capacity itself.
  While `false`, `full-capacity` is just the nominal value, not a measurement.
- `learning-active` - `true` while a measurement is in progress. The MCU starts
  one when the battery reaches full charge and completes it only if the pack is
  then discharged to empty without being charged in between, so a fresh unit can
  take a while to report `capacity-learned`.
- `cycle-count` - Incremented once per accumulated full battery's worth of
  discharge; it does not require the discharge to be continuous.
