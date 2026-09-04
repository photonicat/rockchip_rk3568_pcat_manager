# FM350-GL dial-up: how `fm350-mm` brings data up, and why it used to drop

Dialer: `src/fm350-mm.c` (static C, launched by pcat-manager's modem manager
as `fm350-mm -4 -6 [-s <apn> [<user> <password> <auth>]]`).

This document is the current state of the FM350 dialer. The history of the
older python-era fixes (the `auto=0` netifd bug, the transient-read watch-loop
exits, UTF-8 reader crash) is kept at the end.

---

## Symptom (2026-09)

"5G is unstable, often on 4G; forcing 5G keeps dropping the connection. The
same SIM is perfect in an RM520." China Unicom SIM (46001), FM350-GL firmware
`81600.0000.00.29.23.22`, USB RNDIS mode 41.

`modem-log-get` showed the real pattern. Every "drop" was the dialer's own
doing:

```
Registered on network '' (roaming=NO)
Initial PDP context (0) activation attempt 1 failed:   +CME ERROR: 5841   (x6)
AT+CGACT with PDP type IP failed:     +CME ERROR: 5847
AT+CGACT with PDP type IPV4V6 failed: +CME ERROR: 5847
AT+CGACT with PDP type IPV6 failed:   +CME ERROR: 5847
Data activation failed on preferred RAT (AUTO); falling back to LTE-only...
PDP context 0 (initial, operator-assigned APN) activated (attempt 1)
...  (60 s / 10 min / 20 min / 40 min / 80 min later)
On fallback RAT; attempting to return to preferred RAT (AUTO)...
After preferred-RAT re-attempt, registered on NR/5G (COPS act=11); re-dialing
Initial PDP context (0) activation attempt 1 failed:   +CME ERROR: 5841
...
```

So: the modem registered on 5G SA every time, every PDP activation on SA
failed, the dialer parked on LTE, and then tore the LTE bearer down on its
re-climb schedule to try 5G again, failed again, and re-dialed LTE with a new
IP. Six IP changes in three hours on the bench, all self-inflicted. The
"force 5G" preference was the same failure without the LTE parking.

## Root cause: 5G SA was never told an APN

Verified by hand on the modem (pcat-manager stopped, `/dev/ttyUSB1`):

| What the old dialer sent | On LTE (act 7) | On 5G SA (act 11) |
|---|---|---|
| `AT+CGACT=1,0` (initial context, APN `""`) | OK, network assigns `3gnet.MNC001.MCC460.GPRS` | `+CME ERROR: 5841` (5848 on first boot) |
| `AT+CGDCONT=1,"IP","cbnet"` + `AT+CGACT=1,1` | n/a (context 0 already worked) | `+CME ERROR: 5847` |
| **`AT+CGDCONT=5,"IPV4V6","3gnet"` + `AT+CGACT=1,5`** | OK | **OK in ~1 s, IPv4+IPv6, DNS, data flows on eth2** |

- On LTE the attach itself creates the default bearer with whatever APN the
  subscription says, so the "initial context" with an empty APN works and the
  dialer never needed to know the APN.
- On 5G SA there is no attach bearer. Every PDU session is set up explicitly
  and must name a DNN. Context 0 with an empty APN is refused (5841/5848).
- The only explicit APN the old dialer knew was the hard-coded `cbnet` (China
  Broadnet), because pcat-manager launches it with `-4 -6` and no `-s`. On
  Unicom's 5G core that is refused (5847).
- The RM520 does not have this problem because quectel-cm always defines a
  real profile, and Quectel firmware auto-fills the carrier APN from the SIM.

A second, independent bug made it worse: **the old dialer used cid 1 for its
explicit context, and on the MediaTek stack cid 1 is the IMS (VoLTE) profile**
(`+CGDCONT: 1,"IPV4V6","ims"`; `AT+CGCONTRDP=1` shows the live `ims` bearer).
Every dial overwrote that profile with `cbnet`. `AT+CGDCONT=1` restores the
modem default and IMS re-registers; the new dialer does that once if it finds
a leftover.

## What the dialer does now

### APN resolution (`resolve_apn`)

First hit wins:

1. `-s <apn>` from pcat-manager (the web UI's APN field).
2. The APN learned from the network on an earlier LTE attach of **this SIM**
   (`/etc/pcat-modem-apn.json`, keyed by IMSI; a SIM swap ignores it).
3. A small built-in MCC+MNC table: China Mobile `cmnet`, China Unicom `3gnet`,
   China Telecom `ctnet`, China Broadnet `cbnet`.
4. None: use the initial context (LTE only). Once that is up, read the
   network-assigned APN back with `AT+CGCONTRDP=0`, strip the
   `.MNCxxx.MCCxxx.GPRS` operator id, and cache it. The next 5G attempt
   (the re-climb, ~60 s later) names it and succeeds.

A table guess is cached only after the network accepted it. A configured APN
is never cached, so clearing the field in the UI returns to automatic mode.

### Contexts

- Data lives on **cid 5** (`PDP_CID_DATA`). The RNDIS interface carries
  whichever context is active; verified for cid 0 and cid 5.
- cid 0 is left as the factory `IPV4V6,""` initial context.
- cid 1 is never written; a leftover non-`ims` APN there is reset with
  `AT+CGDCONT=1`.
- PDP types are tried in the order IPV4V6, IP, IPV6. The host only plumbs the
  IPv4 leg; the modem announces the IPv6 prefix on the RNDIS link itself.
- `AT+CGAUTH=5,<prot>,"<user>","<pass>"` is set when pcat-manager passes a
  login (PAP=1, CHAP=2, MsChapV2 is mapped to CHAP; the FM350 has nothing
  closer).

### Radio profile = GTACT + E5GOPT

`AT+GTACT` (RAT: 20 auto / 2 LTE-only / 14 NR-only) and `AT+E5GOPT` (a
**persistent** bitmask: 1 LTE, 2 NR SA, 4 NR NSA; factory 7) together form a
`rat_profile_t`.

- The preferred profile for AUTO/LTE/NR5G always carries `E5GOPT=7`, so a box
  can never be left with SA silently disabled by an earlier fallback.
- The registers are only **written when they differ** from what we want, and
  the radio is only cycled (`CFUN=0/1`, ~30-40 s) when something was written
  or the previous dial failed outright. A re-dial after a plain bearer drop
  therefore costs a few seconds, not a re-registration.
- Because the web UI writes band locks as `AT+GTACT=<rat>,<pref1>,<pref2>,
  <bands...>`, the dialer remembers that tail while the preferred RAT is in
  force and re-attaches it when returning to the preferred RAT, instead of
  wiping the band selection with a bare `AT+GTACT=20`.
- AUTO's fallback when 5G registers but cannot carry data is now
  "SA off" (`GTACT=20` + `E5GOPT=5`): the modem anchors on LTE, which always
  carries data, and may still add an NR carrier through EN-DC where the LTE
  cell offers it. A user LTE/NR5G lock falls back to full AUTO as before.
  The re-climb schedule (60 s, then 10 min doubling to ~5.3 h, only when the
  link is idle) is unchanged.

### Registration and reporting

- `AT+CEREG=2`, `AT+CGREG=2`, `AT+C5GREG=2` are enabled; registration is
  accepted from any of them in state 1 (home) or 5 (roaming).
- `AT+COPS?` on this firmware has no space after the colon
  (`+COPS:0,2,"46001",11`); the old parser expected one and always logged an
  empty operator. The dialer now reports the numeric PLMN and a name decoded
  from UCS-2 (`中国联通`), and emits `CMD=ISPINFO,...` so pcat-manager's
  `modem-status-get` shows the ISP.
- `CMD=SIGNALINFO,MODE=NR5G-SA` for `AT+ERAT?` act 11/12, `NR5G-NSA` for
  10/13/14; pcat-manager maps both to its 5G mode.
- `+CGEV` deactivation URCs only count as a loss for our own cid (or on a
  detach). The IMS PDN on cid 1 comes and goes on its own and must not tear
  the data bearer down.

### pcat-manager side (`src/modem-manager.c`)

- FM350 is launched with `-s <apn> <user> <password> <auth>` when a login is
  configured, the same positional form as quectel-cm.
- The "5G-fail auto reset" (rfkill power cycle of the modem after 10 min off
  5G) is skipped for the FM350 helper. It is a quectel-cm recovery; the FM350
  dialer manages the RAT itself, and on AUTO the modem moves between NR and
  LTE with coverage, so the reset only turned ten minutes of LTE coverage into
  a modem power cycle and a dropped connection.

## Verification (bench, 2026-09-04)

- Fresh start, no cache: registered on NR SA in 3 s, `3gnet` from the table,
  cid 5 up with IPv4+IPv6, `MODE=NR5G-SA`, RSRP -84..-91 dBm, no fallback, no
  radio cycle. Ping/HTTP through eth2 fine.
- `FM350_DEBUG_FAIL_PREFERRED=1` (test hook that reports the first
  preferred-RAT activation as failed): E5GOPT 7→5, radio cycle, LTE
  registration, cid 5 up on LTE (~40 s), re-climb 60 s later (E5GOPT 5→7,
  cycle), NR SA, cid 5 up, "Data plane verified on preferred RAT; clearing the
  fallback streak".
- Dead data plane (`iptables -I OUTPUT -o eth2 -p icmp -j DROP` for 150 s):
  four failed probes on the proven 5G bearer → escape to SA-off → LTE; the
  unproven LTE bearer failed two probes while the rule was still in place and
  re-dialed on LTE without a radio cycle; after the rule was removed the LTE
  bearer proved, the re-climb went back to SA and cleared the streak.
- Web-UI preference file switched NR5G → LTE → AUTO: each change re-dialed
  within ~10 s, wrote GTACT 14 / 2 / 20 with one radio cycle each, and came up
  with data on NR SA / LTE / NR SA respectively.
- Under pcat-manager (`/usr/bin/fm350-mm`) and across a reboot: dialed onto NR
  SA at boot with the cached APN, `modem-status-get` reports mode `5g`,
  ISP `中国联通`, PLMN `46001`.
- Deliberately wrong configured APN (`-s wrongapn`): China Unicom's SA core
  accepted it with PDP type IP (IPV4V6 gave 5702), and it was correctly not
  cached as learned.
- `AT+E5GOPT=5` on this cell registers on LTE B3 but never adds an EN-DC leg
  (no NSA anchor here), so on this network SA is the only real 5G path. The
  fallback still holds data on LTE as before.
- Observation: after a PDU session on cid 5 the modem copies the APN into
  context 0 (`+CGDCONT: 0,"IPV4V6","3gnet"`); the dialer never writes cid 0
  itself. Harmless for the same SIM.

Bench-box note: the pcat-manager binary carrying the modem-manager.c change
could not be cross-built on the Mac (device libraries are `sstrip`ped, so
lld cannot link against them), so it ships with the next firmware build. The
bench unit got the equivalent runtime setting via the socket API
(`modem-network-setup` with `disable-connection-5g-fail-auto-reset: 1`,
stored in `/etc/pcat-manager-userdata.conf`).

## How to test after a firmware build

1. `modem-log-get` (or `/tmp/pcat-manager.sock`) right after boot: expect
   `Using APN '<apn>' (carrier table|learned from network|configured)` and
   `PDP context 5 activated`, then `MODE=NR5G-SA` lines, no
   `falling back` line on a SIM with working 5G.
2. `cat /etc/pcat-modem-apn.json` shows the SIM's IMSI and APN.
3. `AT+CGDCONT?` on `/dev/ttyUSB3` (web UI port, share carefully) shows
   `1,"IPV4V6","ims"` untouched and `5,"IPV4V6","<apn>"`.
4. Web UI 5G-only / 4G-only switches re-dial within ~10 s and land on the
   chosen RAT.

---

## Earlier fixes (python era, kept for reference)

- `auto=0` on `network.wwan_fm350` left the interface down after every
  reboot/`network reload`; the dialer now writes `auto=1`.
- A slow `AT+CGPADDR` read no longer exits the watch loop (which used to
  trigger a full `CFUN` reset).
- IPv6-only/IPv4v6 bearers no longer kill the watch loop.
- The serial reader survives non-UTF-8 bytes.
- Known remaining limitation: the host only configures the IPv4 leg; the
  gateway is assumed to be `x.y.z.1/24` on the RNDIS link (works on every
  carrier seen so far because the modem answers for that address).
