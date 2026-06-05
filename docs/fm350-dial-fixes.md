# FM350 dial-up fixes (`src/fm350-mm.py`)

**Branch:** `c2h2dev`
**Author:** c2h2 (yiling.cao@gmail.com)
**Symptom reported:** FM350-GL modem with a valid SIM "won't dial up the internet" — no WAN connectivity through the modem even though the SIM, NIC and modem hardware are all fine.

---

## TL;DR

The modem was **never the problem**. On the affected unit the modem had already:

- SIM `READY` (China Unicom, MCC/MNC `46001`)
- Registered on the home network (`+CEREG: 2,1`)
- Activated PDP context 0 and obtained an IP (`AT+CGPADDR` → `10.67.79.46`)
- Reachable internet on `eth2` (`ping 8.8.8.8`, `ping 223.5.5.5` both 0% loss)

…yet OpenWrt reported no internet, because the `wwan_fm350` interface was left **administratively down** (`disabled=1` / `auto=0`) so `netifd` never brought `eth2` up or installed a default route through it.

The root cause is in our own dialer: **`fm350-mm.py` forces `uci set network.wwan_fm350.auto=0` on every successful dial.** That makes the modem WAN survive only inside a single dialer run and silently break on the next reboot or `network reload`. This branch fixes that plus three related robustness bugs.

---

## Root cause (the one that broke connectivity)

`fm350_at_watch_ipaddr()` writes the OpenWrt interface config after the modem gets an IP, and included:

```python
os.system("uci set network.{0}.auto=0".format(fm350_openwrt_interface_name))
```

With `auto=0`, `netifd` will **never** raise `wwan_fm350` on its own — not at boot, not after `/etc/init.d/network reload`, not after `ifdown`. The interface only comes up via the explicit `ifup wwan_fm350` the dialer fires at the end of a *successful* dial. So any of the following leaves you with a connected modem but a **down** OpenWrt interface and no modem default route:

- a reboot (netifd skips `auto=0` ifaces at boot),
- a `network`/`firewall` reload that bounces interfaces,
- the dialer's own 10× retry / re-exec landing on a path that ran `ifdown` but not the trailing `ifup`,
- a transient watch-loop exit (see bug #2 below) triggering a full `CFUN=0/CFUN=1` modem reset.

**Fix:** set `auto=1` so OpenWrt owns the interface lifecycle and keeps it up across boots/reloads. The dialer still supplies the IP; it no longer fights `netifd`.

---

## The four changes in this branch

### 1. `auto=0` → `auto=1` — root cause (`fm350_at_watch_ipaddr`)
The interface is now brought up by `netifd` at boot and kept up across `network reload`, instead of depending on the dialer winning a race every time. **This is the fix for the reported "won't dial up" symptom.**

### 2. Watch loop no longer tears down a working link on a transient serial read
`fm350_at_watch_ipaddr()` previously returned `False` on **any** hiccup — a slow `AT+CGPADDR` reply where `OK` wasn't in the buffer yet, an empty/garbled response, etc. The caller `fm350_at_watch()` did `if not ...: break`, so one slow serial read would exit the watch loop → `main()` returns → process re-execs → full `CFUN=0/CFUN=1` modem reset (5–10 s of downtime) for what was just a late read.

Now those transient cases return `None` ("no new info, keep watching"). The loop only breaks on an explicit `False` (genuine confirmed loss). `True`/`None` keep watching.

### 3. IPv6-only / IPv4v6 bearers no longer kill the watch loop
The same function treated any non-dotted-quad `AT+CGPADDR` field as fatal (`len(ipparts) != 4 → return False`). On an IPv6-only PDP the first address is a colon-separated IPv6, which tripped this and broke the loop, forcing the reset/retry storm. It now returns `None` (skip this poll) instead of treating it as fatal. (Note: only the IPv4 leg is configured for routing today; IPv6 plumbing is a separate follow-up — see below.)

### 4. Serial reader survives non-UTF-8 bytes (`SerialReader._read_loop`)
`self.ser.readall().decode('utf-8')` would raise `UnicodeDecodeError` on stray non-UTF-8 bytes from the modem, **inside the daemon reader thread**. That kills the thread silently; `recv_data*` then returns empty forever and the modem looks dead. Changed to `decode('utf-8', errors='replace')` (same approach used in the ad-hoc AT diagnostic script).

---

## Verification performed on the affected unit

Before the fix — modem fully connected, but:
```
network.wwan_fm350.disabled='1'
network.wwan_fm350.auto='0'
eth2 -> DOWN, no default route via modem
```
Manually bringing `eth2` up with the modem-assigned IP gave working internet
(`ping 8.8.8.8` 211 ms, `ping 223.5.5.5` 23 ms, 0% loss), confirming the modem
path was live and the block was purely the OpenWrt interface state.

After enabling the interface (`auto=1` + `ifup`):
```
eth2 -> UP, 10.x.x.x/24
default via <modem-gw> dev eth2 metric 14   # backup behind wired WAN (eth0, metric 1)
ping 223.5.5.5 via eth2 -> 0% loss
```

The `auto=1` code change makes this state survive reboots instead of needing a manual re-enable.

---

## Known issues NOT fixed in this branch (follow-ups)

These were found during review but are out of scope for the connectivity fix:

- **Hardcoded APN `cbnet`.** `main()` hardcodes `apn = "cbnet"` (China Broadnet) and pcat-manager launches the script as `fm350-mm.py -4 -6` — but argparse only defines `-s/--apn`, so `-4 -6` are silently discarded and the APN is never overridable. Every SIM gets `cbnet` regardless of carrier. It happened to work on a Unicom SIM because the network fell back to an operator-default bearer; a stricter carrier/SIM would fail PDP activation. **Recommend:** plumb the APN through from pcat-manager config and/or honor a real `-4/-6` flag.
- **`AT+CGDCONT` mislabeled as "PDP activation."** `CGDCONT` only *defines* a context and returns `OK` almost unconditionally, so the `IPV4V6/IP/IPV6` fallback loop is effectively dead code and the "PDP context activated" log line is misleading. Real activation is the later `AT+CGACT`.
- **Gateway/netmask are guessed** (`x.y.z.1`, `/24`). Cellular PDP addresses are typically point-to-point `/32`; the correct gateway and DNS come from `AT+CGCONTRDP`, which we never query. Works today by luck of the `.1`-gateway + on-link route; fragile on other carriers.
- **IPv6 routing not actually configured.** The IPv6 address from `CGPADDR` field 2 is parsed but never installed; only the IPv4 leg is routed.
- **Inconsistent `sr.close()` on failure paths** in `fm350_at_dial` — relies on `os.execv` replacing the process to clean up the fd/thread.

---

## How to test after merge

1. Flash/deploy `src/fm350-mm.py` to `/usr/bin/fm350-mm.py` (pcat-manager respawns it).
2. Confirm a successful dial writes `auto=1`:
   `uci get network.wwan_fm350.auto` → `1`
3. **Reboot** and confirm `eth2` comes up on its own with a default route via the modem (metric 14) and internet is reachable — this is the case that was broken before.
4. Optional: `/etc/init.d/network reload` and confirm the modem WAN stays up.
