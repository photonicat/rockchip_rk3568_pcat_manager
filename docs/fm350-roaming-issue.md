# FM350-GL Roaming Failure — Diagnosis

File under investigation: `src/fm350-mm.py`

Symptom: `src/fm350-mm.py` brings up a data connection on a home-network SIM but fails on a roaming SIM (no IP assigned, or PDP activation returns ERROR, or registration never completes).

Below are the concrete reasons the current implementation breaks on a visited (roaming) PLMN, in order of impact, with references to the official FM350 AT manual and 3GPP/GSMA specs.

---

## 1. Hard-coded `IPV4V6` PDP type — the primary blocker

Location: `src/fm350-mm.py:159`

```python
sr.send_data('AT+CGDCONT={0},"IPV4V6","{1}"'.format(pdp_index, apn_str))
```

The script unconditionally requests PDP type `IPV4V6` for every dial. On a home SIM most carriers support dual-stack in a single bearer, so it works. On a roaming SIM it frequently does not, because:

- GSMA IR.33 / RFC 7445 specify that when the home HLR/HSS sees a visited SGSN/MME that is not confirmed dual-stack capable, it **strips `IPv4v6`** from the subscriber profile via the Insert Subscriber Data procedure and only allows `IPv4` or `IPv6`.
- Many visited carriers reject `IPv4v6` PDP requests with a *permanent* APN-level error rather than a retryable per-PDP-type error. `AT+CGACT=1,<cid>` then fails and no IP is ever assigned.
- This is a well-known cross-vendor issue (Quectel, Sierra, Fibocom all hit it). Forcing `"IP"` (IPv4 only) resolves it on most visited networks.

Fix direction: try `AT+CGDCONT=<cid>,"IP","<apn>"` first; fall back to `"IPV4V6"` or `"IPV6"` only if IPv4 activation explicitly fails. Make PDP type configurable via a CLI flag.

## 2. `pdp_index = 0` is the wrong CID

Locations: `src/fm350-mm.py:402`, `src/fm350-mm.py:520`

```python
pdp_index = 0
...
fm350_at_dial(sphandle, pdp_index, apn)
```

Per 3GPP TS 27.007, the `<cid>` parameter in `AT+CGDCONT` starts at **1**. CID 0 is reserved on most MediaTek/Fibocom stacks and on LTE/5G it collides with the **initial EPS attach context** managed by the modem firmware itself. Using `cid=0`:

- Corrupts the attach profile if the modem accepts the write at all.
- Is especially damaging on roaming, because a wrong attach profile causes the visited network to reject the **attach itself** (not just the secondary PDN activation). From the host side this looks like "no roaming service".

For comparison: `wargio/fm350-util` uses `cid=5` as its default; `cid=1` is the conservative 3GPP default and the one used in every FM350 community recipe.

Fix direction: change default `pdp_index` to `1` (or make it configurable).

## 3. No registration check before PDP activation

Location: `src/fm350-mm.py:152-176` (`fm350_at_dial`)

```python
sr.send_data("AT+COPS=0,0")
time.sleep(1)
...
sr.send_data('AT+CGDCONT={0},"IPV4V6","{1}"'.format(pdp_index, apn_str))
...
sr.send_data("AT+CGACT=1,{0}".format(pdp_index))
```

`AT+COPS=0,0` is correct (`<mode>=0` automatic network selection, `<format>=0` long alphanumeric operator name format), but:

- The script waits only a few seconds before issuing `CGDCONT` + `CGACT`. Roaming registration (especially 5G-NSA / LTE on a visited PLMN) regularly takes **15–60 s** while the modem evaluates the forbidden PLMN list, performs ESM procedures, etc.
- The script **never polls `AT+CEREG?` / `AT+CGREG?`** to confirm a *registered* state before activating the PDP context. A PDP activation issued while registration is still in "searching" state (`2`) returns ERROR on many firmwares. The accepted states are `1` (registered, home) and `5` (registered, roaming).
- There is no `AT+CMEE=2` early in the dial, so all failures come back as bare `ERROR` with no CME error code — making the roaming failure mode invisible in logs.
- The current `AT+CGDCONT` failure handling prints an error and calls `sys.exit(6)` (`src/fm350-mm.py:164-167`), but the `AT+CGACT` failure handling (`src/fm350-mm.py:174-175`) only prints a warning and continues, so the watch loop proceeds with no context.

Fix direction: issue `AT+CMEE=2` early, then after `AT+COPS` poll `AT+CEREG?` / `AT+CGREG?` in a ~60 s loop and only proceed when state is `1` or `5`.

## 4. Minor contributors

- **`AT+GTDUALSIM=0`** (`src/fm350-mm.py:123`): forces SIM slot 0. If the board has a dual-SIM carrier and the roaming SIM is in slot 1, this silently picks the wrong SIM.
- **No `AT+CGAUTH` support**: APNs that require PAP/CHAP authentication will never authenticate — common on MVNO roaming profiles.
- **Hard-coded netmask / gateway** (`src/fm350-mm.py:298-299`): `255.255.255.0` netmask and `x.x.x.1` gateway are assumptions. Roaming carriers frequently hand out `/30` point-to-point links or other topologies, so the modem gets an IP but the host default route is wrong. This is a pre-existing bug but surfaces more on foreign carriers.

---

## Recommended fix order

1. Change default `pdp_index` from `0` to `1`.
2. Try `AT+CGDCONT=1,"IP","<apn>"` first; only fall back to `IPV4V6` / `IPV6` on explicit failure. Add `AT+CMEE=2` at the top of `fm350_dial_prepare`.
3. Before `AT+CGACT`, poll `AT+CEREG?` (and `+CGREG?`) with a ~60 s timeout, accepting states `1` (home) or `5` (roaming).
4. Add optional `AT+CGAUTH=<cid>,<auth>,"<user>","<pass>"` support via CLI flags.
5. Derive netmask / gateway from the modem (e.g. use `AT+CGCONTRDP=<cid>`) instead of assuming `/24` + `.1`.

Items 1 and 2 are the minimum patch to unblock roaming; 3–5 are reliability improvements.

---

## References

- [Fibocom FM350 AT Commands User Manual V2.10 (PDF)](https://www.minipc.de/support_db/support_files/Fibocom_FM350_AT%20Commands%20User%20Manual_V2.10.pdf)
- [RFC 7445 — Analysis of Failure Cases in IPv6 Roaming Scenarios](https://datatracker.ietf.org/doc/html/rfc7445)
- [GSMA IR.33 GPRS Roaming Guidelines](https://www.gsma.com/newsroom/wp-content/uploads/IR.33-v10.0.pdf)
- [AT+COPS parameter reference (Onomondo)](https://onomondo.com/blog/at-command-cops/)
- [AT+CEREG reference (Onomondo)](https://onomondo.com/blog/at-command-cereg/)
- [AT+CGREG reference (Onomondo)](https://onomondo.com/blog/at-command-cgreg/)
- [wargio/fm350-util — reference CLI (default cid=5)](https://github.com/wargio/fm350-util)
- [OpenWrt thread: FM350-GL setup, shows `AT+CGDCONT=1,"IP",...` working](https://forum.openwrt.org/t/setting-up-fibocom-fm350-gl-modem-on-my-zbt-wg1608/185168)
