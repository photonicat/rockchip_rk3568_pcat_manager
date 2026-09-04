/* fm350-mm - Fibocom FM350 modem dialer for pcat-manager.
 *
 * C replacement for fm350-mm.py. Same stdout protocol (CMD=... lines
 * consumed by pcat-manager's modem manager). Invocation:
 *   fm350-mm [-4] [-6] [-s <apn> [<user> <password> <auth>]]
 * with no APN the dialer resolves one itself (see "APN resolution" below).
 * Exit codes:
 *   1 - no FM350 modem detected
 *   2 - no network interface / serial ports found
 *   3 - no serial port answering AT commands
 *   4 - dial preparation failed (CFUN/SIM)
 *   6 - PDP activation failed
 *
 * Serial I/O is fully event-driven (select() with timeouts); the process
 * sleeps between watch polls and consumes no CPU while idle.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE     /* for memmem() */
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <ctype.h>
#include <dirent.h>
#include <termios.h>
#include <stdarg.h>
#include <stdint.h>
#include <time.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

#define FM350_ID_VENDOR 0x0E8D
#define FM350_ID_PRODUCT 0x7127
#define FM350_OPENWRT_IFACE "wwan_fm350"

#define USB_SYSFS_ROOT "/sys/bus/usb/devices"

#define AT_RESP_MAX 8192
#define MAX_SERIAL_PORTS 8

#define WATCH_POLL_INTERVAL 10      /* seconds between CGPADDR polls */
#define WATCH_SIGNAL_EVERY 3        /* signal info every N polls */
#define WATCH_MAX_MISSES 12         /* polls without IPv4 before re-dial */

/* Data-plane liveness watchdog. AT+CGPADDR only proves the modem still holds
 * an address, not that packets actually flow: on a silently dead bearer the
 * address lingers while nothing routes (observed on the 5G-SA reject). So on
 * top of the CGPADDR poll we (a) enable +CGEV URCs and treat a PDP
 * deactivation/detach event as a confirmed loss, and (b) periodically ping a
 * public host through the modem interface, requiring several consecutive
 * failures before forcing a re-dial so a transient blip does not tear down a
 * good link.
 *
 * The probe targets are public anycast DNS resolvers, NOT the RNDIS gateway:
 * the FM350's local gateway does not answer ICMP even when the bearer is
 * healthy, so pinging it would false-positive and tear down a working link.
 * A probe counts as success if ANY target replies. */
#define WATCH_PING_EVERY 3          /* ping every N polls */
#define WATCH_PING_MAX_FAILS 4      /* consecutive probe fails before re-dial */
#define WATCH_PING_COUNT 2          /* ICMP echoes per target */
#define WATCH_PING_TIMEOUT 3        /* seconds per target */

/* Until a bearer has passed its FIRST probe it gets a much shorter leash:
 * probed every poll and declared dead after this many consecutive failures.
 * The 30s-cadence/4-fail schedule above exists to keep a transient blip from
 * tearing down a proven link — but a bearer that has never forwarded a single
 * packet has earned no such benefit of the doubt, and on the FM350's dead-5G
 * fault it IS the steady state: waiting the full ~120s just delays the escape
 * to the fallback RAT by a minute and a half on ~60% of boots. */
#define WATCH_PING_UNPROVEN_FAILS 2

static const char *g_watch_ping_hosts[] = {"223.5.5.5", "119.29.29.29"};

#define MAX_ATTEMPTS 10
#define ATTEMPT_RETRY_DELAY 10      /* seconds between full retries */
#define ATTEMPT_RESET_UPTIME 600    /* stable secs before attempt reset */

/* Preferred radio access technology, controlled with the Fibocom-specific
 * AT+GTACT (NOT the 3GPP AT+WS46, which the FM350 accepts but ignores for NR:
 * WS46=31 leaves the modem on LTE and never re-selects 5G — verified on
 * hardware). GTACT is also what the web UI (/modem#modem_adv) uses, so the
 * dialer and UI speak the same RAT language.
 *
 *   AT+GTACT=20  auto, all RATs incl. NR (the default we want — try 5G first)
 *   AT+GTACT=2   LTE-only (user 4G lock)
 *   AT+GTACT=14  NR-only (user 5G lock)
 *
 * 5G SA refuses a PDU session that names no APN (or a wrong one) with a vendor
 * CME error (5841/5847/5848 seen on China Unicom) while LTE attaches happily
 * with the network-assigned APN; that is handled by the APN resolution below.
 * If 5G still cannot carry data we fall back to an LTE-anchored profile (SA
 * masked via AT+E5GOPT, see fallback_profile_for), then — once a stable bearer
 * is up — periodically try to climb back (see WATCH_PREF_RETRY_POLLS). */
#define GTACT_AUTO 20               /* auto: GSM/UMTS/LTE/NR, NR preferred */
#define GTACT_LTE_ONLY 2            /* E-UTRAN (LTE) only, no NR */
#define GTACT_NR_ONLY 14            /* NR-RAN (5G) only, no LTE */

/* AT+E5GOPT: which 5G architectures the modem may use. A PERSISTENT bitmask
 * (survives reset and power cycle, unlike AT+GTACT):
 *   bit0 (1) LTE, bit1 (2) NR SA ("option 2"), bit2 (4) NR NSA / EN-DC
 *   ("option 3"). Factory default 7 = everything.
 * Turning SA off (5) keeps the anchor on LTE and lets the modem add an NR
 * carrier through EN-DC where the LTE cell offers it, so a SIM whose SA
 * subscription cannot carry data still gets whatever NSA 5G there is instead
 * of being locked to plain LTE. Because it is persistent, every dial that
 * asserts the user's preferred RAT also asserts the full default, so a box
 * can never be left with SA silently disabled by a previous run. */
#define E5GOPT_ALL 7                /* LTE + NR SA + NR NSA (factory default) */
#define E5GOPT_NO_SA 5              /* LTE + NR NSA only */

/* A radio profile: which AT+GTACT value and which AT+E5GOPT mask enact it. */
typedef struct
{
    int gtact;
    int e5gopt;
} rat_profile_t;

/* ---------------------------------------------------------------------- */
/* PDP context (cid) selection and APN                                    */
/* ---------------------------------------------------------------------- */

/* The MediaTek stack behind the FM350 reserves context 1 for its own IMS
 * (VoLTE) PDN: a factory modem reads back
 *     +CGDCONT: 1,"IPV4V6","ims",...
 * and AT+CGCONTRDP=1 shows the live "ims" bearer. Earlier versions of this
 * dialer defined the data context on cid 1, which silently overwrote that
 * profile (and, with the wrong APN, made AT+CGACT=1,1 fail with the vendor
 * error 5847). The data bearer therefore lives on its own cid, and a cid 1
 * that still carries a leftover non-IMS APN is put back to its default with
 * AT+CGDCONT=1 (verified on hardware: the modem restores the "ims" profile and
 * IMS re-registers).
 *
 * cid 0 is the "initial" context: on LTE the attach itself creates its
 * bearer with whatever APN the network assigns to the subscription, so
 * AT+CGACT=1,0 works there with no APN knowledge at all. On 5G SA there is no
 * attach bearer - every PDU session is set up explicitly and MUST name a DNN -
 * so AT+CGACT=1,0 with an empty APN is refused (vendor error 5841/5848). This
 * is the whole reason the modem used to "register on 5G but never get data":
 * it was never told an APN that the 5G core would accept. */
#define PDP_CID_DATA 5
#define PDP_CID_INITIAL 0
#define PDP_CID_IMS 1

/* APN resolution order, first hit wins:
 *   1. the APN pcat-manager passes on the command line (web UI setting),
 *   2. the APN learned from the network on an earlier LTE attach of THIS SIM
 *      (persisted in LEARNED_APN_PATH, keyed by IMSI),
 *   3. a small built-in table keyed by the SIM's MCC+MNC,
 *   4. none - fall back to the initial context, which only works on LTE; once
 *      that is up the network-assigned APN is read back (AT+CGCONTRDP) and
 *      learned, so the next 5G attempt can name it.
 * Whatever finally carries data is what gets persisted, so a wrong table
 * entry or a private-APN SIM corrects itself after one LTE attach. */
#define LEARNED_APN_PATH "/etc/pcat-modem-apn.json"

static const struct
{
    const char *plmn;
    const char *apn;
} g_apn_table[] =
{
    {"46000", "cmnet"},  /* China Mobile */
    {"46002", "cmnet"},
    {"46004", "cmnet"},
    {"46007", "cmnet"},
    {"46008", "cmnet"},
    {"46001", "3gnet"},  /* China Unicom */
    {"46006", "3gnet"},
    {"46009", "3gnet"},
    {"46003", "ctnet"},  /* China Telecom */
    {"46005", "ctnet"},
    {"46011", "ctnet"},
    {"46015", "cbnet"},  /* China Broadnet */
};

static char g_imsi[32] = "";
static char g_apn_cli[128] = "";          /* -s <apn> from pcat-manager */
static char g_auth_user[128] = "";
static char g_auth_pass[128] = "";
static int g_auth_type = 0;               /* 0 none, 1 PAP, 2 CHAP, 3 either */
static char g_apn_learned[128] = "";      /* verified on air for g_imsi */

/* Set when the previous dial attempt failed outright, so the next
 * dial_prepare() cycles the radio even if the RAT register already holds the
 * wanted value: a CFUN=0/1 is the only thing that clears some of the modem's
 * stuck states (e.g. the reported 5847 loop). A dial that merely follows a
 * bearer drop does not set it, so re-dials stay fast. */
static int g_force_radio_cycle = 0;

/* Test hook: with FM350_DEBUG_FAIL_PREFERRED set in the environment, the
 * first activation on the preferred RAT is reported as failed so the
 * fallback / re-climb machinery can be exercised on a network where 5G
 * actually works. Never set by pcat-manager. */
static int g_debug_fail_preferred = 0;

/* User RAT preference, chosen in the web UI (/modem#modem_adv) and handed to us
 * via a small JSON file that pc_modem_client.py writes. We read it at every dial
 * and re-check it each watch cycle so a change applies on the fly — no reboot.
 *
 *   PREF_AUTO  prefer 5G, fall back to LTE if 5G cannot carry data, re-climb.
 *   PREF_LTE   user wants 4G: lock LTE; only escape to auto if LTE has no data.
 *   PREF_NR5G  user wants 5G: lock NR;  only escape to auto if 5G has no data.
 *
 * The web UI and this dialer both drive the modem's single persistent AT+GTACT
 * register, so without this shared file the dialer's frequent re-dials would
 * silently overwrite whatever the user selected. The file is the source of
 * truth for intent; the GTACT register is just how we enact it. */
#define MODEM_PREF_PATH "/etc/pcat-modem-pref.json"

typedef enum
{
    PREF_AUTO = 0,
    PREF_LTE,
    PREF_NR5G
} modem_pref_t;

/* Base interval for re-attempting the user's preferred RAT when we had to escape
 * it to keep data flowing: 60 polls x WATCH_POLL_INTERVAL = 10 min. */
#define WATCH_PREF_RETRY_POLLS 60

/* The re-climb is not free: AT+GTACT only takes effect after a CFUN cycle, so
 * the attempt tears the working bearer down and re-dials (tens of seconds of
 * downtime, and it ends back on the fallback RAT if the network still refuses
 * the preferred one). Two guards keep it from being felt:
 *
 *   - Backoff. Each consecutive dial that could only get data up on the
 *     fallback RAT doubles the wait before the next attempt, from
 *     WATCH_PREF_RETRY_POLLS up to a 2^RECLIMB_BACKOFF_MAX_SHIFT multiple
 *     (10 min -> 20 -> 40 ... -> ~5.3 h). It never stops retrying: a 4G-only
 *     plan can be upgraded, a roaming network left, a carrier-side block
 *     lifted, and a box that gave up for the rest of the run would sit on LTE
 *     until something rebooted it. A data activation while actually registered
 *     on the preferred RAT resets the streak.
 *
 *   - Idle gate. When an attempt comes due it waits for a poll interval in
 *     which the modem interface moved less than RECLIMB_IDLE_BYTES, so the
 *     unavoidable outage lands on an idle link instead of interrupting a
 *     transfer. While traffic keeps flowing the attempt simply stays pending
 *     and fires at the first quiet interval. */
#define RECLIMB_BACKOFF_MAX_SHIFT 5     /* cap the doubling at 32x (~5.3 h) */
#define RECLIMB_IDLE_BYTES 8192         /* rx+tx per poll that still counts as idle */
#define RECLIMB_FIRST_POLLS 6           /* first re-climb ~60 s after falling back */
static int g_reclimb_fallback_streak = 0;
static int g_reclimb_defer_logged = 0;

/* The <PreferredAct1>,<PreferredAct2>,<band>... tail that AT+GTACT? reported
 * the last time the register held the user's PREFERRED RAT. The web UI writes
 * band locks as "AT+GTACT=<rat>,<pref1>,<pref2>,<bands...>", so a bare
 * "AT+GTACT=<rat>" from us would wipe them. We only ever write the register
 * when the RAT actually changes, and when we return to the preferred RAT we
 * re-attach this tail so the user's band selection comes back with it. A
 * fallback RAT is always written bare: its band list differs (LTE-only has no
 * NR bands) and the modem simply reverts to all-bands for it. */
static char g_pref_gtact_tail[512] = "";
static int g_pref_gtact_tail_act = -1;    /* the <rat> that tail belongs to */

static int g_os_is_openwrt = 0;
static char g_current_ip[64] = "";

/* Whether this process is currently sitting on a *fallback* RAT — i.e. not on
 * the RAT the user (or the AUTO default) actually wants, because that preferred
 * RAT could register but not carry data. Two cases share this state:
 *   - AUTO pref: preferred is full auto (5G SA first), fallback is the
 *     LTE-anchored profile with SA masked (the classic case).
 *   - LTE/NR5G pref: preferred RAT is the user's lock, fallback is AUTO so the
 *     modem can use the other RAT to keep data alive until the lock works.
 *
 * This lives in the process (not just a dial-local flag) because the fallback
 * RAT is written to the modem's *persistent* AT+GTACT register: without
 * process-level memory, a later bearer drop would re-dial, find data comes
 * straight up on the (still-locked) fallback RAT, conclude "no fallback needed",
 * and lose all knowledge that it must keep trying to return to the preferred
 * RAT — stranding the user off their choice forever. The counter schedules the
 * periodic retry of the preferred RAT. */
static int g_on_rat_fallback = 0;
static unsigned int g_rat_fallback_polls = 0;

/* The user's RAT preference for the current dial, re-read from MODEM_PREF_PATH
 * at each dial and each watch cycle. */
static modem_pref_t g_modem_pref = PREF_AUTO;

static int64_t now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);

    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void status_print(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);

    putchar('\n');
    fflush(stdout);
}

/* ---------------------------------------------------------------------- */
/* User RAT preference (shared with the web UI)                           */
/* ---------------------------------------------------------------------- */

/* Read the user's RAT preference from MODEM_PREF_PATH, written by the web UI's
 * pc_modem_client.py. The file is tiny JSON: {"modem_tech_pref": "AUTO"}. We do
 * not link a JSON parser for one string field — just scan for the known token.
 * Any missing/unreadable/unrecognized file means PREF_AUTO, the safe default
 * (prefer 5G, fall back as needed), so a fresh device with no saved preference
 * behaves exactly as before this feature existed. */
static modem_pref_t read_modem_pref(void)
{
    FILE *fp;
    char buf[256];
    size_t n;

    fp = fopen(MODEM_PREF_PATH, "r");
    if(fp==NULL)
    {
        return PREF_AUTO;
    }

    n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';

    /* Match the quoted value so a substring in a key can never fool us. Order
     * matters only in that each token is distinct. */
    if(strstr(buf, "\"NR5G\"")!=NULL)
    {
        return PREF_NR5G;
    }
    if(strstr(buf, "\"LTE\"")!=NULL)
    {
        return PREF_LTE;
    }

    return PREF_AUTO;
}

static const char *pref_name(modem_pref_t pref)
{
    switch(pref)
    {
        case PREF_LTE:  return "LTE (4G only)";
        case PREF_NR5G: return "NR5G (5G only)";
        default:        return "AUTO";
    }
}

/* The GTACT value that enacts the user's preferred RAT. */
static int pref_gtact(modem_pref_t pref)
{
    switch(pref)
    {
        case PREF_LTE:  return GTACT_LTE_ONLY;
        case PREF_NR5G: return GTACT_NR_ONLY;
        default:        return GTACT_AUTO;
    }
}

/* The radio profile that enacts the user's preferred RAT. Every preferred
 * profile carries the full E5GOPT default so a fallback's "SA off" never
 * outlives the fallback (E5GOPT is persistent in the modem). */
static rat_profile_t pref_profile(modem_pref_t pref)
{
    rat_profile_t p;

    p.gtact = pref_gtact(pref);
    p.e5gopt = E5GOPT_ALL;

    return p;
}

/* The radio profile to escape to when the preferred one registers but cannot
 * carry data:
 *   - from AUTO: keep GTACT auto but switch NR SA off (E5GOPT=5). The
 *     5G-reject case is an SA one (the SA core refuses the PDU session or
 *     forwards nothing on it); with SA masked the modem anchors on LTE, which
 *     always carries data, and still adds an NSA carrier where the LTE cell
 *     offers one - so the user keeps 5G speeds instead of a bare LTE lock.
 *   - from an explicit user lock: open up to AUTO so the other RAT can keep
 *     data alive until the lock works again.
 * Shared by the activation-failure path in at_dial() and the dead-data-plane
 * path in watch_loop() so the two can never disagree about where to go. */
static rat_profile_t fallback_profile_for(modem_pref_t pref,
    const char **name_out)
{
    rat_profile_t p;

    if(pref==PREF_AUTO)
    {
        if(name_out!=NULL)
        {
            *name_out = "LTE-anchored (5G SA off, NSA allowed)";
        }

        p.gtact = GTACT_AUTO;
        p.e5gopt = E5GOPT_NO_SA;

        return p;
    }

    if(name_out!=NULL)
    {
        *name_out = "auto (all RATs)";
    }

    p.gtact = GTACT_AUTO;
    p.e5gopt = E5GOPT_ALL;

    return p;
}

/* ---------------------------------------------------------------------- */
/* APN resolution                                                          */
/* ---------------------------------------------------------------------- */

static const char *apn_from_table(const char *imsi)
{
    size_t i;

    if(imsi==NULL || strlen(imsi) < 5)
    {
        return NULL;
    }

    for(i=0;i<sizeof(g_apn_table)/sizeof(g_apn_table[0]);i++)
    {
        if(strncmp(imsi, g_apn_table[i].plmn, strlen(g_apn_table[i].plmn))==0)
        {
            return g_apn_table[i].apn;
        }
    }

    return NULL;
}

/* Extract a quoted JSON string value for key from buf. 0 on success. */
static int json_get_string(const char *buf, const char *key, char *out,
    size_t outsz)
{
    char pattern[64];
    const char *p, *end;
    size_t len;

    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    p = strstr(buf, pattern);
    if(p==NULL)
    {
        return -1;
    }
    p = strchr(p + strlen(pattern), ':');
    if(p==NULL)
    {
        return -1;
    }
    p = strchr(p, '"');
    if(p==NULL)
    {
        return -1;
    }
    p++;
    end = strchr(p, '"');
    if(end==NULL)
    {
        return -1;
    }

    len = end - p;
    if(len >= outsz)
    {
        len = outsz - 1;
    }
    memcpy(out, p, len);
    out[len] = '\0';

    return 0;
}

/* Load the learned APN for the current SIM. Ignored when the file belongs to
 * a different IMSI: a SIM swap must not inherit the previous card's APN. */
static void learned_apn_load(void)
{
    FILE *fp;
    char buf[512];
    char imsi[64], apn[128];
    size_t n;

    g_apn_learned[0] = '\0';

    if(g_imsi[0]=='\0')
    {
        return;
    }

    fp = fopen(LEARNED_APN_PATH, "r");
    if(fp==NULL)
    {
        return;
    }
    n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';

    if(json_get_string(buf, "imsi", imsi, sizeof(imsi))!=0 ||
       json_get_string(buf, "apn", apn, sizeof(apn))!=0)
    {
        return;
    }

    if(strcmp(imsi, g_imsi)==0 && apn[0]!='\0')
    {
        snprintf(g_apn_learned, sizeof(g_apn_learned), "%s", apn);
        fprintf(stderr, "Learned APN for this SIM: '%s'\n", g_apn_learned);
    }
}

/* Persist apn as the verified APN for the current SIM (temp file + rename so
 * a power cut cannot leave a half-written file). No-op if unchanged. */
static void learned_apn_save(const char *apn)
{
    char tmp_path[sizeof(LEARNED_APN_PATH) + 8];
    FILE *fp;

    if(apn==NULL || apn[0]=='\0' || g_imsi[0]=='\0')
    {
        return;
    }
    if(strcmp(g_apn_learned, apn)==0)
    {
        return;
    }

    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", LEARNED_APN_PATH);
    fp = fopen(tmp_path, "w");
    if(fp==NULL)
    {
        return;
    }
    fprintf(fp, "{\"imsi\": \"%s\", \"apn\": \"%s\"}\n", g_imsi, apn);
    if(fflush(fp)!=0 || fsync(fileno(fp))!=0)
    {
        fclose(fp);
        unlink(tmp_path);

        return;
    }
    fclose(fp);

    if(rename(tmp_path, LEARNED_APN_PATH)!=0)
    {
        unlink(tmp_path);

        return;
    }

    snprintf(g_apn_learned, sizeof(g_apn_learned), "%s", apn);
    fprintf(stderr, "Learned APN '%s' for IMSI %s, saved to %s\n", apn,
        g_imsi, LEARNED_APN_PATH);
}

/* The network reports the APN it assigned as a full network identifier,
 * e.g. "3gnet.MNC001.MCC460.GPRS"; the part before ".mnc" is the APN a PDP
 * context definition wants. In place, case-insensitive. */
static void apn_strip_operator_id(char *apn)
{
    char *p;

    for(p=apn;*p!='\0';p++)
    {
        if(*p=='.' && strncasecmp(p, ".mnc", 4)==0)
        {
            *p = '\0';

            return;
        }
    }
}

/* Pick the APN to dial with, or NULL for "unknown, use the initial context".
 * *source receives a short label for the log. */
static const char *resolve_apn(const char **source)
{
    const char *apn;

    if(g_apn_cli[0]!='\0')
    {
        *source = "configured";

        return g_apn_cli;
    }
    if(g_apn_learned[0]!='\0')
    {
        *source = "learned from network";

        return g_apn_learned;
    }
    apn = apn_from_table(g_imsi);
    if(apn!=NULL)
    {
        *source = "carrier table";

        return apn;
    }

    *source = "none";

    return NULL;
}

/* Polls to wait before the next preferred-RAT re-climb.
 *
 * The FIRST attempt after falling back is deliberately quick
 * (RECLIMB_FIRST_POLLS, ~60 s). The common reason we are here is the FM350's
 * intermittent dead 5G bearer: on ~60% of boots the modem registers on NR,
 * activates a PDP context and forwards nothing, and one LTE bearer is enough to
 * clear it — after which 5G comes straight up. Making the box wait the full
 * WATCH_PREF_RETRY_POLLS (10 min) to discover that would leave it on 4G for ten
 * minutes after every affected boot, which is the whole complaint.
 *
 * From the second consecutive fallback on we use the original base interval and
 * its doubling, so a SIM/plan that genuinely cannot do 5G costs one cheap 60 s
 * probe and then backs off 10 -> 20 -> 40 min ... instead of oscillating. */
static unsigned int reclimb_due_polls(void)
{
    int shift;

    if(g_reclimb_fallback_streak <= 1)
    {
        return RECLIMB_FIRST_POLLS;
    }

    shift = g_reclimb_fallback_streak - 2;

    if(shift > RECLIMB_BACKOFF_MAX_SHIFT)
    {
        shift = RECLIMB_BACKOFF_MAX_SHIFT;
    }

    return (unsigned int)WATCH_PREF_RETRY_POLLS << shift;
}

/* Bytes moved on the modem interface in both directions, or 0 when the counters
 * cannot be read. */
static unsigned long long iface_total_bytes(const char *iface)
{
    static const char *const names[] = {"rx_bytes", "tx_bytes"};
    char path[256];
    unsigned long long total = 0;
    size_t i;

    if(iface==NULL || iface[0]=='\0')
    {
        return 0;
    }

    for(i=0;i<sizeof(names)/sizeof(names[0]);i++)
    {
        FILE *fp;
        unsigned long long v = 0;

        snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/%s",
            iface, names[i]);

        fp = fopen(path, "r");
        if(fp==NULL)
        {
            return 0;
        }
        if(fscanf(fp, "%llu", &v)!=1)
        {
            v = 0;
        }
        fclose(fp);

        total += v;
    }

    return total;
}

/* True when the link has been quiet enough over the last poll to absorb the
 * re-climb outage. *last_bytes carries the previous sample and is refreshed on
 * every call, so this must be called once per watch poll or the delta would
 * span several and always look busy.
 *
 * Reports idle when the counters are unreadable, missing, or were reset (a
 * re-created netdev): we cannot measure the link then, and never climbing would
 * strand the box on the fallback RAT - worse than a possible short blip. */
static int reclimb_link_idle(const char *iface, unsigned long long *last_bytes)
{
    unsigned long long now = iface_total_bytes(iface);
    unsigned long long prev = *last_bytes;

    *last_bytes = now;

    if(now==0 || prev==0 || now < prev)
    {
        return 1;
    }

    return (now - prev) < RECLIMB_IDLE_BYTES;
}

/* Materialize MODEM_PREF_PATH with the AUTO default when it is missing (or was
 * left empty by a power cut mid-write).
 *
 * read_modem_pref() already defaults to PREF_AUTO without the file, so this is
 * not about our own behaviour - it is about the file being the *shared* record
 * of intent. The web UI reads it to decide what /modem#modem_adv shows and falls
 * back to the modem's live AT+GTACT? readback when it is absent. So on a freshly
 * flashed box a modem whose persistent GTACT register happens to hold LTE-only -
 * from the factory, a previous owner, or an LTE fallback a previous run left
 * behind - reads out as "4G only" and reads that way forever, because nothing
 * ever writes the register back until a user saves the page by hand. Writing the
 * default at startup makes the intent explicit for every reader.
 *
 * Never touches a non-empty file: that would clobber a deliberate 4G/5G lock.
 * Temp file + rename so a power cut cannot leave a half-written file, matching
 * how the web UI writes it. Every failure is non-fatal - we keep the in-process
 * AUTO default and carry on dialing. */
static void ensure_modem_pref_file(void)
{
    static const char contents[] = "{\"modem_tech_pref\": \"AUTO\"}\n";
    char tmp_path[sizeof(MODEM_PREF_PATH) + 8];
    struct stat st;
    FILE *fp;

    if(stat(MODEM_PREF_PATH, &st)==0 && st.st_size > 0)
    {
        return;
    }

    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", MODEM_PREF_PATH);

    fp = fopen(tmp_path, "w");
    if(fp==NULL)
    {
        fprintf(stderr, "Failed to create %s: %s (assuming %s)\n",
            tmp_path, strerror(errno), pref_name(PREF_AUTO));

        return;
    }

    if(fputs(contents, fp) < 0 || fflush(fp)!=0 || fsync(fileno(fp))!=0)
    {
        fprintf(stderr, "Failed to write %s: %s (assuming %s)\n",
            tmp_path, strerror(errno), pref_name(PREF_AUTO));
        fclose(fp);
        unlink(tmp_path);

        return;
    }

    fclose(fp);

    if(rename(tmp_path, MODEM_PREF_PATH)!=0)
    {
        fprintf(stderr, "Failed to install %s: %s (assuming %s)\n",
            MODEM_PREF_PATH, strerror(errno), pref_name(PREF_AUTO));
        unlink(tmp_path);

        return;
    }

    fprintf(stderr, "Created %s with the default RAT preference (%s)\n",
        MODEM_PREF_PATH, pref_name(PREF_AUTO));
}

/* ---------------------------------------------------------------------- */
/* Serial port handling                                                   */
/* ---------------------------------------------------------------------- */

static int serial_open(const char *path)
{
    int fd;
    struct termios tio;

    fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);
    if(fd < 0)
    {
        fprintf(stderr, "Failed to open %s: %s\n", path, strerror(errno));

        return -1;
    }

    if(tcgetattr(fd, &tio)!=0)
    {
        close(fd);

        return -1;
    }

    cfmakeraw(&tio);
    tio.c_cflag |= CLOCAL | CREAD;
    tio.c_cc[VMIN] = 0;
    tio.c_cc[VTIME] = 0;
    cfsetispeed(&tio, B115200);
    cfsetospeed(&tio, B115200);

    if(tcsetattr(fd, TCSANOW, &tio)!=0)
    {
        close(fd);

        return -1;
    }

    tcflush(fd, TCIOFLUSH);

    return fd;
}

static void serial_drain(int fd)
{
    char buf[1024];

    while(read(fd, buf, sizeof(buf)) > 0);
}

static int serial_write_all(int fd, const char *data, size_t len)
{
    size_t written = 0;
    ssize_t w;

    while(written < len)
    {
        w = write(fd, data + written, len - written);
        if(w < 0)
        {
            if(errno==EAGAIN || errno==EINTR)
            {
                usleep(10000);

                continue;
            }

            return -1;
        }
        written += w;
    }

    return 0;
}

/* Scan the response for a final AT result line.
 * Returns 1 on OK, 0 on an ERROR-class final result, -1 if incomplete. */
static int at_response_final(const char *buf)
{
    const char *p = buf;
    const char *line_start;
    size_t line_len;

    while(*p!='\0')
    {
        while(*p=='\r' || *p=='\n')
        {
            p++;
        }
        if(*p=='\0')
        {
            break;
        }

        line_start = p;
        while(*p!='\0' && *p!='\r' && *p!='\n')
        {
            p++;
        }
        line_len = p - line_start;

        if(line_len==2 && strncmp(line_start, "OK", 2)==0)
        {
            return 1;
        }
        if((line_len >= 5 && strncmp(line_start, "ERROR", 5)==0) ||
           (line_len >= 10 && strncmp(line_start, "+CME ERROR", 10)==0) ||
           (line_len >= 10 && strncmp(line_start, "+CMS ERROR", 10)==0) ||
           (line_len >= 10 && strncmp(line_start, "NO CARRIER", 10)==0))
        {
            return 0;
        }
    }

    return -1;
}

/* Send an AT command and wait for a final result code.
 * resp always receives whatever was read (NUL-terminated).
 * Returns 1 on OK, 0 on ERROR-class result, -1 on timeout/IO error. */
static int at_cmd(int fd, const char *cmd, char *resp, size_t respsz,
    int timeout_ms)
{
    char sendbuf[256];
    size_t used = 0;
    int64_t deadline;
    fd_set rfds;
    struct timeval tv;
    int64_t remaining;
    int r;
    ssize_t rsize;
    int final;

    resp[0] = '\0';

    serial_drain(fd);

    snprintf(sendbuf, sizeof(sendbuf), "%s\r\n", cmd);
    if(serial_write_all(fd, sendbuf, strlen(sendbuf))!=0)
    {
        fprintf(stderr, "Serial write failed: %s\n", strerror(errno));

        return -1;
    }

    deadline = now_ms() + timeout_ms;

    while((remaining = deadline - now_ms()) > 0)
    {
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        tv.tv_sec = remaining / 1000;
        tv.tv_usec = (remaining % 1000) * 1000;

        r = select(fd + 1, &rfds, NULL, NULL, &tv);
        if(r < 0)
        {
            if(errno==EINTR)
            {
                continue;
            }

            return -1;
        }
        if(r==0)
        {
            break;
        }

        rsize = read(fd, resp + used, respsz - 1 - used);
        if(rsize < 0)
        {
            if(errno==EAGAIN || errno==EINTR)
            {
                continue;
            }

            return -1;
        }
        if(rsize==0)
        {
            continue;
        }

        used += rsize;
        if(used >= respsz - 1)
        {
            used = respsz - 1;
        }
        resp[used] = '\0';

        final = at_response_final(resp);
        if(final >= 0)
        {
            return final;
        }
    }

    return -1;
}

/* ---------------------------------------------------------------------- */
/* Response parsing helpers                                                */
/* ---------------------------------------------------------------------- */

/* Copy the rest of the line following prefix into out. 0 on success. */
static int get_line_after(const char *buf, const char *prefix, char *out,
    size_t outsz)
{
    const char *p;
    size_t i = 0;

    p = strstr(buf, prefix);
    if(p==NULL)
    {
        return -1;
    }
    p += strlen(prefix);

    while(*p!='\0' && *p!='\r' && *p!='\n' && i < outsz - 1)
    {
        out[i++] = *p++;
    }
    out[i] = '\0';

    return 0;
}

/* Extract comma-separated field idx from line, stripping spaces/quotes.
 * Returns 0 on success. */
static int field_get(const char *line, int idx, char *out, size_t outsz)
{
    const char *p = line;
    const char *end;
    int i;
    size_t len;

    for(i=0;i<idx;i++)
    {
        p = strchr(p, ',');
        if(p==NULL)
        {
            return -1;
        }
        p++;
    }

    end = strchr(p, ',');
    if(end==NULL)
    {
        end = p + strlen(p);
    }

    while(p < end && (isspace((unsigned char)*p) || *p=='"'))
    {
        p++;
    }
    while(end > p && (isspace((unsigned char)*(end-1)) || *(end-1)=='"'))
    {
        end--;
    }

    len = end - p;
    if(len >= outsz)
    {
        len = outsz - 1;
    }
    memcpy(out, p, len);
    out[len] = '\0';

    return 0;
}

static long field_get_int(const char *line, int idx, long def)
{
    char tmp[64];
    char *endptr;
    long v;

    if(field_get(line, idx, tmp, sizeof(tmp))!=0 || tmp[0]=='\0')
    {
        return def;
    }

    v = strtol(tmp, &endptr, 10);
    if(endptr==tmp)
    {
        return def;
    }

    return v;
}

static int field_count(const char *line)
{
    int count = 1;
    const char *p;

    for(p=line;*p!='\0';p++)
    {
        if(*p==',')
        {
            count++;
        }
    }

    return count;
}

static void flatten_whitespace(char *s)
{
    char *p;

    for(p=s;*p!='\0';p++)
    {
        if(*p=='\r' || *p=='\n')
        {
            *p = ' ';
        }
    }
}

static int is_ipv4(const char *s)
{
    int dots = 0;
    const char *p;

    if(*s=='\0')
    {
        return 0;
    }

    for(p=s;*p!='\0';p++)
    {
        if(*p=='.')
        {
            dots++;
        }
        else if(!isdigit((unsigned char)*p))
        {
            return 0;
        }
    }

    return dots==3;
}

/* Parse registration state from a +CxREG: response line (field 1). */
static int parse_reg_state(const char *buf, const char *prefix)
{
    char line[256];

    if(get_line_after(buf, prefix, line, sizeof(line))!=0)
    {
        return -1;
    }

    return (int)field_get_int(line, 1, -1);
}

/* ---------------------------------------------------------------------- */
/* Device discovery                                                        */
/* ---------------------------------------------------------------------- */

static int sysfs_read_hex(const char *path, unsigned int *value)
{
    FILE *fp;
    char buf[32] = {0};

    fp = fopen(path, "r");
    if(fp==NULL)
    {
        return -1;
    }
    if(fgets(buf, sizeof(buf), fp)==NULL)
    {
        fclose(fp);

        return -1;
    }
    fclose(fp);

    *value = (unsigned int)strtoul(buf, NULL, 16);

    return 0;
}

static int find_fm350_sysfs(char *out, size_t outsz)
{
    DIR *dir;
    struct dirent *entry;
    char path[512];
    unsigned int idv, idp;
    int found = 0;

    dir = opendir(USB_SYSFS_ROOT);
    if(dir==NULL)
    {
        return -1;
    }

    while((entry=readdir(dir))!=NULL)
    {
        if(entry->d_name[0]=='.')
        {
            continue;
        }

        snprintf(path, sizeof(path), "%s/%s/idVendor", USB_SYSFS_ROOT,
            entry->d_name);
        if(sysfs_read_hex(path, &idv)!=0)
        {
            continue;
        }

        snprintf(path, sizeof(path), "%s/%s/idProduct", USB_SYSFS_ROOT,
            entry->d_name);
        if(sysfs_read_hex(path, &idp)!=0)
        {
            continue;
        }

        if(idv==FM350_ID_VENDOR && idp==FM350_ID_PRODUCT)
        {
            snprintf(out, outsz, "%s/%s", USB_SYSFS_ROOT, entry->d_name);
            found = 1;

            break;
        }
    }

    closedir(dir);

    return found ? 0 : -1;
}

static int port_name_cmp(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

/* Find the network interface and ttyUSB serial ports below the modem's
 * sysfs directory. Returns the number of serial ports found. */
static int find_iface_and_ports(const char *usbroot, char *iface,
    size_t ifacesz, char ports[][64], int max_ports)
{
    DIR *dir, *subdir, *netdir;
    struct dirent *entry, *subentry, *netentry;
    char path[768], subpath[1024];
    int port_count = 0;

    iface[0] = '\0';

    dir = opendir(usbroot);
    if(dir==NULL)
    {
        return 0;
    }

    while((entry=readdir(dir))!=NULL)
    {
        if(entry->d_name[0]=='.')
        {
            continue;
        }

        snprintf(path, sizeof(path), "%s/%s", usbroot, entry->d_name);
        subdir = opendir(path);
        if(subdir==NULL)
        {
            continue;
        }

        while((subentry=readdir(subdir))!=NULL)
        {
            if(subentry->d_name[0]=='.')
            {
                continue;
            }

            if(strcmp(subentry->d_name, "net")==0 && iface[0]=='\0')
            {
                snprintf(subpath, sizeof(subpath), "%s/net", path);
                netdir = opendir(subpath);
                if(netdir!=NULL)
                {
                    while((netentry=readdir(netdir))!=NULL)
                    {
                        if(netentry->d_name[0]!='.')
                        {
                            snprintf(iface, ifacesz, "%s",
                                netentry->d_name);

                            break;
                        }
                    }
                    closedir(netdir);
                }
            }

            if(strncmp(subentry->d_name, "ttyUSB", 6)==0 &&
               port_count < max_ports)
            {
                snprintf(ports[port_count], 64, "/dev/%s",
                    subentry->d_name);
                port_count++;
            }
        }

        closedir(subdir);
    }

    closedir(dir);

    qsort(ports, port_count, 64, port_name_cmp);

    return port_count;
}

static int proc_name_running(const char *name)
{
    DIR *dir;
    struct dirent *entry;
    char path[300], comm[64];
    FILE *fp;
    size_t len;
    int found = 0;

    dir = opendir("/proc");
    if(dir==NULL)
    {
        return 0;
    }

    while((entry=readdir(dir))!=NULL && !found)
    {
        if(!isdigit((unsigned char)entry->d_name[0]))
        {
            continue;
        }

        snprintf(path, sizeof(path), "/proc/%s/comm", entry->d_name);
        fp = fopen(path, "r");
        if(fp==NULL)
        {
            continue;
        }

        if(fgets(comm, sizeof(comm), fp)!=NULL)
        {
            len = strlen(comm);
            if(len > 0 && comm[len-1]=='\n')
            {
                comm[len-1] = '\0';
            }
            if(strcmp(comm, name)==0)
            {
                found = 1;
            }
        }

        fclose(fp);
    }

    closedir(dir);

    return found;
}

/* ---------------------------------------------------------------------- */
/* Dial sequence                                                           */
/* ---------------------------------------------------------------------- */

/* Read AT+GTACT?: returns the <rat> value or -1. When tail is given it
 * receives the rest of the line (",<pref1>,<pref2>,<band>..."), leading comma
 * included, so it can be appended verbatim to a later write. */
static int get_gtact(int fd, char *tail, size_t tailsz)
{
    char resp[AT_RESP_MAX];
    char line[1024];
    char *comma;

    if(tail!=NULL)
    {
        tail[0] = '\0';
    }

    if(at_cmd(fd, "AT+GTACT?", resp, sizeof(resp), 5000)!=1 ||
       get_line_after(resp, "+GTACT:", line, sizeof(line))!=0)
    {
        return -1;
    }

    if(tail!=NULL)
    {
        comma = strchr(line, ',');
        if(comma!=NULL)
        {
            snprintf(tail, tailsz, "%s", comma);
        }
    }

    return (int)field_get_int(line, 0, -1);
}

static int get_e5gopt(int fd)
{
    char resp[AT_RESP_MAX];
    char line[64];

    if(at_cmd(fd, "AT+E5GOPT?", resp, sizeof(resp), 5000)!=1 ||
       get_line_after(resp, "+E5GOPT:", line, sizeof(line))!=0)
    {
        return -1;
    }

    return (int)field_get_int(line, 0, -1);
}

static int get_cfun(int fd)
{
    char resp[AT_RESP_MAX];
    char line[64];

    if(at_cmd(fd, "AT+CFUN?", resp, sizeof(resp), 5000)!=1 ||
       get_line_after(resp, "+CFUN:", line, sizeof(line))!=0)
    {
        return -1;
    }

    return (int)field_get_int(line, 0, -1);
}

/* Write the radio profile into the modem, touching only the registers that
 * differ. Returns 1 if something changed (a CFUN cycle is then needed for it
 * to take effect), 0 if the profile was already in force, -1 on error.
 * is_preferred marks the user's own RAT: its band/preference tail is
 * remembered while it is in force and re-attached when we return to it. */
static int apply_rat_profile(int fd, rat_profile_t profile, int is_preferred)
{
    char resp[AT_RESP_MAX];
    char cmd[640];
    char tail[512];
    int cur_act, cur_opt;
    int changed = 0;

    cur_act = get_gtact(fd, tail, sizeof(tail));

    if(cur_act==profile.gtact && is_preferred && tail[0]!='\0')
    {
        snprintf(g_pref_gtact_tail, sizeof(g_pref_gtact_tail), "%s", tail);
        g_pref_gtact_tail_act = cur_act;
    }

    if(cur_act!=profile.gtact)
    {
        int ok = 0;

        /* The band list only makes sense for the RAT it was read with (an
         * LTE-only list has no NR bands and vice versa). */
        if(is_preferred && g_pref_gtact_tail[0]!='\0' &&
           g_pref_gtact_tail_act==profile.gtact)
        {
            snprintf(cmd, sizeof(cmd), "AT+GTACT=%d%s", profile.gtact,
                g_pref_gtact_tail);
            ok = (at_cmd(fd, cmd, resp, sizeof(resp), 5000)==1);
            if(!ok)
            {
                flatten_whitespace(resp);
                fprintf(stderr, "AT+GTACT=%d with the saved band list "
                    "failed (%s); writing the bare RAT.\n", profile.gtact,
                    resp);
            }
        }

        if(!ok)
        {
            snprintf(cmd, sizeof(cmd), "AT+GTACT=%d", profile.gtact);
            if(at_cmd(fd, cmd, resp, sizeof(resp), 5000)!=1)
            {
                flatten_whitespace(resp);
                fprintf(stderr, "AT+GTACT=%d failed: %s\n", profile.gtact,
                    resp);

                return -1;
            }
        }

        fprintf(stderr, "AT+GTACT %d -> %d\n", cur_act, profile.gtact);
        changed = 1;
    }

    cur_opt = get_e5gopt(fd);
    if(cur_opt >= 0 && cur_opt!=profile.e5gopt)
    {
        snprintf(cmd, sizeof(cmd), "AT+E5GOPT=%d", profile.e5gopt);
        if(at_cmd(fd, cmd, resp, sizeof(resp), 5000)!=1)
        {
            flatten_whitespace(resp);
            fprintf(stderr, "AT+E5GOPT=%d failed: %s (continuing)\n",
                profile.e5gopt, resp);
        }
        else
        {
            fprintf(stderr, "AT+E5GOPT %d -> %d\n", cur_opt, profile.e5gopt);
            changed = 1;
        }
    }

    return changed;
}

static void radio_cycle(int fd)
{
    char resp[AT_RESP_MAX];

    fprintf(stderr, "Cycling the radio (AT+CFUN=0/1)...\n");
    at_cmd(fd, "AT+CFUN=0", resp, sizeof(resp), 20000);
    at_cmd(fd, "AT+CFUN=1", resp, sizeof(resp), 20000);
    sleep(3);
}

/* Put cid 1 back to the modem's own IMS profile if an earlier dialer left a
 * data APN there (see PDP_CID_IMS). */
static void heal_ims_context(int fd)
{
    char resp[AT_RESP_MAX];
    char line[512], apn[128], cmd[32];
    const char *p;

    if(at_cmd(fd, "AT+CGDCONT?", resp, sizeof(resp), 5000)!=1)
    {
        return;
    }

    for(p=strstr(resp, "+CGDCONT:");p!=NULL;p=strstr(p + 1, "+CGDCONT:"))
    {
        if(get_line_after(p, "+CGDCONT:", line, sizeof(line))!=0)
        {
            continue;
        }
        if(field_get_int(line, 0, -1)!=PDP_CID_IMS)
        {
            continue;
        }
        if(field_get(line, 2, apn, sizeof(apn))!=0 || apn[0]=='\0' ||
           strcasecmp(apn, "ims")==0)
        {
            return;
        }

        fprintf(stderr, "Context %d holds APN '%s' instead of the modem's "
            "IMS profile (left by an older dialer); restoring the default.\n",
            PDP_CID_IMS, apn);
        snprintf(cmd, sizeof(cmd), "AT+CGDCONT=%d", PDP_CID_IMS);
        at_cmd(fd, cmd, resp, sizeof(resp), 5000);

        return;
    }
}

static int dial_prepare(int fd)
{
    char resp[AT_RESP_MAX];
    int need_cycle = g_force_radio_cycle;
    const char *p;
    size_t n;

    g_force_radio_cycle = 0;

    at_cmd(fd, "AT+CMEE=2", resp, sizeof(resp), 3000);

    /* Re-read the user's RAT preference and assert it at the start of every dial
     * UNLESS we are deliberately parked on a fallback RAT (see g_on_rat_fallback).
     *
     * Asserting it every dial matters because both we and the web UI write the
     * modem's RAT registers: after any bearer drop the modem would otherwise
     * boot the next dial on whatever was last written and could never move on
     * its own. The registers are only WRITTEN when they differ from what we
     * want (and the radio only cycled then), so a re-dial after a plain bearer
     * drop costs no re-registration at all.
     *
     * While g_on_rat_fallback is set we intentionally leave the fallback RAT in
     * place so re-dials after a drop stay on the known-good bearer; the watch
     * loop clears g_on_rat_fallback when it is time to retry the preferred RAT. */
    g_modem_pref = read_modem_pref();

    if(!g_on_rat_fallback)
    {
        rat_profile_t want = pref_profile(g_modem_pref);

        fprintf(stderr, "User RAT preference: %s (AT+GTACT=%d, AT+E5GOPT=%d)\n",
            pref_name(g_modem_pref), want.gtact, want.e5gopt);

        if(apply_rat_profile(fd, want, 1) > 0)
        {
            need_cycle = 1;
        }
    }

    if(need_cycle)
    {
        radio_cycle(fd);
    }
    else if(get_cfun(fd)!=1)
    {
        fprintf(stderr, "Radio is off, turning it on (AT+CFUN=1)...\n");
        at_cmd(fd, "AT+CFUN=1", resp, sizeof(resp), 20000);
        sleep(3);
    }
    else
    {
        fprintf(stderr, "RAT profile already in force; no radio cycle needed.\n");
    }

    at_cmd(fd, "AT+GTFCCLOCKMODE?", resp, sizeof(resp), 5000);
    if(strstr(resp, "+GTFCCLOCKMODE: 2")!=NULL ||
       strstr(resp, "+GTFCCLOCKMODE: 1")!=NULL)
    {
        fprintf(stderr,
            "FCC lock detected, try to unlock and reset modem...\n");

        at_cmd(fd, "AT+GTFCCLOCKMODE=0", resp, sizeof(resp), 5000);
        at_cmd(fd, "AT+CFUN=1,1", resp, sizeof(resp), 5000);
        sleep(1);

        return -1;
    }

    at_cmd(fd, "AT+GTDUALSIM=0", resp, sizeof(resp), 5000);

    at_cmd(fd, "AT+CPIN?", resp, sizeof(resp), 5000);

    if(strstr(resp, "READY")==NULL)
    {
        if(strstr(resp, "ERROR")!=NULL)
        {
            flatten_whitespace(resp);
            fprintf(stderr, "Failed to access SIM card: %s\n", resp);
            status_print("CMD=SIMSTATUS,STATE=6");

            return -1;
        }

        if(strstr(resp, "SIM_PIN")!=NULL || strstr(resp, "SIM PIN")!=NULL)
        {
            fprintf(stderr,
                "SIM card requires PIN code, please unlock card first!\n");
            status_print("CMD=SIMSTATUS,STATE=3");

            return -1;
        }

        flatten_whitespace(resp);
        fprintf(stderr, "SIM card error: %s\n", resp);
        status_print("CMD=SIMSTATUS,STATE=6");

        return -1;
    }

    status_print("CMD=SIMSTATUS,STATE=2");

    /* SIM identity: the IMSI keys the carrier APN table and the learned-APN
     * cache. The reply is a bare digit line ahead of the final OK. */
    g_imsi[0] = '\0';
    if(at_cmd(fd, "AT+CIMI", resp, sizeof(resp), 5000)==1)
    {
        p = resp;
        while(*p!='\0' && !isdigit((unsigned char)*p))
        {
            p++;
        }
        n = 0;
        while(isdigit((unsigned char)*p) && n < sizeof(g_imsi) - 1)
        {
            g_imsi[n++] = *p++;
        }
        g_imsi[n] = '\0';
    }
    if(g_imsi[0]!='\0')
    {
        fprintf(stderr, "SIM IMSI %s\n", g_imsi);
    }
    learned_apn_load();

    heal_ims_context(fd);

    /* Registration reports with location and access technology. */
    at_cmd(fd, "AT+CREG=2", resp, sizeof(resp), 3000);
    at_cmd(fd, "AT+CGREG=2", resp, sizeof(resp), 3000);
    at_cmd(fd, "AT+CEREG=2", resp, sizeof(resp), 3000);
    at_cmd(fd, "AT+C5GREG=2", resp, sizeof(resp), 3000);

    return 0;
}

/* Decode a UCS-2 hex string ("4E2D56FD...") into UTF-8. Returns 0 on success,
 * -1 if the input is not entirely hex digits in groups of four. */
static int ucs2hex_to_utf8(const char *hex, char *out, size_t outsz)
{
    size_t len = strlen(hex), i, o = 0;
    unsigned int cp;
    char h[5];

    if(len==0 || len % 4!=0)
    {
        return -1;
    }
    for(i=0;i<len;i++)
    {
        if(!isxdigit((unsigned char)hex[i]))
        {
            return -1;
        }
    }

    for(i=0;i<len;i+=4)
    {
        memcpy(h, hex + i, 4);
        h[4] = '\0';
        cp = (unsigned int)strtoul(h, NULL, 16);

        if(cp < 0x80)
        {
            if(o + 1 >= outsz) break;
            out[o++] = (char)cp;
        }
        else if(cp < 0x800)
        {
            if(o + 2 >= outsz) break;
            out[o++] = (char)(0xC0 | (cp >> 6));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        }
        else
        {
            if(o + 3 >= outsz) break;
            out[o++] = (char)(0xE0 | (cp >> 12));
            out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        }
    }
    out[o] = '\0';

    return 0;
}

/* Report the registered operator to the log and to pcat-manager: numeric
 * PLMN plus a display name (decoded from UCS-2 when that is the modem's
 * character set, which is how this firmware returns Chinese names). */
static void report_operator(int fd, int state)
{
    char resp[AT_RESP_MAX];
    char line[512], plmn[32] = "", raw[256] = "", name[256] = "";
    char *c;
    int ucs2 = 0;
    const char *roaming = (state==5) ? "YES" : "NO";

    at_cmd(fd, "AT+COPS=3,2", resp, sizeof(resp), 5000);
    if(at_cmd(fd, "AT+COPS?", resp, sizeof(resp), 5000)==1 &&
       get_line_after(resp, "+COPS:", line, sizeof(line))==0)
    {
        field_get(line, 2, plmn, sizeof(plmn));
    }

    if(at_cmd(fd, "AT+CSCS?", resp, sizeof(resp), 3000)==1 &&
       strstr(resp, "UCS2")!=NULL)
    {
        ucs2 = 1;
    }

    at_cmd(fd, "AT+COPS=3,0", resp, sizeof(resp), 5000);
    if(at_cmd(fd, "AT+COPS?", resp, sizeof(resp), 5000)==1 &&
       get_line_after(resp, "+COPS:", line, sizeof(line))==0)
    {
        field_get(line, 2, raw, sizeof(raw));
    }

    if(!(ucs2 && ucs2hex_to_utf8(raw, name, sizeof(name))==0))
    {
        snprintf(name, sizeof(name), "%s", raw);
    }

    /* The status lines are comma-separated key=value pairs. */
    for(c=name;*c!='\0';c++)
    {
        if(*c==',' || *c=='=')
        {
            *c = ' ';
        }
    }
    for(c=plmn;*c!='\0';c++)
    {
        if(*c==',' || *c=='=')
        {
            *c = ' ';
        }
    }

    fprintf(stderr, "Registered on network '%s' (PLMN %s, roaming=%s)\n",
        name, plmn, roaming);
    status_print("CMD=REGSTATUS,STATE=%d,OPER=%s,PLMN=%s,ROAMING=%s", state,
        name, plmn, roaming);
    if(plmn[0]!='\0' || name[0]!='\0')
    {
        status_print("CMD=ISPINFO,ALPHABET=0,FNN=%s,RPLMN=%s", name, plmn);
    }
}

static int wait_registration(int fd, int timeout_s)
{
    char resp[AT_RESP_MAX];
    char csq_short[64];
    int eps_state = -1, gprs_state = -1, nr_state = -1, state;
    int64_t deadline;

    deadline = now_ms() + (int64_t)timeout_s * 1000;

    while(now_ms() < deadline)
    {
        at_cmd(fd, "AT+CEREG?", resp, sizeof(resp), 5000);
        eps_state = parse_reg_state(resp, "+CEREG:");

        at_cmd(fd, "AT+C5GREG?", resp, sizeof(resp), 5000);
        nr_state = parse_reg_state(resp, "+C5GREG:");

        at_cmd(fd, "AT+CGREG?", resp, sizeof(resp), 5000);
        gprs_state = parse_reg_state(resp, "+CGREG:");

        if(eps_state==1 || eps_state==5 || nr_state==1 || nr_state==5 ||
           gprs_state==1 || gprs_state==5)
        {
            if(eps_state==1 || eps_state==5)
            {
                state = eps_state;
            }
            else if(nr_state==1 || nr_state==5)
            {
                state = nr_state;
            }
            else
            {
                state = gprs_state;
            }

            report_operator(fd, state);

            return 0;
        }

        snprintf(csq_short, sizeof(csq_short), "n/a");
        at_cmd(fd, "AT+CSQ", resp, sizeof(resp), 5000);
        get_line_after(resp, "+CSQ: ", csq_short, sizeof(csq_short));

        fprintf(stderr,
            "Waiting for registration (EPS=%d, NR=%d, GPRS=%d, CSQ=%s)\n",
            eps_state, nr_state, gprs_state, csq_short);

        sleep(3);
    }

    fprintf(stderr,
        "Timed out waiting for network registration (EPS=%d, NR=%d, GPRS=%d)\n",
        eps_state, nr_state, gprs_state);

    return -1;
}

/* Define cid with pdp_type/apn (plus the configured authentication) and
 * activate it. Returns 0 on success; on failure the context is deactivated
 * again and the modem's error is logged. */
static int activate_cid(int fd, int cid, const char *pdp_type, const char *apn)
{
    char resp[AT_RESP_MAX];
    char cmd[512];
    int prot;

    snprintf(cmd, sizeof(cmd), "AT+CGDCONT=%d,\"%s\",\"%s\"", cid, pdp_type,
        apn);
    if(at_cmd(fd, cmd, resp, sizeof(resp), 10000)!=1)
    {
        flatten_whitespace(resp);
        fprintf(stderr, "AT+CGDCONT=%d (%s, APN '%s') failed: %s\n", cid,
            pdp_type, apn, resp);

        return -1;
    }

    if(g_auth_type!=0 && g_auth_user[0]!='\0')
    {
        /* Authentication protocol: 1 PAP, 2 CHAP; "either" goes to CHAP. */
        prot = (g_auth_type==1) ? 1 : 2;
        snprintf(cmd, sizeof(cmd), "AT+CGAUTH=%d,%d,\"%s\",\"%s\"", cid, prot,
            g_auth_user, g_auth_pass);
        if(at_cmd(fd, cmd, resp, sizeof(resp), 5000)!=1)
        {
            flatten_whitespace(resp);
            fprintf(stderr, "AT+CGAUTH on context %d failed: %s (continuing)\n",
                cid, resp);
        }
    }
    else
    {
        snprintf(cmd, sizeof(cmd), "AT+CGAUTH=%d,0", cid);
        at_cmd(fd, cmd, resp, sizeof(resp), 5000);
    }

    snprintf(cmd, sizeof(cmd), "AT+CGACT=1,%d", cid);
    if(at_cmd(fd, cmd, resp, sizeof(resp), 40000)==1)
    {
        return 0;
    }

    flatten_whitespace(resp);
    fprintf(stderr, "AT+CGACT=1,%d (%s, APN '%s') failed: %s\n", cid, pdp_type,
        apn, resp);

    snprintf(cmd, sizeof(cmd), "AT+CGACT=0,%d", cid);
    at_cmd(fd, cmd, resp, sizeof(resp), 10000);

    return -1;
}

/* Write a radio profile, cycle the radio so it takes effect and wait for the
 * modem to register again. Returns 0 once registered, -1 otherwise. */
static int set_rat_profile(int fd, rat_profile_t profile, int is_preferred)
{
    if(apply_rat_profile(fd, profile, is_preferred) < 0)
    {
        return -1;
    }

    radio_cycle(fd);

    return wait_registration(fd, 120);
}

/* Read the current radio access technology from AT+COPS? field 3 (access
 * technology): 7 = E-UTRAN (LTE), 11/12 = NR (5G SA), 13 = EN-DC (NSA).
 * Returns the raw value, or -1 if it cannot be parsed. */
static int get_access_tech(int fd)
{
    char resp[AT_RESP_MAX];
    char line[512];

    if(at_cmd(fd, "AT+COPS?", resp, sizeof(resp), 5000)!=1)
    {
        return -1;
    }
    if(get_line_after(resp, "+COPS:", line, sizeof(line))!=0)
    {
        return -1;
    }

    return (int)field_get_int(line, 3, -1);
}

/* True if the access technology value denotes 5G NR. */
static int access_tech_is_5g(int act)
{
    return act==11 || act==12 || act==13;
}

/* Bring a data bearer up, trying in order:
 *   1. the resolved APN on our own context (PDP_CID_DATA), one PDP type at a
 *      time - the only path that works on 5G SA;
 *   2. the initial context 0, which lets the network assign the APN (LTE
 *      only) and teaches us that APN for the next 5G attempt.
 * Returns the active context index, or -1 if nothing activated. */
static int try_activate_all(int fd)
{
    char resp[AT_RESP_MAX];
    char err[256];
    char line[512], apn_rdp[128];
    const char *pdp_types[] = {"IPV4V6", "IP", "IPV6"};
    const char *apn, *source;
    size_t i;
    int attempt;

    apn = resolve_apn(&source);
    if(apn!=NULL)
    {
        fprintf(stderr, "Using APN '%s' (%s) on context %d\n", apn, source,
            PDP_CID_DATA);

        for(i=0;i<sizeof(pdp_types)/sizeof(pdp_types[0]);i++)
        {
            if(activate_cid(fd, PDP_CID_DATA, pdp_types[i], apn)==0)
            {
                fprintf(stderr, "PDP context %d activated with APN '%s' (%s)\n",
                    PDP_CID_DATA, apn, pdp_types[i]);

                /* Remember a table guess once the network has accepted it. A
                 * configured APN is deliberately NOT cached: the cache stands
                 * in for "what the network wants", and a user clearing the
                 * APN field expects automatic behaviour back, not their old
                 * entry. */
                if(apn!=g_apn_cli)
                {
                    learned_apn_save(apn);
                }

                return PDP_CID_DATA;
            }
        }

        fprintf(stderr, "APN '%s' was refused on every PDP type; trying the "
            "initial context instead.\n", apn);
    }
    else
    {
        fprintf(stderr, "No APN known for this SIM yet; using the initial "
            "context (network-assigned APN, works on LTE only).\n");
    }

    /* Some roaming networks reject the first AT+CGACT=1,0 right after CFUN=1
     * (CME 5873) and only accept a retry a few seconds later. */
    for(attempt=0;attempt<6;attempt++)
    {
        if(at_cmd(fd, "AT+CGACT=1,0", resp, sizeof(resp), 40000)==1)
        {
            fprintf(stderr, "Initial PDP context (0, network-assigned APN) "
                "activated (attempt %d)\n", attempt + 1);

            /* Learn what the network handed out so the next dial can name
             * it explicitly - on 5G SA that is the only way to get data. */
            if(at_cmd(fd, "AT+CGCONTRDP=0", resp, sizeof(resp), 10000)==1 &&
               get_line_after(resp, "+CGCONTRDP:", line, sizeof(line))==0 &&
               field_get(line, 2, apn_rdp, sizeof(apn_rdp))==0 &&
               apn_rdp[0]!='\0')
            {
                apn_strip_operator_id(apn_rdp);
                fprintf(stderr, "Network assigned APN '%s' to the initial "
                    "context\n", apn_rdp);
                learned_apn_save(apn_rdp);
            }

            return PDP_CID_INITIAL;
        }

        flatten_whitespace(resp);
        snprintf(err, sizeof(err), "%s", resp);
        fprintf(stderr, "Initial PDP context (0) activation attempt %d "
            "failed: %s\n", attempt + 1, err);

        at_cmd(fd, "AT+CGACT=0,0", resp, sizeof(resp), 10000);

        /* Vendor errors 5841/5848: the 5G core needs a DNN and context 0
         * has none. Retrying cannot change that. */
        if(strstr(err, "5841")!=NULL || strstr(err, "5848")!=NULL)
        {
            fprintf(stderr, "The initial context needs an explicit APN on this "
                "RAT; not retrying it.\n");

            break;
        }

        sleep(5);
    }

    fprintf(stderr, "All PDP activation attempts failed.\n");

    return -1;
}

/* Activate a PDP context. Returns the active context index, or -1.
 *
 * Data is first attempted on the user's preferred RAT (set in dial_prepare from
 * g_modem_pref). If every activation path fails there, we fall back to a
 * different radio profile and retry once, honoring the user's intent but not
 * letting it strand the link with no data:
 *   - PREF_AUTO: preferred is full auto; fall back to "5G SA off" so the modem
 *     anchors on LTE (with NSA where offered).
 *   - PREF_LTE / PREF_NR5G: the user locked one RAT; if it cannot carry data,
 *     fall back to AUTO so the modem may use the other RAT to stay online. The
 *     watch loop periodically retries the locked RAT (WATCH_PREF_RETRY_POLLS).
 *
 * *on_fallback is set to 1 iff we had to leave the preferred RAT to get data
 * up, so the watch loop knows to periodically try returning to it. */
static int at_dial(int fd, int *on_fallback)
{
    char resp[AT_RESP_MAX];
    int eps_state;
    int active;
    rat_profile_t fallback;
    const char *fallback_name;

    if(on_fallback!=NULL)
    {
        *on_fallback = 0;
    }

    at_cmd(fd, "AT+CEREG?", resp, sizeof(resp), 5000);
    eps_state = parse_reg_state(resp, "+CEREG:");

    if(eps_state!=1 && eps_state!=5)
    {
        if(at_cmd(fd, "AT+COPS=0", resp, sizeof(resp), 30000)!=1)
        {
            flatten_whitespace(resp);
            fprintf(stderr, "AT+COPS=0 returned: %s "
                "(continuing, modem may still register)\n", resp);
        }
    }

    if(wait_registration(fd, 120)!=0)
    {
        fprintf(stderr, "Network registration failed, giving up.\n");

        return -1;
    }

    if(g_debug_fail_preferred)
    {
        fprintf(stderr, "DEBUG: simulating a data activation failure on the "
            "preferred RAT (FM350_DEBUG_FAIL_PREFERRED)\n");
        g_debug_fail_preferred = 0;
        active = -1;
    }
    else
    {
        active = try_activate_all(fd);
    }
    if(active >= 0)
    {
        /* Activation succeeded on the preferred RAT. Deliberately NOT resetting
         * g_reclimb_fallback_streak here: on this modem a successful AT+CGACT
         * on NR proves nothing at all — the intermittent fault this dialer
         * exists to survive is precisely an activation that reports OK and then
         * forwards zero packets. Resetting on activation would clear the streak
         * on every zombie bearer, pin reclimb_due_polls() at its shortest
         * interval and make a permanently-bad 5G cell oscillate between RATs
         * forever. The streak is cleared in watch_loop() instead, when a ping
         * probe actually proves the data plane works on the preferred RAT. */
        return active;
    }

    fallback = fallback_profile_for(g_modem_pref, &fallback_name);

    fprintf(stderr,
        "Data activation failed on preferred RAT (%s); falling back to %s "
        "and retrying...\n", pref_name(g_modem_pref), fallback_name);

    if(set_rat_profile(fd, fallback, 0)!=0)
    {
        fprintf(stderr,
            "%s fallback failed to register, giving up.\n", fallback_name);

        return -1;
    }

    active = try_activate_all(fd);
    if(active >= 0)
    {
        fprintf(stderr, "Data activated on %s fallback.\n", fallback_name);
        if(on_fallback!=NULL)
        {
            *on_fallback = 1;
        }
        /* Remember across re-dials that we are parked off the preferred RAT and
         * owe a periodic retry of it; reset the poll counter so the first retry
         * lands one full interval from now. */
        g_on_rat_fallback = 1;
        g_rat_fallback_polls = 0;
        g_reclimb_defer_logged = 0;

        /* One more consecutive fallback: widen the retry interval (capped), so
         * a network that keeps refusing the preferred RAT costs us one short
         * re-dial every few hours instead of one every 10 minutes. */
        if(g_reclimb_fallback_streak <= RECLIMB_BACKOFF_MAX_SHIFT)
        {
            g_reclimb_fallback_streak++;
        }

        return active;
    }

    fprintf(stderr,
        "Data activation failed on both preferred RAT and %s fallback.\n",
        fallback_name);

    return -1;
}

/* ---------------------------------------------------------------------- */
/* Network configuration                                                   */
/* ---------------------------------------------------------------------- */

static void run_cmd(const char *fmt, ...)
{
    char cmd[1024];
    va_list ap;
    int ret;

    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);

    ret = system(cmd);
    if(ret!=0)
    {
        fprintf(stderr, "Command '%s' returned %d\n", cmd, ret);
    }
}

/* Run a command and return its exit status (0 = success), without logging or
 * capturing output. Used by the liveness ping so a failing probe is silent. */
static int run_cmd_read_status(const char *fmt, ...)
{
    char cmd[1024];
    va_list ap;
    int ret;

    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);

    ret = system(cmd);
    if(ret==-1)
    {
        return -1;
    }

    return WIFEXITED(ret) ? WEXITSTATUS(ret) : -1;
}

static int run_cmd_read(char *out, size_t outsz, const char *fmt, ...)
{
    char cmd[1024];
    va_list ap;
    FILE *fp;
    size_t len;
    int status;

    out[0] = '\0';

    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);

    fp = popen(cmd, "r");
    if(fp==NULL)
    {
        return -1;
    }

    len = fread(out, 1, outsz - 1, fp);
    out[len] = '\0';

    status = pclose(fp);

    while(len > 0 && (out[len-1]=='\n' || out[len-1]=='\r'))
    {
        out[--len] = '\0';
    }

    return status;
}

static void configure_firewall_openwrt(void)
{
    char buf[2048], zone_base[256], networks[1024];
    char *dot1, *dot2;
    char *saveptr, *tok;
    int fw_ready = 0;

    if(run_cmd_read(buf, sizeof(buf),
        "uci show firewall | grep \"name='wan'\"")!=0 || buf[0]=='\0')
    {
        fprintf(stderr, "Cannot find WAN zone in firewall!\n");

        return;
    }

    /* Expected form: firewall.@zone[1].name='wan' */
    dot1 = strchr(buf, '.');
    dot2 = (dot1!=NULL) ? strchr(dot1 + 1, '.') : NULL;
    if(dot1==NULL || dot2==NULL)
    {
        fprintf(stderr, "Cannot parse firewall zone configuration!\n");

        return;
    }
    snprintf(zone_base, sizeof(zone_base), "%.*s", (int)(dot2 - buf), buf);

    run_cmd_read(networks, sizeof(networks), "uci -q get %s.network",
        zone_base);

    for(tok=strtok_r(networks, " ", &saveptr);tok!=NULL;
        tok=strtok_r(NULL, " ", &saveptr))
    {
        if(strcmp(tok, FM350_OPENWRT_IFACE)==0)
        {
            fw_ready = 1;

            break;
        }
    }

    if(!fw_ready)
    {
        /* networks was consumed by strtok_r, fetch it again. */
        run_cmd_read(networks, sizeof(networks), "uci -q get %s.network",
            zone_base);

        run_cmd("uci -q del %s.network", zone_base);
        for(tok=strtok_r(networks, " ", &saveptr);tok!=NULL;
            tok=strtok_r(NULL, " ", &saveptr))
        {
            run_cmd("uci add_list %s.network=%s", zone_base, tok);
        }
        run_cmd("uci add_list %s.network=%s", zone_base,
            FM350_OPENWRT_IFACE);
        run_cmd("uci commit firewall");
        run_cmd("/etc/init.d/firewall restart");
    }
}

static void configure_network(const char *iface, const char *ipaddr,
    const char *netmask, const char *gateway, char dnslist[][64],
    int dns_count)
{
    char buf[256];
    int i;

    fprintf(stderr, "IP %s, Netmask %s, Gateway %s, DNS", ipaddr, netmask,
        gateway);
    for(i=0;i<dns_count;i++)
    {
        fprintf(stderr, " %s", dnslist[i]);
    }
    fprintf(stderr, "\n");

    if(g_os_is_openwrt)
    {
        if(run_cmd_read(buf, sizeof(buf), "uci -q get network.%s",
            FM350_OPENWRT_IFACE)!=0 || strcmp(buf, "interface")!=0)
        {
            run_cmd("uci set network.%s=interface", FM350_OPENWRT_IFACE);
        }

        run_cmd("uci set network.%s.proto='static'", FM350_OPENWRT_IFACE);
        /* Do NOT hardcode metric=14. pcat-manager-web's wan_manager owns the
         * multi-WAN metric ladder (eth ~10, wifi ~20, cellular ~30/34). Writing
         * 14 here steals the default route from a healthy WiFi upstream until
         * the 30s keeper reasserts. Preserve an existing metric; only seed a
         * high bootstrap (50) when the iface has none yet so a first dial
         * cannot outrank eth/wifi before wan_manager runs. */
        if(run_cmd_read(buf, sizeof(buf),
            "uci -q get network.%s.metric", FM350_OPENWRT_IFACE)!=0
            || buf[0]=='\0')
        {
            run_cmd("uci set network.%s.metric=50", FM350_OPENWRT_IFACE);
        }
        run_cmd("uci set network.%s.ifname=%s", FM350_OPENWRT_IFACE,
            iface);
        run_cmd("uci set network.%s.device=%s", FM350_OPENWRT_IFACE,
            iface);
        run_cmd("uci set network.%s.auto=1", FM350_OPENWRT_IFACE);

        run_cmd("uci set network.%s.ipaddr='%s'", FM350_OPENWRT_IFACE,
            ipaddr);
        run_cmd("uci set network.%s.netmask='%s'", FM350_OPENWRT_IFACE,
            netmask);
        run_cmd("uci set network.%s.gateway='%s'", FM350_OPENWRT_IFACE,
            gateway);
        run_cmd("uci set network.%s.peerdns='0'", FM350_OPENWRT_IFACE);
        run_cmd("uci -q del network.%s.dns", FM350_OPENWRT_IFACE);

        run_cmd("uci add_list network.%s.dns='%s'", FM350_OPENWRT_IFACE,
            dnslist[0]);
        run_cmd("uci add_list network.%s.dns='%s'", FM350_OPENWRT_IFACE,
            dnslist[1]);
        run_cmd("uci commit network");
        run_cmd("ifdown %s", FM350_OPENWRT_IFACE);
        run_cmd("ifup %s", FM350_OPENWRT_IFACE);

        configure_firewall_openwrt();
    }
    else
    {
        run_cmd("ip addr add %s/24 dev %s", ipaddr, iface);
        run_cmd("ip route add default via %s dev %s", gateway, iface);
        run_cmd("resolvconf -d %s", iface);
        for(i=0;i<dns_count;i++)
        {
            run_cmd("echo 'nameserver %s' | resolvconf -a %s",
                dnslist[i], iface);
        }
    }
}

/* ---------------------------------------------------------------------- */
/* Watch loop                                                              */
/* ---------------------------------------------------------------------- */

static void watch_signal_info(int fd)
{
    char resp[AT_RESP_MAX];
    char line[512];
    int signal_type = 0;
    long rssi_raw = 99, rscp_raw = 255, rsrq_raw = 255, rsrp_raw = 255;
    long ss_rsrq_raw = 255, ss_rsrp_raw = 255;
    int rssi = -255;
    double rscp = -255, rsrq = -255, rsrp = -255;

    if(at_cmd(fd, "AT+ERAT?", resp, sizeof(resp), 5000)!=1 ||
       get_line_after(resp, "+ERAT: ", line, sizeof(line))!=0)
    {
        /* No RAT reading means the AT port is dead or the modem is
         * unresponsive: report nothing. This used to fall through with
         * signal_type 0 into the NR5G-NSA branch (all values -255), and
         * pcat-manager counts any NR5G-NSA sighting as "5G connected" —
         * arming its 5G-fail modem reset from a dead port. */
        return;
    }
    signal_type = (int)field_get_int(line, 0, 0);

    if(at_cmd(fd, "AT+CSQ", resp, sizeof(resp), 5000)==1 &&
       get_line_after(resp, "+CSQ: ", line, sizeof(line))==0)
    {
        rssi_raw = field_get_int(line, 0, 99);
    }

    if(rssi_raw >= 0 && rssi_raw < 32)
    {
        rssi = -113 + (int)rssi_raw * 2;
    }

    if(at_cmd(fd, "AT+CESQ", resp, sizeof(resp), 5000)==1 &&
       get_line_after(resp, "+CESQ: ", line, sizeof(line))==0 &&
       field_count(line) >= 9)
    {
        rssi_raw = field_get_int(line, 0, 99);
        rscp_raw = field_get_int(line, 2, 255);
        rsrq_raw = field_get_int(line, 4, 255);
        rsrp_raw = field_get_int(line, 5, 255);
        ss_rsrq_raw = field_get_int(line, 6, 255);
        ss_rsrp_raw = field_get_int(line, 7, 255);

        if(rssi_raw >= 0 && rssi_raw < 64)
        {
            rssi = -111 + (int)rssi_raw;
        }
    }

    if(rscp_raw >= 0 && rscp_raw < 97)
    {
        rscp = -121 + rscp_raw;
    }
    if(rsrq_raw >= 0 && rsrq_raw < 35)
    {
        rsrq = -20 + 0.5 * rsrq_raw;
    }
    if(rsrp_raw >= 0 && rsrp_raw < 98)
    {
        rsrp = -141 + rsrp_raw;
    }
    if(ss_rsrq_raw >= 0 && ss_rsrq_raw < 127)
    {
        rsrq = -43.5 + 0.5 * ss_rsrq_raw;
    }
    if(ss_rsrp_raw >= 0 && ss_rsrp_raw < 127)
    {
        rsrp = -157 + ss_rsrp_raw;
    }

    if(signal_type >= 2 && signal_type < 7)
    {
        status_print("CMD=SIGNALINFO,MODE=WCDMA,RSSI=%d", rssi);
    }
    else if(signal_type >= 7 && signal_type < 10)
    {
        status_print("CMD=SIGNALINFO,MODE=LTE,RSSI=%d", rssi);
    }
    else if(signal_type >= 10 && signal_type <= 14)
    {
        /* 11/12 = NR on the 5G core (SA); 10/13/14 = LTE anchor with an NR
         * leg (NSA). pcat-manager maps both labels to its 5G mode. */
        status_print(
            "CMD=SIGNALINFO,MODE=%s,RSSI=%d,RSCP=%g,RSRQ=%g,RSRP=%g",
            (signal_type==11 || signal_type==12) ? "NR5G-SA" : "NR5G-NSA",
            rssi, rscp, rsrq, rsrp);
    }
}

/* Poll the PDP context address; configure the host network when the
 * address (re)appears or changes.
 * Returns 1 when an IPv4 bearer is present, 0 otherwise. */
static int watch_ipaddr(int fd, const char *iface, int pdp_index)
{
    char resp[AT_RESP_MAX];
    char cmd[64], line[512], ipaddr[64];
    char netmask[] = "255.255.255.0";
    char gateway[64];
    char dnslist[4][64];
    char dns1[64] = "", dns2[64] = "";
    int dns_count = 0;
    char ip_prefix[64];
    char *last_dot;

    snprintf(cmd, sizeof(cmd), "AT+CGPADDR=%d", pdp_index);
    if(at_cmd(fd, cmd, resp, sizeof(resp), 10000)!=1)
    {
        flatten_whitespace(resp);
        fprintf(stderr,
            "AT+CGPADDR transient read miss, keep watching: %s\n", resp);

        return 0;
    }

    if(get_line_after(resp, "+CGPADDR: ", line, sizeof(line))!=0)
    {
        return 0;
    }

    if(field_get(line, 1, ipaddr, sizeof(ipaddr))!=0 || ipaddr[0]=='\0')
    {
        return 0;
    }

    /* Only the IPv4 leg is configured here. On an IPv4v6 context CGPADDR
     * returns IPv4 in field 1 and IPv6 in field 2; on an IPv6-only
     * context field 1 is a colon-separated IPv6. Skip non-IPv4
     * addresses. */
    if(!is_ipv4(ipaddr))
    {
        return 0;
    }

    if(strcmp(g_current_ip, ipaddr)==0)
    {
        return 1;
    }

    snprintf(g_current_ip, sizeof(g_current_ip), "%s", ipaddr);

    snprintf(ip_prefix, sizeof(ip_prefix), "%s", ipaddr);
    last_dot = strrchr(ip_prefix, '.');
    if(last_dot!=NULL)
    {
        *last_dot = '\0';
    }
    snprintf(gateway, sizeof(gateway), "%s.1", ip_prefix);

    snprintf(cmd, sizeof(cmd), "AT+GTDNS=%d", pdp_index);
    if(at_cmd(fd, cmd, resp, sizeof(resp), 5000)==1 &&
       get_line_after(resp, "+GTDNS: ", line, sizeof(line))==0)
    {
        field_get(line, 1, dns1, sizeof(dns1));
        field_get(line, 2, dns2, sizeof(dns2));
    }

    if(dns1[0]!='\0')
    {
        snprintf(dnslist[dns_count++], 64, "%s", dns1);
    }
    if(dns2[0]!='\0')
    {
        snprintf(dnslist[dns_count++], 64, "%s", dns2);
    }
    snprintf(dnslist[dns_count++], 64, "223.5.5.5");
    snprintf(dnslist[dns_count++], 64, "119.29.29.29");

    configure_network(iface, ipaddr, netmask, gateway, dnslist, dns_count);

    return 1;
}

/* Drain any pending unsolicited output and look for a +CGEV event that means
 * OUR bearer is gone. Must run before any at_cmd() in the cycle, since
 * at_cmd() flushes the serial buffer and would drop the URC. Returns 1 on a
 * confirmed loss, 0 otherwise. */
static int watch_check_cgev(int fd, int cid)
{
    char buf[AT_RESP_MAX];
    size_t used = 0;
    ssize_t r;
    const char *p;

    while(used < sizeof(buf) - 1 &&
        (r = read(fd, buf + used, sizeof(buf) - 1 - used)) > 0)
    {
        used += (size_t)r;
    }
    buf[used] = '\0';

    if(used==0)
    {
        return 0;
    }

    /* Deactivation/detach URCs: "+CGEV: NW PDN DEACT <cid>", "+CGEV: ME PDN
     * DEACT <cid>", "+CGEV: NW DEACT <type>,<addr>,<cid>", "+CGEV: NW DETACH".
     * A detach takes every bearer with it. A DEACT names its context as the
     * last number on the line; contexts that are not ours (the modem's own
     * IMS PDN on cid 1 comes and goes on its own) must not tear our bearer
     * down. An ACT event is never a loss. */
    for(p = strstr(buf, "+CGEV:"); p!=NULL; p = strstr(p + 1, "+CGEV:"))
    {
        const char *nl = strchr(p, '\n');
        size_t linelen = (nl!=NULL) ? (size_t)(nl - p) : strlen(p);
        const char *q;
        int evcid = -1;

        if(memmem(p, linelen, "DETACH", 6)!=NULL)
        {
            fprintf(stderr, "+CGEV detach event: %.*s\n", (int)linelen, p);

            return 1;
        }

        if(memmem(p, linelen, "DEACT", 5)==NULL)
        {
            continue;
        }

        for(q=p + linelen;q > p;q--)
        {
            if(isdigit((unsigned char)q[-1]))
            {
                const char *s = q - 1;

                while(s > p && isdigit((unsigned char)s[-1]))
                {
                    s--;
                }
                evcid = atoi(s);

                break;
            }
        }

        if(evcid==-1 || evcid==cid)
        {
            fprintf(stderr, "+CGEV deactivation event: %.*s\n", (int)linelen,
                p);

            return 1;
        }

        fprintf(stderr, "+CGEV event for another context, ignored: %.*s\n",
            (int)linelen, p);
    }

    return 0;
}

/* Ping public hosts through the modem interface to confirm the data plane
 * actually forwards packets. Returns 1 if ANY target replies, 0 only when
 * every target is unreachable (or if nothing is dialed yet). */
static int watch_ping_probe(const char *iface)
{
    size_t i;

    if(iface[0]=='\0')
    {
        return 1;    /* nothing dialed yet; do not count as a failure */
    }

    for(i=0;i<sizeof(g_watch_ping_hosts)/sizeof(g_watch_ping_hosts[0]);i++)
    {
        if(run_cmd_read_status("ping -I %s -c %d -W %d %s >/dev/null 2>&1",
            iface, WATCH_PING_COUNT, WATCH_PING_TIMEOUT,
            g_watch_ping_hosts[i])==0)
        {
            return 1;
        }
    }

    return 0;
}

/* Watch the connection. Returns only when the caller should re-dial: on a
 * confirmed bearer loss, when the user changes the RAT preference in the web UI
 * (live apply), or (when g_on_rat_fallback is set) when it is time to retry the
 * preferred RAT — in which case the preferred RAT is asserted first and the
 * tested at_dial() fallback drops back again if it still cannot carry data.
 *
 * The preferred-RAT retry schedule is driven by g_rat_fallback_polls, a
 * process-level counter, NOT the per-watch-loop `cycle`: a bearer drop on the
 * fallback re-enters watch_loop with a fresh cycle=0, so a loop-local schedule
 * would reset the retry clock on every blip and, on a flaky link, never reach
 * the interval. Carrying the count across re-dials guarantees the retry
 * eventually fires. */
static void watch_loop(int fd, const char *iface, int pdp_index)
{
    int misses = 0;
    int ping_fails = 0;
    int bearer_proven = 0;
    int fail_limit;
    unsigned int cycle = 0;
    unsigned long long last_bytes = 0;
    int link_idle;

    g_current_ip[0] = '\0';

    for(;;)
    {
        /* Check for a network-initiated deactivation first: the modem tells
         * us authoritatively, so no need to wait out the miss/ping counters. */
        if(watch_check_cgev(fd, pdp_index))
        {
            fprintf(stderr,
                "Bearer deactivated by network, restarting dial process...\n");

            return;
        }

        /* Live RAT-preference change: the user picked a different 4G/5G/auto
         * option in the web UI, which rewrote MODEM_PREF_PATH. Re-dial so the
         * new preference takes effect within one poll (~WATCH_POLL_INTERVAL s),
         * no reboot needed. Clear the fallback state so the fresh dial asserts
         * the newly chosen RAT rather than sticking on an old fallback. */
        {
            modem_pref_t cur = read_modem_pref();

            if(cur!=g_modem_pref)
            {
                fprintf(stderr, "RAT preference changed (%s -> %s); "
                    "re-dialing to apply.\n", pref_name(g_modem_pref),
                    pref_name(cur));
                g_modem_pref = cur;
                g_on_rat_fallback = 0;

                return;
            }
        }

        /* Sample the interface counters once per poll, whether or not a re-climb
         * is pending, so the idle test below always sees exactly one poll's
         * worth of traffic. */
        link_idle = reclimb_link_idle(iface, &last_bytes);

        /* If we are parked on a fallback RAT because the preferred one rejected
         * data earlier, periodically try to return to the preferred RAT. Only
         * when the link is currently healthy (address present, no pending
         * misses) so we do not disturb a struggling connection. Asserting the
         * preferred RAT clears g_on_rat_fallback and unlocks the persistent
         * fallback; returning then triggers a clean re-dial on the preferred
         * RAT. If it still cannot carry data, at_dial() falls back again
         * (re-setting g_on_rat_fallback) and we are no worse off.
         *
         * The attempt is due on a backoff schedule (reclimb_due_polls) and then
         * held until the link is idle, so it keeps probing for the rest of the
         * run without an in-flight transfer ever paying for it. Deliberately
         * >= rather than a modulo: once due it re-checks every poll until it
         * finds a quiet one, instead of missing the window and waiting out
         * another whole interval. */
        if(g_on_rat_fallback && misses==0 &&
            g_rat_fallback_polls >= reclimb_due_polls())
        {
            if(!link_idle)
            {
                if(!g_reclimb_defer_logged)
                {
                    g_reclimb_defer_logged = 1;
                    fprintf(stderr, "Preferred-RAT (%s) re-climb is due but the "
                        "link is carrying traffic; holding it until the link is "
                        "idle so the re-dial breaks nothing.\n",
                        pref_name(g_modem_pref));
                }
            }
            else
            {
                int act;

                fprintf(stderr, "On fallback RAT; attempting to return to "
                    "preferred RAT (%s)...\n", pref_name(g_modem_pref));
                g_on_rat_fallback = 0;
                set_rat_profile(fd, pref_profile(g_modem_pref), 1);

                act = get_access_tech(fd);
                fprintf(stderr, "After preferred-RAT re-attempt, registered on "
                    "%s (COPS act=%d); re-dialing to bring data up.\n",
                    access_tech_is_5g(act) ? "NR/5G" : "LTE/other", act);

                return;
            }
        }

        if(g_on_rat_fallback)
        {
            g_rat_fallback_polls++;
        }

        if(cycle % WATCH_SIGNAL_EVERY==0)
        {
            watch_signal_info(fd);
        }

        if(watch_ipaddr(fd, iface, pdp_index))
        {
            misses = 0;
        }
        else
        {
            misses++;
            fprintf(stderr, "No active IPv4 bearer (%d/%d)\n", misses,
                WATCH_MAX_MISSES);

            if(misses >= WATCH_MAX_MISSES)
            {
                fprintf(stderr,
                    "Bearer loss confirmed, restarting dial process...\n");

                return;
            }
        }

        /* Data-plane liveness: an address can linger on a dead bearer, so
         * ping the gateway. On a PROVEN bearer (one that has passed at least
         * one probe) escalate only after several spaced-out failures, so a
         * transient blip does not tear down a good link. An UNPROVEN bearer is
         * probed every poll and killed after WATCH_PING_UNPROVEN_FAILS — it has
         * never carried a packet, and on the dead-5G fault it never will, so
         * patience there only postpones the escape to the fallback RAT.
         * Skipped while the address is absent (misses>0), since that path
         * already drives its own re-dial. */
        if(misses==0 && (!bearer_proven || cycle % WATCH_PING_EVERY==0))
        {
            fail_limit = bearer_proven ?
                WATCH_PING_MAX_FAILS : WATCH_PING_UNPROVEN_FAILS;

            if(watch_ping_probe(iface))
            {
                ping_fails = 0;
                bearer_proven = 1;

                /* Traffic actually flows. If this is the preferred RAT, that is
                 * the only proof that exists that it can carry data (AT+CGACT
                 * saying OK is not), so clear the fallback streak here and
                 * nowhere else. */
                if(!g_on_rat_fallback && g_reclimb_fallback_streak!=0)
                {
                    fprintf(stderr, "Data plane verified on preferred RAT (%s); "
                        "clearing the fallback streak.\n",
                        pref_name(g_modem_pref));
                    g_reclimb_fallback_streak = 0;
                }
            }
            else
            {
                ping_fails++;
                fprintf(stderr,
                    "Data plane probe failed via %s (%d/%d%s)\n",
                    iface, ping_fails, fail_limit,
                    bearer_proven ? "" : ", bearer never carried data");

                if(ping_fails >= fail_limit)
                {
                    fprintf(stderr, "Data plane dead (address present but no "
                        "external reachability), restarting dial process...\n");

                    /* A bearer that activated cleanly and forwards nothing is
                     * the FM350's intermittent 5G fault (~60% of boots on the
                     * China Telecom SIM: registers on NR, AT+CGACT returns OK
                     * after one +CME ERROR 5848, zero packets ever). Re-dialing
                     * on the same RAT reproduces it exactly — measured looping
                     * for ten minutes without once recovering — because
                     * at_dial() only falls back when activation *fails*, and
                     * here it succeeds.
                     *
                     * So treat a dead data plane as what it is: this RAT cannot
                     * carry data. Escape to the fallback RAT right here, which
                     * is proven to come up every time, and let the existing
                     * re-climb take us back to the preferred RAT ~60 s later —
                     * by which point the fault has cleared and 5G works. The
                     * box ends up on 5G, not parked on 4G.
                     *
                     * Only when we are not already on the fallback: if the
                     * fallback itself is dead this is a coverage problem, not a
                     * RAT problem, and a plain re-dial is the right response. */
                    if(!g_on_rat_fallback)
                    {
                        const char *fallback_name;
                        rat_profile_t fallback = fallback_profile_for(
                            g_modem_pref, &fallback_name);

                        fprintf(stderr, "Preferred RAT (%s) registered but "
                            "cannot carry data; escaping to %s.\n",
                            pref_name(g_modem_pref), fallback_name);

                        if(set_rat_profile(fd, fallback, 0)==0)
                        {
                            g_on_rat_fallback = 1;
                            g_rat_fallback_polls = 0;
                            g_reclimb_defer_logged = 0;

                            if(g_reclimb_fallback_streak <=
                                RECLIMB_BACKOFF_MAX_SHIFT + 1)
                            {
                                g_reclimb_fallback_streak++;
                            }

                            fprintf(stderr, "Now on %s; will retry %s in ~%u s "
                                "at the first idle moment.\n", fallback_name,
                                pref_name(g_modem_pref),
                                reclimb_due_polls() * WATCH_POLL_INTERVAL);
                        }
                        else
                        {
                            fprintf(stderr, "Could not register on %s; "
                                "re-dialing as-is.\n", fallback_name);
                        }
                    }

                    return;
                }
            }
        }

        cycle++;
        sleep(WATCH_POLL_INTERVAL);
    }
}

/* ---------------------------------------------------------------------- */
/* Main                                                                    */
/* ---------------------------------------------------------------------- */

/* Run one full detect/prepare/dial/watch pass.
 * Returns 0 if the watch loop exited after a confirmed bearer loss
 * (retriable), or a positive exit code on failure. */
static int run_once(int64_t *connected_duration_ms)
{
    char usbroot[512];
    char iface[64];
    char ports[MAX_SERIAL_PORTS][64];
    char resp[AT_RESP_MAX];
    int port_count, i, fd = -1;
    int active_pdp;
    int on_fallback = 0;
    int64_t dial_time;

    *connected_duration_ms = 0;

    if(find_fm350_sysfs(usbroot, sizeof(usbroot))!=0)
    {
        fprintf(stderr, "No FM350 modem detected!\n");

        return 1;
    }

    fprintf(stderr,
        "FM350 modem detected, searching interface and serial port...\n");

    port_count = find_iface_and_ports(usbroot, iface, sizeof(iface),
        ports, MAX_SERIAL_PORTS);

    if(iface[0]=='\0' || port_count==0)
    {
        fprintf(stderr, "No serial port or interfaces detected for FM350 "
            "modem, please check device driver!\n");

        return 2;
    }

    for(i=0;i<port_count;i++)
    {
        fd = serial_open(ports[i]);
        if(fd < 0)
        {
            continue;
        }

        serial_write_all(fd, "\r\n", 2);
        usleep(300000);
        serial_drain(fd);

        if(at_cmd(fd, "AT", resp, sizeof(resp), 2000)==1)
        {
            break;
        }

        close(fd);
        fd = -1;
    }

    if(fd < 0)
    {
        fprintf(stderr, "No serial port available for commands, "
            "please check device driver!\n");

        return 3;
    }

    fprintf(stderr, "Interface %s and serial port %s detected.\n",
        iface, ports[i]);

    if(dial_prepare(fd)!=0)
    {
        fprintf(stderr, "Failed to do preparation for dialout!\n");
        close(fd);

        return 4;
    }

    active_pdp = at_dial(fd, &on_fallback);
    if(active_pdp < 0)
    {
        close(fd);

        return 6;
    }

    if(on_fallback)
    {
        fprintf(stderr, "Data is up on a fallback RAT (preferred %s could not "
            "carry data); will retry the preferred RAT in ~%u s, at the first "
            "idle moment after that.\n", pref_name(g_modem_pref),
            reclimb_due_polls() * WATCH_POLL_INTERVAL);
    }

    /* Ask the modem to emit +CGEV URCs for PDP/attach state changes so the
     * watch loop learns about a network-initiated deactivation immediately
     * instead of waiting out the CGPADDR/ping counters. Best-effort: if the
     * modem rejects it the loop still falls back to polling + ping. */
    {
        char resp[AT_RESP_MAX];

        at_cmd(fd, "AT+CGEREP=2,1", resp, sizeof(resp), 5000);
    }

    dial_time = now_ms();
    watch_loop(fd, iface, active_pdp);
    *connected_duration_ms = now_ms() - dial_time;

    close(fd);

    return 0;
}

/* Parse the authentication type pcat-manager hands over: the quectel-cm
 * numbers (0 none, 1 PAP, 2 CHAP, 3 PAP or CHAP) or their names. */
static int parse_auth_type(const char *s)
{
    if(s==NULL || s[0]=='\0')
    {
        return 0;
    }
    if(isdigit((unsigned char)s[0]))
    {
        return atoi(s);
    }
    if(strcasecmp(s, "pap")==0)
    {
        return 1;
    }
    /* The web UI also offers MsChapV2; the FM350 has no such protocol, CHAP
     * is the closest it can do. */
    if(strcasecmp(s, "chap")==0 || strcasecmp(s, "mschapv2")==0)
    {
        return 2;
    }
    if(strcasecmp(s, "both")==0 || strcasecmp(s, "pap/chap")==0 ||
       strcasecmp(s, "pap-chap")==0)
    {
        return 3;
    }

    return 0;
}

int main(int argc, char *argv[])
{
    int i;
    int attempt = 1;
    int ret = 0;
    int64_t connected_ms;

    setvbuf(stdout, NULL, _IOLBF, 0);

    g_debug_fail_preferred = (getenv("FM350_DEBUG_FAIL_PREFERRED")!=NULL);

    for(i=1;i<argc;i++)
    {
        if((strcmp(argv[i], "-s")==0 || strcmp(argv[i], "--apn")==0) &&
            i + 1 < argc)
        {
            /* -s <apn> [<user> <password> <auth>]: the same positional form
             * pcat-manager uses for quectel-cm. An empty APN means "not
             * configured" and leaves the automatic resolution in charge. */
            snprintf(g_apn_cli, sizeof(g_apn_cli), "%s", argv[i+1]);
            i++;

            if(i + 3 < argc && argv[i+1][0]!='-' && argv[i+2][0]!='-' &&
               argv[i+3][0]!='-')
            {
                snprintf(g_auth_user, sizeof(g_auth_user), "%s", argv[i+1]);
                snprintf(g_auth_pass, sizeof(g_auth_pass), "%s", argv[i+2]);
                g_auth_type = parse_auth_type(argv[i+3]);
                i += 3;
            }
        }
        /* -4/-6 and unknown flags are accepted and ignored for
         * compatibility with the previous launcher invocation. */
    }

    if(g_apn_cli[0]!='\0')
    {
        fprintf(stderr, "Configured APN '%s'%s\n", g_apn_cli,
            (g_auth_type!=0 && g_auth_user[0]!='\0') ?
            " with authentication" : "");
    }

    if(access("/sbin/uci", F_OK)==0 || access("/usr/sbin/uci", F_OK)==0)
    {
        g_os_is_openwrt = 1;
    }

    /* We only get launched for an actual FM350 (modem-manager matches
     * 0E8D:7127), so this is the right place to plant the shared RAT
     * preference file: it never appears on a box running another modem, whose
     * dialer would ignore it and whose web UI would then report a RAT nobody
     * asserted. */
    ensure_modem_pref_file();

    if(proc_name_running("ModemManager"))
    {
        fprintf(stderr, "ModemManager detected, stopping service...\n");

        if(g_os_is_openwrt)
        {
            run_cmd("/etc/init.d/ModemManager stop");
        }
        else
        {
            run_cmd("systemctl stop ModemManager");
        }
    }

    /* Retry the whole process up to MAX_ATTEMPTS times. Some roaming
     * networks (and the FM350's own state machine) need a few CFUN
     * cycles before the PDP context activates. A long stable connection
     * resets the attempt counter so a later bearer loss gets a full
     * fresh set of retries. */
    while(attempt <= MAX_ATTEMPTS)
    {
        ret = run_once(&connected_ms);

        if(connected_ms > (int64_t)ATTEMPT_RESET_UPTIME * 1000)
        {
            attempt = 1;
        }

        if(ret!=0)
        {
            /* A failed dial gets a fresh radio next time (see
             * g_force_radio_cycle). */
            g_force_radio_cycle = 1;
        }

        if(ret==0)
        {
            /* Confirmed bearer loss after a successful dial; always
             * retriable. */
            fprintf(stderr, "Re-dialing in %d seconds...\n",
                ATTEMPT_RETRY_DELAY);
        }
        else
        {
            if(attempt >= MAX_ATTEMPTS)
            {
                break;
            }

            fprintf(stderr, "Attempt %d/%d failed with code %d, "
                "retrying in %d seconds...\n", attempt, MAX_ATTEMPTS,
                ret, ATTEMPT_RETRY_DELAY);
        }

        attempt++;
        sleep(ATTEMPT_RETRY_DELAY);
    }

    return ret;
}
