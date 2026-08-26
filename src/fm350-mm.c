/* fm350-mm - Fibocom FM350 modem dialer for pcat-manager.
 *
 * C replacement for fm350-mm.py. Same stdout protocol (CMD=... lines
 * consumed by pcat-manager's modem manager), same exit codes:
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
 *   AT+GTACT=2   LTE-only
 *
 * Some carriers register the SIM on 5G-SA but reject every PDP/data-bearer
 * activation there with a vendor CME error, while the same SIM activates fine
 * on LTE (observed: China Unicom, +CME ERROR 5847/5848). So we fall back to
 * LTE-only when all activation attempts fail, then — once a stable LTE bearer
 * is up — periodically try to climb back to 5G (see WATCH_PREF_RETRY_POLLS). */
#define GTACT_AUTO 20               /* auto: GSM/UMTS/LTE/NR, NR preferred */
#define GTACT_LTE_ONLY 2            /* E-UTRAN (LTE) only, no NR */
#define GTACT_NR_ONLY 14            /* NR-RAN (5G) only, no LTE */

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

/* GTACT value that a just-completed set_rat_preference() CFUN cycle put into
 * effect, or -1. dial_prepare() consumes it: when the RAT it wants is already
 * in force from that cycle, its own CFUN=0/1 + re-registration (~30-40s) is
 * pure repetition and is skipped. One-shot, and compared against the wanted
 * value so a RAT-preference change in the intervening seconds still gets its
 * cycle. */
static int g_radio_cycled_gtact = -1;

static int g_os_is_openwrt = 0;
static char g_current_ip[64] = "";

/* Whether this process is currently sitting on a *fallback* RAT — i.e. not on
 * the RAT the user (or the AUTO default) actually wants, because that preferred
 * RAT could register but not carry data. Two cases share this state:
 *   - AUTO pref: preferred RAT is 5G, fallback is LTE-only (the classic case).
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

/* The RAT to escape to when the preferred one registers but cannot carry data:
 * from AUTO we drop to LTE-only (the 5G-reject case), and from an explicit user
 * lock we open up to AUTO so the other RAT can keep data alive. Shared by the
 * activation-failure path in at_dial() and the dead-data-plane path in
 * watch_loop() so the two can never disagree about where to go. */
static int fallback_gtact_for(modem_pref_t pref, const char **name_out)
{
    if(pref==PREF_AUTO)
    {
        if(name_out!=NULL)
        {
            *name_out = "LTE-only";
        }

        return GTACT_LTE_ONLY;
    }

    if(name_out!=NULL)
    {
        *name_out = "auto (all RATs)";
    }

    return GTACT_AUTO;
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

static int dial_prepare(int fd)
{
    char resp[AT_RESP_MAX];
    char cmd[64];
    int cycled_gtact = g_radio_cycled_gtact;
    int skip_cycle;

    g_radio_cycled_gtact = -1;

    at_cmd(fd, "AT+CMEE=2", resp, sizeof(resp), 3000);

    /* Re-read the user's RAT preference and assert it at the start of every dial
     * UNLESS we are deliberately parked on a fallback RAT (see g_on_rat_fallback).
     *
     * Asserting it every dial is essential because AT+GTACT is *persistent* in
     * the modem and both we and the web UI write it: after any bearer drop the
     * modem would boot the next dial on whatever RAT was last written and could
     * never move on its own. Writing the preferred RAT here makes each fresh
     * dial honor the user's current choice (and, for AUTO, prefer 5G) so a
     * transient drop does not cement the modem on the wrong RAT.
     *
     * While g_on_rat_fallback is set we intentionally leave the fallback RAT in
     * place so re-dials after a drop stay on the known-good bearer; the watch
     * loop clears g_on_rat_fallback when it is time to retry the preferred RAT. */
    g_modem_pref = read_modem_pref();

    if(!g_on_rat_fallback)
    {
        int want = pref_gtact(g_modem_pref);

        fprintf(stderr, "User RAT preference: %s (AT+GTACT=%d)\n",
            pref_name(g_modem_pref), want);

        snprintf(cmd, sizeof(cmd), "AT+GTACT=%d", want);
        if(at_cmd(fd, cmd, resp, sizeof(resp), 5000)!=1)
        {
            flatten_whitespace(resp);
            fprintf(stderr, "AT+GTACT=%d (%s) failed: %s (continuing)\n",
                want, pref_name(g_modem_pref), resp);
        }

        /* Redundant only if the cycle we just did applied this same value. */
        skip_cycle = (cycled_gtact==want);
    }
    else
    {
        /* On a fallback the GTACT register holds whatever the escape path
         * cycled in; any completed cycle covers this dial. */
        skip_cycle = (cycled_gtact!=-1);
    }

    if(skip_cycle)
    {
        fprintf(stderr, "Radio was cycled for this RAT moments ago "
            "(GTACT=%d); skipping the redundant CFUN cycle.\n", cycled_gtact);
    }
    else
    {
        at_cmd(fd, "AT+CFUN=0", resp, sizeof(resp), 15000);
        at_cmd(fd, "AT+CFUN=1", resp, sizeof(resp), 15000);
        sleep(3);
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

    if(strstr(resp, "READY")!=NULL)
    {
        status_print("CMD=SIMSTATUS,STATE=2");

        return 0;
    }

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

static int wait_registration(int fd, int timeout_s)
{
    char resp[AT_RESP_MAX];
    char line[256], oper[128] = "", csq_short[64];
    int eps_state = -1, gprs_state = -1, state;
    int64_t deadline;
    const char *roaming;

    at_cmd(fd, "AT+CREG=2", resp, sizeof(resp), 3000);
    at_cmd(fd, "AT+CGREG=2", resp, sizeof(resp), 3000);
    at_cmd(fd, "AT+CEREG=2", resp, sizeof(resp), 3000);

    deadline = now_ms() + (int64_t)timeout_s * 1000;

    while(now_ms() < deadline)
    {
        at_cmd(fd, "AT+CEREG?", resp, sizeof(resp), 5000);
        eps_state = parse_reg_state(resp, "+CEREG: ");

        at_cmd(fd, "AT+CGREG?", resp, sizeof(resp), 5000);
        gprs_state = parse_reg_state(resp, "+CGREG: ");

        if(eps_state==1 || eps_state==5 || gprs_state==1 || gprs_state==5)
        {
            state = (eps_state==1 || eps_state==5) ? eps_state : gprs_state;

            at_cmd(fd, "AT+COPS?", resp, sizeof(resp), 5000);
            if(get_line_after(resp, "+COPS: ", line, sizeof(line))==0)
            {
                field_get(line, 2, oper, sizeof(oper));
            }

            roaming = (state==5) ? "YES" : "NO";
            fprintf(stderr, "Registered on network '%s' (roaming=%s)\n",
                oper, roaming);
            status_print("CMD=REGSTATUS,STATE=%d,OPER=%s,ROAMING=%s",
                state, oper, roaming);

            return 0;
        }

        snprintf(csq_short, sizeof(csq_short), "n/a");
        at_cmd(fd, "AT+CSQ", resp, sizeof(resp), 5000);
        get_line_after(resp, "+CSQ: ", csq_short, sizeof(csq_short));

        fprintf(stderr,
            "Waiting for registration (EPS=%d, GPRS=%d, CSQ=%s)\n",
            eps_state, gprs_state, csq_short);

        sleep(3);
    }

    fprintf(stderr,
        "Timed out waiting for network registration (EPS=%d, GPRS=%d)\n",
        eps_state, gprs_state);

    return -1;
}

static int try_cgdcont(int fd, int pdp_index, const char *apn,
    const char *pdp_type)
{
    char resp[AT_RESP_MAX];
    char cmd[256];

    snprintf(cmd, sizeof(cmd), "AT+CGDCONT=%d,\"%s\",\"%s\"",
        pdp_index, pdp_type, apn);
    if(at_cmd(fd, cmd, resp, sizeof(resp), 10000)!=1)
    {
        flatten_whitespace(resp);
        fprintf(stderr, "AT+CGDCONT (%s) failed: %s\n", pdp_type, resp);

        return -1;
    }

    snprintf(cmd, sizeof(cmd), "AT+CGACT=1,%d", pdp_index);
    if(at_cmd(fd, cmd, resp, sizeof(resp), 30000)==1)
    {
        return 0;
    }

    flatten_whitespace(resp);
    fprintf(stderr, "AT+CGACT with PDP type %s failed: %s\n", pdp_type,
        resp);

    snprintf(cmd, sizeof(cmd), "AT+CGACT=0,%d", pdp_index);
    at_cmd(fd, cmd, resp, sizeof(resp), 10000);

    return -1;
}

/* Set the modem's radio access technology via AT+GTACT and cycle the radio so
 * the change takes effect, then wait for it to re-register. Returns 0 once
 * registered, -1 otherwise. */
static int set_rat_preference(int fd, int gtact_value)
{
    char resp[AT_RESP_MAX];
    char cmd[64];

    snprintf(cmd, sizeof(cmd), "AT+GTACT=%d", gtact_value);
    if(at_cmd(fd, cmd, resp, sizeof(resp), 5000)!=1)
    {
        flatten_whitespace(resp);
        fprintf(stderr, "AT+GTACT=%d failed: %s\n", gtact_value, resp);

        return -1;
    }

    at_cmd(fd, "AT+CFUN=0", resp, sizeof(resp), 15000);
    at_cmd(fd, "AT+CFUN=1", resp, sizeof(resp), 15000);
    sleep(3);

    return wait_registration(fd, 90);
}

/* Read the current radio access technology from AT+COPS? field 3 (access
 * technology): 7 = E-UTRAN (LTE), 11/12 = NR (5G). Returns the raw value, or
 * -1 if it cannot be parsed. */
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
    return act==11 || act==12;
}

/* Try every PDP-activation path the modem offers, in order:
 *   1. the operator-assigned initial context 0 (retried, per the CFUN race), then
 *   2. an explicit context with the configured APN, one PDP type at a time.
 * Returns the active context index (0 or pdp_index) on success, or -1 if
 * nothing activated. */
static int try_activate_all(int fd, int pdp_index, const char *apn)
{
    char resp[AT_RESP_MAX];
    int attempt;
    const char *pdp_types[] = {"IP", "IPV4V6", "IPV6"};
    size_t i;

    /* Some roaming networks reject the first AT+CGACT=1,0 right after
     * CFUN=1 (returning CME 5873) and only accept a retry a few seconds
     * later. AT+CGACT=1,0 is what opens the data pipe to the net
     * interface, so it must succeed. */
    for(attempt=0;attempt<6;attempt++)
    {
        if(at_cmd(fd, "AT+CGACT=1,0", resp, sizeof(resp), 30000)==1)
        {
            fprintf(stderr, "PDP context 0 (initial, operator-assigned "
                "APN) activated (attempt %d)\n", attempt + 1);

            return 0;
        }

        flatten_whitespace(resp);
        fprintf(stderr, "Initial PDP context (0) activation attempt %d "
            "failed: %s\n", attempt + 1, resp);

        at_cmd(fd, "AT+CGACT=0,0", resp, sizeof(resp), 10000);
        sleep(5);
    }

    fprintf(stderr,
        "Initial PDP context (0) activation failed after retries.\n");

    for(i=0;i<sizeof(pdp_types)/sizeof(pdp_types[0]);i++)
    {
        if(try_cgdcont(fd, pdp_index, apn, pdp_types[i])==0)
        {
            fprintf(stderr, "PDP context %d activated with type %s\n",
                pdp_index, pdp_types[i]);

            return pdp_index;
        }
    }

    fprintf(stderr,
        "All PDP activation attempts failed (tried IP, IPV4V6, IPV6).\n");

    return -1;
}

/* Activate a PDP context. Returns the active context index, or -1.
 *
 * Data is first attempted on the user's preferred RAT (set in dial_prepare from
 * g_modem_pref). If every activation path fails there, we fall back to a
 * different RAT and retry once, honoring the user's intent but not letting it
 * strand the link with no data:
 *   - PREF_AUTO: preferred is 5G-capable auto; fall back to LTE-only (some
 *     carriers register the SIM on 5G-SA but reject all PDP activation there).
 *   - PREF_LTE / PREF_NR5G: the user locked one RAT; if it cannot carry data,
 *     fall back to AUTO so the modem may use the other RAT to stay online. The
 *     watch loop periodically retries the locked RAT (WATCH_PREF_RETRY_POLLS).
 *
 * *on_fallback is set to 1 iff we had to leave the preferred RAT to get data
 * up, so the watch loop knows to periodically try returning to it. */
static int at_dial(int fd, int pdp_index, const char *apn, int *on_fallback)
{
    char resp[AT_RESP_MAX];
    int eps_state;
    int active;
    int fallback_gtact;
    const char *fallback_name;

    if(on_fallback!=NULL)
    {
        *on_fallback = 0;
    }

    at_cmd(fd, "AT+CREG=2", resp, sizeof(resp), 3000);
    at_cmd(fd, "AT+CGREG=2", resp, sizeof(resp), 3000);
    at_cmd(fd, "AT+CEREG=2", resp, sizeof(resp), 3000);

    at_cmd(fd, "AT+CEREG?", resp, sizeof(resp), 5000);
    eps_state = parse_reg_state(resp, "+CEREG: ");

    if(eps_state!=1 && eps_state!=5)
    {
        if(at_cmd(fd, "AT+COPS=0", resp, sizeof(resp), 30000)!=1)
        {
            flatten_whitespace(resp);
            fprintf(stderr, "AT+COPS=0 returned: %s "
                "(continuing, modem may still register)\n", resp);
        }
    }

    if(wait_registration(fd, 90)!=0)
    {
        fprintf(stderr, "Network registration failed, giving up.\n");

        return -1;
    }

    active = try_activate_all(fd, pdp_index, apn);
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

    /* Data would not come up on the preferred RAT. Pick the fallback RAT: from
     * AUTO we drop to LTE-only (the 5G-SA-reject case); from an explicit user
     * lock we open up to AUTO so the other RAT can carry data. If the user is
     * already on AUTO's LTE fallback target for their pref, there is nothing
     * else to try. */
    fallback_gtact = fallback_gtact_for(g_modem_pref, &fallback_name);

    fprintf(stderr,
        "Data activation failed on preferred RAT (%s); falling back to %s "
        "and retrying...\n", pref_name(g_modem_pref), fallback_name);

    if(set_rat_preference(fd, fallback_gtact)!=0)
    {
        fprintf(stderr,
            "%s fallback failed to register, giving up.\n", fallback_name);

        return -1;
    }

    active = try_activate_all(fd, pdp_index, apn);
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
        status_print(
            "CMD=SIGNALINFO,MODE=NR5G-NSA,RSSI=%d,RSCP=%g,RSRQ=%g,RSRP=%g",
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

/* Drain any pending unsolicited output and look for a +CGEV PDP
 * deactivation/detach event, which the modem emits when the network tears the
 * bearer down. Must run before any at_cmd() in the cycle, since at_cmd()
 * flushes the serial buffer and would drop the URC. Returns 1 if such an event
 * was seen (confirmed loss), 0 otherwise. */
static int watch_check_cgev(int fd)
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

    /* Deactivation/detach URCs: "+CGEV: NW DEACT ...", "+CGEV: ME DEACT ...",
     * "+CGEV: NW DETACH", "+CGEV: NW PDN DEACT ...". A PDN/context ACT event
     * is not a loss, so key on DEACT/DETACH specifically. */
    for(p = strstr(buf, "+CGEV:"); p!=NULL; p = strstr(p + 1, "+CGEV:"))
    {
        const char *nl = strchr(p, '\n');
        size_t linelen = (nl!=NULL) ? (size_t)(nl - p) : strlen(p);

        if(memmem(p, linelen, "DEACT", 5)!=NULL ||
           memmem(p, linelen, "DETACH", 6)!=NULL)
        {
            fprintf(stderr, "+CGEV deactivation event: %.*s\n",
                (int)linelen, p);

            return 1;
        }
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
        if(watch_check_cgev(fd))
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
                if(set_rat_preference(fd, pref_gtact(g_modem_pref))==0)
                {
                    g_radio_cycled_gtact = pref_gtact(g_modem_pref);
                }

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
                        int fallback = fallback_gtact_for(g_modem_pref,
                            &fallback_name);

                        fprintf(stderr, "Preferred RAT (%s) registered but "
                            "cannot carry data; escaping to %s.\n",
                            pref_name(g_modem_pref), fallback_name);

                        if(set_rat_preference(fd, fallback)==0)
                        {
                            g_radio_cycled_gtact = fallback;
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
static int run_once(const char *apn, int64_t *connected_duration_ms)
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

    active_pdp = at_dial(fd, 1, apn, &on_fallback);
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

int main(int argc, char *argv[])
{
    const char *apn = "cbnet";
    int i;
    int attempt = 1;
    int ret = 0;
    int64_t connected_ms;

    setvbuf(stdout, NULL, _IOLBF, 0);

    for(i=1;i<argc;i++)
    {
        if((strcmp(argv[i], "-s")==0 || strcmp(argv[i], "--apn")==0) &&
            i + 1 < argc)
        {
            if(argv[i+1][0]!='\0')
            {
                apn = argv[i+1];
            }
            i++;
        }
        /* -4/-6 and unknown flags are accepted and ignored for
         * compatibility with the previous launcher invocation. */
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
        ret = run_once(apn, &connected_ms);

        if(connected_ms > (int64_t)ATTEMPT_RESET_UPTIME * 1000)
        {
            attempt = 1;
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
