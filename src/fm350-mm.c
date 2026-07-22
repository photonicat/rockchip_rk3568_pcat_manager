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
 * is up — periodically try to climb back to 5G (see WATCH_5G_RETRY_POLLS). */
#define GTACT_AUTO 20               /* auto: GSM/UMTS/LTE/NR, NR preferred */
#define GTACT_LTE_ONLY 2            /* E-UTRAN (LTE) only, no NR */

/* When we are on the LTE fallback, re-attempt 5G every N watch polls (each
 * poll is WATCH_POLL_INTERVAL s). 60 polls x 10 s = 10 min between attempts.
 * The re-attempt keeps the current LTE bearer if 5G does not come up. */
#define WATCH_5G_RETRY_POLLS 60

/* After this many consecutive dial passes that only got data up on the
 * LTE-only fallback, stop the periodic 5G re-climb for the rest of this run:
 * the network is rejecting NR data for this SIM/plan (e.g. a 4G-only
 * subscription), and every further climb just tears down a working LTE
 * bearer for nothing. A dial that activates data while registered on NR
 * clears the streak. Process restart (SIM swap, reboot) re-probes 5G. */
#define LTE_LATCH_AFTER_FALLBACKS 3
static int g_lte_fallback_streak = 0;

static int g_os_is_openwrt = 0;
static char g_current_ip[64] = "";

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

    at_cmd(fd, "AT+CMEE=2", resp, sizeof(resp), 3000);

    /* Do NOT force a RAT here: whatever the user/modem selected (including a
     * manual band/RAT lock set in the web UI via AT+GTACT) is left intact.
     * at_dial() only changes the RAT reactively — dropping to LTE-only if data
     * activation fails on the current RAT, and climbing back to 5G later. */
    at_cmd(fd, "AT+CFUN=0", resp, sizeof(resp), 15000);
    at_cmd(fd, "AT+CFUN=1", resp, sizeof(resp), 15000);
    sleep(3);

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
 * Data is first attempted on whatever RAT the modem selected — including 5G.
 * If every activation path fails, we fall back to forcing LTE-only (AT+GTACT)
 * and retry once: some carriers register the SIM on 5G-SA but reject all PDP
 * activation there, while the same SIM activates fine on LTE.
 *
 * *on_lte_fallback is set to 1 iff we had to drop to LTE-only to get data up,
 * so the watch loop knows to periodically try climbing back to 5G. */
static int at_dial(int fd, int pdp_index, const char *apn, int *on_lte_fallback)
{
    char resp[AT_RESP_MAX];
    int eps_state;
    int active;

    if(on_lte_fallback!=NULL)
    {
        *on_lte_fallback = 0;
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
        /* Data up without the fallback. Only an activation while actually
         * registered on NR proves 5G data works; success on an LTE
         * registration says nothing about 5G, so leave the streak alone. */
        if(access_tech_is_5g(get_access_tech(fd)))
        {
            g_lte_fallback_streak = 0;
        }

        return active;
    }

    /* Data would not come up on the current (possibly 5G) RAT. Fall back to
     * LTE-only and try once more before giving up on this pass. */
    fprintf(stderr,
        "Data activation failed; falling back to LTE-only and retrying...\n");

    if(set_rat_preference(fd, GTACT_LTE_ONLY)!=0)
    {
        fprintf(stderr,
            "LTE-only fallback failed to register, giving up.\n");

        return -1;
    }

    active = try_activate_all(fd, pdp_index, apn);
    if(active >= 0)
    {
        fprintf(stderr, "Data activated on LTE-only fallback.\n");
        if(on_lte_fallback!=NULL)
        {
            *on_lte_fallback = 1;
        }

        if(g_lte_fallback_streak < LTE_LATCH_AFTER_FALLBACKS)
        {
            g_lte_fallback_streak++;
            if(g_lte_fallback_streak==LTE_LATCH_AFTER_FALLBACKS)
            {
                fprintf(stderr, "5G data rejected on %d consecutive dials; "
                    "latching LTE, no more automatic 5G re-climb this run.\n",
                    LTE_LATCH_AFTER_FALLBACKS);
            }
        }

        return active;
    }

    fprintf(stderr,
        "Data activation failed on both default RAT and LTE-only.\n");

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
        run_cmd("uci set network.%s.metric=14", FM350_OPENWRT_IFACE);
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
 * confirmed bearer loss, or (when on_lte_fallback is set) when it is time to
 * try climbing back to 5G — in which case the RAT is nudged to auto first so
 * the re-dial prefers NR, and the tested at_dial() fallback drops back to LTE
 * again if 5G still cannot carry data. */
static void watch_loop(int fd, const char *iface, int pdp_index,
    int on_lte_fallback)
{
    int misses = 0;
    int ping_fails = 0;
    unsigned int cycle = 0;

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

        /* If we are only on LTE because 5G rejected data earlier, periodically
         * try to climb back. Only when the link is currently healthy (address
         * present, no pending misses) so we do not disturb a struggling
         * connection. Setting GTACT=auto then returning triggers a clean
         * re-dial that prefers NR; if 5G still fails, at_dial() falls back to
         * LTE again and we are no worse off. */
        if(on_lte_fallback && misses==0 && cycle > 0 &&
            g_lte_fallback_streak < LTE_LATCH_AFTER_FALLBACKS &&
            cycle % WATCH_5G_RETRY_POLLS==0)
        {
            int act;

            fprintf(stderr,
                "On LTE fallback; attempting to return to 5G...\n");
            set_rat_preference(fd, GTACT_AUTO);

            act = get_access_tech(fd);
            fprintf(stderr, "After 5G re-attempt, registered on %s (COPS "
                "act=%d); re-dialing to bring data up.\n",
                access_tech_is_5g(act) ? "NR/5G" : "LTE/other", act);

            return;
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
         * ping the gateway. Only escalate after several consecutive failures
         * to ride out transient loss. Skipped while the address is absent
         * (misses>0), since that path already drives its own re-dial. */
        if(misses==0 && cycle % WATCH_PING_EVERY==0)
        {
            if(watch_ping_probe(iface))
            {
                ping_fails = 0;
            }
            else
            {
                ping_fails++;
                fprintf(stderr,
                    "Data plane probe failed via %s (%d/%d)\n",
                    iface, ping_fails, WATCH_PING_MAX_FAILS);

                if(ping_fails >= WATCH_PING_MAX_FAILS)
                {
                    fprintf(stderr, "Data plane dead (address present but no "
                        "external reachability), restarting dial process...\n");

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
    int on_lte_fallback = 0;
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

    active_pdp = at_dial(fd, 1, apn, &on_lte_fallback);
    if(active_pdp < 0)
    {
        close(fd);

        return 6;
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
    watch_loop(fd, iface, active_pdp, on_lte_fallback);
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
