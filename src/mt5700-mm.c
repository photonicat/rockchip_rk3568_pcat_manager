/* mt5700-mm - TD Tech MT5700M modem helper for pcat-manager.
 *
 * Speaks the same stdout protocol as fm350-mm (CMD=... lines consumed by
 * pcat-manager's modem manager). Invocation:
 *   mt5700-mm [-4] [-6] [-s <apn> [<user> <password> <auth>]]
 *   -4 / -6 : address families wanted (default: both; -4 alone = IPv4 only)
 *   -s      : APN (and optional login) for the data context; no -s means the
 *             network-assigned APN (empty APN in the context)
 * Exit codes:
 *   1 - no MT5700 modem detected (or it went away)
 *   2 - no network interface / AT port found
 *   3 - the AT port does not answer
 *
 * How the MT5700 (HiSilicon Balong based, Huawei style AT dialect) differs
 * from the FM350, and why this helper is much smaller than fm350-mm:
 *
 *  - The module dials by itself. AT^SETAUTODIAL holds a persistent "connect
 *    on context 1 with this APN" setting and the firmware keeps the NDIS
 *    bearer up and re-dials it after a radio cycle or coverage loss. We only
 *    write the APN/login into it (and into AT+CGDCONT=1), kick AT^NDISDUP=1,1
 *    when the bearer stays down, and re-run DHCP when the bearer address
 *    changes.
 *  - The host link is CDC-NCM and the module runs a DHCP server (and RA /
 *    DHCPv6) on it, so the OpenWrt interface is plain proto=dhcp(v6), not the
 *    static configuration fm350-mm has to build from AT+CGCONTRDP.
 *  - It exposes ONE AT port (the "PC UI" interface, ttyUSB1 in the stock
 *    composition); the others are diag/GPS. pcat-manager-web uses the same
 *    port. Every AT transaction here is wrapped in an flock() on
 *    MT5700_AT_LOCK_PATH, which pcat-manager-web takes too, so the two
 *    processes never interleave commands or steal each other's replies.
 *    The helper also never changes port-global state the web relies on
 *    (command echo, AT+COPS format, AT+CMEE, AT+CNMI).
 *
 * The OpenWrt interface is the one the web UI and its WAN manager already
 * treat as the "ethernet-style cellular" slot: network.wwan_fm350 (IPv4) and
 * network.wwan_fm350_6 (IPv6). Only one such modem can be fitted at a time,
 * and whichever helper runs owns that interface.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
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
#include <signal.h>
#include <time.h>
#include <sys/file.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

#define MT5700_ID_VENDOR 0x3466
#define MT5700_OPENWRT_IFACE "wwan_fm350"
#define MT5700_AT_LOCK_PATH "/var/lock/pcat-modem-at.lock"
#define MT5700_PDP_CID 1

#define USB_SYSFS_ROOT "/sys/bus/usb/devices"

#define AT_RESP_MAX 8192

#define WATCH_POLL_INTERVAL 10      /* seconds between bearer checks */
#define WATCH_STATUS_EVERY 3        /* signal/SIM/operator every N polls */
#define WATCH_DOWN_KICK_POLLS 3     /* polls with the bearer down before
                                     * we kick AT^NDISDUP ourselves */
#define WATCH_DOWN_KICK_MAX 6       /* kicks before a radio cycle */
#define SIM_WAIT_POLL 5             /* seconds between SIM state polls */

static int g_want_ipv4 = 1;
static int g_want_ipv6 = 1;
static const char *g_apn = "";
static const char *g_user = "";
static const char *g_password = "";
static int g_auth = 0;              /* 0 none, 1 PAP, 2 CHAP, 3 PAP/CHAP */
static int g_os_is_openwrt = 0;
static int g_lock_fd = -1;
static int g_link_configured = 0;
static char g_link_ipv4[64] = "";
static char g_iface[64] = "";
static char g_sysfs[512] = "";
static volatile sig_atomic_t g_stop = 0;

/* ------------------------------------------------------------------------ */
/* small utilities                                                          */
/* ------------------------------------------------------------------------ */

static void status_print(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
}

static void logmsg(const char *fmt, ...)
{
    va_list ap;

    fputs("mt5700-mm: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int sysfs_read_str(const char *path, char *out, size_t outsz)
{
    FILE *fp;
    size_t n;

    out[0] = '\0';
    fp = fopen(path, "r");
    if(fp==NULL)
    {
        return -1;
    }
    if(fgets(out, (int)outsz, fp)==NULL)
    {
        out[0] = '\0';
        fclose(fp);
        return -1;
    }
    fclose(fp);
    n = strlen(out);
    while(n > 0 && (out[n-1]=='\n' || out[n-1]=='\r' || out[n-1]==' '))
    {
        out[--n] = '\0';
    }
    return 0;
}

static int sysfs_read_hex(const char *path, unsigned int *value)
{
    char buf[32];

    if(sysfs_read_str(path, buf, sizeof(buf))!=0 || buf[0]=='\0')
    {
        return -1;
    }
    *value = (unsigned int)strtoul(buf, NULL, 16);
    return 0;
}

/* Run a shell command, discard its output. */
static int run_cmd(const char *fmt, ...)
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

/* Run a shell command and read its (trimmed) first output line. */
static int run_cmd_read(char *out, size_t outsz, const char *fmt, ...)
{
    char cmd[1024];
    va_list ap;
    FILE *fp;
    int ret;
    size_t n;

    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);

    out[0] = '\0';
    fp = popen(cmd, "r");
    if(fp==NULL)
    {
        return -1;
    }
    if(fgets(out, (int)outsz, fp)==NULL)
    {
        out[0] = '\0';
    }
    /* drain the rest */
    {
        char tmp[256];
        while(fgets(tmp, sizeof(tmp), fp)!=NULL)
        {
        }
    }
    ret = pclose(fp);
    n = strlen(out);
    while(n > 0 && (out[n-1]=='\n' || out[n-1]=='\r'))
    {
        out[--n] = '\0';
    }
    if(ret==-1)
    {
        return -1;
    }
    return WIFEXITED(ret) ? WEXITSTATUS(ret) : -1;
}

/* Copy a value for a "KEY=value,KEY=value" status line: ',' and '=' would
 * break pcat-manager's parser, newline would end the line. */
static void status_sanitize(char *s)
{
    for(;*s!='\0';s++)
    {
        if(*s==',' || *s=='=' || *s=='\n' || *s=='\r')
        {
            *s = ' ';
        }
    }
}

/* Values going into a single-quoted shell word: drop quotes and backslashes
 * (an APN or login never contains them). */
static void shell_sanitize(const char *in, char *out, size_t outsz)
{
    size_t n = 0;

    for(;*in!='\0' && n + 1 < outsz;in++)
    {
        if(*in=='\'' || *in=='"' || *in=='\\' || *in=='\n' || *in=='\r')
        {
            continue;
        }
        out[n++] = *in;
    }
    out[n] = '\0';
}

/* ------------------------------------------------------------------------ */
/* device discovery                                                         */
/* ------------------------------------------------------------------------ */

/* Find the MT5700's USB device directory (e.g. /sys/bus/usb/devices/2-1.1). */
static int find_mt5700_sysfs(char *out, size_t outsz)
{
    DIR *dir;
    struct dirent *entry;
    char path[512];
    unsigned int vid;

    out[0] = '\0';
    dir = opendir(USB_SYSFS_ROOT);
    if(dir==NULL)
    {
        return -1;
    }
    while((entry=readdir(dir))!=NULL)
    {
        if(entry->d_name[0]=='.' || strchr(entry->d_name, ':')!=NULL)
        {
            continue;
        }
        snprintf(path, sizeof(path), USB_SYSFS_ROOT "/%s/idVendor",
            entry->d_name);
        if(sysfs_read_hex(path, &vid)==0 && vid==MT5700_ID_VENDOR)
        {
            snprintf(out, outsz, USB_SYSFS_ROOT "/%.200s", entry->d_name);
            closedir(dir);
            return 0;
        }
    }
    closedir(dir);
    return -1;
}

static int modem_present(void)
{
    char path[512];

    if(g_sysfs[0]=='\0')
    {
        return 0;
    }
    snprintf(path, sizeof(path), "%.480s/idVendor", g_sysfs);
    return access(path, R_OK)==0;
}

/* Walk the device's interfaces: the network interface comes from the CDC
 * (NCM/ECM/RNDIS) function, the AT port is the vendor interface the module
 * labels "PC UI" (bInterfaceProtocol 0x12). Every other tty is kept as a
 * fallback candidate in interface order. */
static int find_iface_and_ports(const char *devpath, char *iface,
    size_t ifacesz, char *at_port, size_t atsz, char cand[][64],
    int *cand_count, int max_cand)
{
    DIR *dir, *sub, *netdir;
    struct dirent *e, *se, *ne;
    char base[128], path[768], sub_path[1024], label[128];
    unsigned int proto;
    const char *devname;
    size_t blen;

    iface[0] = '\0';
    at_port[0] = '\0';
    *cand_count = 0;

    devname = strrchr(devpath, '/');
    devname = devname!=NULL ? devname + 1 : devpath;
    snprintf(base, sizeof(base), "%.120s:", devname);
    blen = strlen(base);

    dir = opendir(devpath);
    if(dir==NULL)
    {
        return -1;
    }
    while((e=readdir(dir))!=NULL)
    {
        if(strncmp(e->d_name, base, blen)!=0)
        {
            continue;
        }
        snprintf(path, sizeof(path), "%s/%s", devpath, e->d_name);

        snprintf(sub_path, sizeof(sub_path), "%s/net", path);
        netdir = opendir(sub_path);
        if(netdir!=NULL)
        {
            while((ne=readdir(netdir))!=NULL)
            {
                if(ne->d_name[0]!='.' && iface[0]=='\0')
                {
                    snprintf(iface, ifacesz, "%.60s", ne->d_name);
                }
            }
            closedir(netdir);
        }

        proto = 0;
        snprintf(sub_path, sizeof(sub_path), "%s/bInterfaceProtocol", path);
        sysfs_read_hex(sub_path, &proto);
        snprintf(sub_path, sizeof(sub_path), "%s/interface", path);
        sysfs_read_str(sub_path, label, sizeof(label));

        sub = opendir(path);
        if(sub==NULL)
        {
            continue;
        }
        while((se=readdir(sub))!=NULL)
        {
            if(strncmp(se->d_name, "ttyUSB", 6)!=0)
            {
                continue;
            }
            if(proto==0x12 || strstr(label, "PC UI")!=NULL)
            {
                snprintf(at_port, atsz, "/dev/%.50s", se->d_name);
            }
            else if(*cand_count < max_cand)
            {
                snprintf(cand[*cand_count], 64, "/dev/%.50s", se->d_name);
                (*cand_count)++;
            }
        }
        closedir(sub);
    }
    closedir(dir);

    return 0;
}

/* ------------------------------------------------------------------------ */
/* AT port                                                                  */
/* ------------------------------------------------------------------------ */

static int serial_open(const char *path)
{
    int fd;
    struct termios tio;

    fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);
    if(fd < 0)
    {
        return -1;
    }
    if(tcgetattr(fd, &tio)==0)
    {
        cfmakeraw(&tio);
        cfsetispeed(&tio, B115200);
        cfsetospeed(&tio, B115200);
        tio.c_cflag |= CLOCAL | CREAD;
        tio.c_cflag &= ~CRTSCTS;
        tio.c_cc[VMIN] = 0;
        tio.c_cc[VTIME] = 0;
        tcsetattr(fd, TCSANOW, &tio);
    }
    return fd;
}

static void at_lock(void)
{
    if(g_lock_fd < 0)
    {
        g_lock_fd = open(MT5700_AT_LOCK_PATH, O_RDWR | O_CREAT | O_CLOEXEC,
            0666);
    }
    if(g_lock_fd >= 0)
    {
        while(flock(g_lock_fd, LOCK_EX)!=0 && errno==EINTR)
        {
        }
    }
}

static void at_unlock(void)
{
    if(g_lock_fd >= 0)
    {
        flock(g_lock_fd, LOCK_UN);
    }
}

/* Unsolicited lines we act on while draining the port. */
static int g_ndis_event = 0;        /* saw ^NDISSTAT since last check */

static void scan_urcs(const char *buf)
{
    if(strstr(buf, "^NDISSTAT:")!=NULL)
    {
        g_ndis_event = 1;
    }
}

/* Read whatever is already queued on the port (stale replies, URCs). */
static void serial_drain(int fd)
{
    char buf[1024];
    ssize_t n;
    fd_set rfds;
    struct timeval tv;

    for(;;)
    {
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        tv.tv_sec = 0;
        tv.tv_usec = 20000;
        if(select(fd + 1, &rfds, NULL, NULL, &tv) <= 0)
        {
            break;
        }
        n = read(fd, buf, sizeof(buf) - 1);
        if(n <= 0)
        {
            break;
        }
        buf[n] = '\0';
        scan_urcs(buf);
    }
}

/* Does the buffer hold a final result code on a line of its own? */
static int at_response_final(const char *buf)
{
    static const char *finals[] = {
        "\nOK\r", "\nOK\n", "\nERROR\r", "\nERROR\n", "\n+CME ERROR:",
        "\n+CMS ERROR:", "\nNO CARRIER", "\nCOMMAND NOT SUPPORT", NULL
    };
    const char *p;
    int i;

    for(i=0;finals[i]!=NULL;i++)
    {
        p = strstr(buf, finals[i]);
        if(p!=NULL)
        {
            /* +CME/+CMS ERROR need the rest of their line. */
            if(finals[i][1]=='+')
            {
                if(strchr(p + 1, '\n')==NULL)
                {
                    continue;
                }
            }
            return 1;
        }
    }
    /* A reply that starts with OK (no leading CRLF once echo is off). */
    if(strncmp(buf, "OK\r", 3)==0 || strncmp(buf, "ERROR\r", 6)==0)
    {
        return 1;
    }
    return 0;
}

/* Send one AT command and collect its reply. Returns 1 for OK, 0 for an
 * error reply, -1 for a timeout or I/O failure. The reply (with echo and
 * URCs, if any) is left in resp. The shared-port lock is held for the whole
 * transaction. */
static int at_cmd(int fd, const char *cmd, char *resp, size_t respsz,
    int timeout_ms)
{
    char line[512];
    size_t used = 0;
    ssize_t n;
    fd_set rfds;
    struct timeval tv;
    struct timespec t0, t1;
    long elapsed;
    int ret = -1;

    resp[0] = '\0';

    at_lock();
    serial_drain(fd);

    snprintf(line, sizeof(line), "%s\r", cmd);
    n = write(fd, line, strlen(line));
    if(n!=(ssize_t)strlen(line))
    {
        at_unlock();
        return -1;
    }

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for(;;)
    {
        clock_gettime(CLOCK_MONOTONIC, &t1);
        elapsed = (t1.tv_sec - t0.tv_sec) * 1000 +
            (t1.tv_nsec - t0.tv_nsec) / 1000000;
        if(elapsed >= timeout_ms)
        {
            break;
        }
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        tv.tv_sec = (timeout_ms - elapsed) / 1000;
        tv.tv_usec = ((timeout_ms - elapsed) % 1000) * 1000;
        if(select(fd + 1, &rfds, NULL, NULL, &tv) <= 0)
        {
            continue;
        }
        n = read(fd, resp + used, respsz - used - 1);
        if(n < 0)
        {
            if(errno==EAGAIN || errno==EINTR)
            {
                continue;
            }
            break;
        }
        if(n==0)
        {
            continue;
        }
        used += (size_t)n;
        resp[used] = '\0';
        if(at_response_final(resp))
        {
            ret = (strstr(resp, "\nOK")!=NULL ||
                strncmp(resp, "OK\r", 3)==0) ? 1 : 0;
            /* An OK inside the echo would be odd, but an ERROR line is
             * definitive. */
            if(strstr(resp, "ERROR")!=NULL)
            {
                ret = 0;
            }
            break;
        }
        if(used + 1 >= respsz)
        {
            break;
        }
    }

    scan_urcs(resp);
    at_unlock();

    return ret;
}

/* Copy the payload of the first line starting with prefix (prefix stripped,
 * leading spaces skipped). */
static int get_line_after(const char *buf, const char *prefix, char *out,
    size_t outsz)
{
    const char *p = buf, *end;
    size_t plen = strlen(prefix), n;

    out[0] = '\0';
    while(p!=NULL && *p!='\0')
    {
        while(*p=='\r' || *p=='\n')
        {
            p++;
        }
        if(strncmp(p, prefix, plen)==0)
        {
            p += plen;
            while(*p==' ')
            {
                p++;
            }
            end = p;
            while(*end!='\0' && *end!='\r' && *end!='\n')
            {
                end++;
            }
            n = (size_t)(end - p);
            if(n >= outsz)
            {
                n = outsz - 1;
            }
            memcpy(out, p, n);
            out[n] = '\0';
            return 0;
        }
        p = strchr(p, '\n');
    }
    return -1;
}

/* Field idx (0-based) of a comma separated line; quotes are stripped. */
static int field_get(const char *line, int idx, char *out, size_t outsz)
{
    int cur = 0, inq = 0;
    size_t n = 0;
    const char *p;

    out[0] = '\0';
    for(p=line;*p!='\0';p++)
    {
        if(*p=='"')
        {
            inq = !inq;
            continue;
        }
        if(*p==',' && !inq)
        {
            if(cur==idx)
            {
                break;
            }
            cur++;
            continue;
        }
        if(cur==idx && n + 1 < outsz)
        {
            out[n++] = *p;
        }
    }
    out[n] = '\0';
    while(n > 0 && out[n-1]==' ')
    {
        out[--n] = '\0';
    }
    return cur==idx ? 0 : -1;
}

static long field_get_int(const char *line, int idx, long def)
{
    char buf[64];
    char *endp;
    long v;

    if(field_get(line, idx, buf, sizeof(buf))!=0 || buf[0]=='\0')
    {
        return def;
    }
    v = strtol(buf, &endp, 10);
    if(endp==buf)
    {
        return def;
    }
    return v;
}

/* Probe each candidate port with a bare "AT". */
static int find_at_port(char *at_port, char cand[][64], int cand_count)
{
    char resp[512];
    int i, fd, k;

    if(at_port[0]!='\0')
    {
        fd = serial_open(at_port);
        if(fd >= 0)
        {
            for(k=0;k<3;k++)
            {
                if(at_cmd(fd, "AT", resp, sizeof(resp), 2000)==1)
                {
                    return fd;
                }
            }
            close(fd);
        }
    }
    for(i=0;i<cand_count;i++)
    {
        fd = serial_open(cand[i]);
        if(fd < 0)
        {
            continue;
        }
        if(at_cmd(fd, "AT", resp, sizeof(resp), 1500)==1)
        {
            snprintf(at_port, 64, "%.60s", cand[i]);
            return fd;
        }
        close(fd);
    }
    return -1;
}

/* ------------------------------------------------------------------------ */
/* SIM / registration / signal reporting                                    */
/* ------------------------------------------------------------------------ */

/* pcat-manager SIM states (modem-manager.h PCatModemManagerSIMState). */
enum
{
    SIM_ABSENT = 0,
    SIM_NOT_READY = 1,
    SIM_READY = 2,
    SIM_PIN = 3,
    SIM_PUK = 4,
    SIM_NET_PERSO = 5,
    SIM_BAD = 6
};

static int g_sim_state = -1;

static int query_sim_state(int fd)
{
    char resp[AT_RESP_MAX];
    int r, st;

    r = at_cmd(fd, "AT+CPIN?", resp, sizeof(resp), 5000);
    if(r==1 && strstr(resp, "READY")!=NULL)
    {
        st = SIM_READY;
    }
    else if(strstr(resp, "SIM PIN")!=NULL || strstr(resp, "SIM_PIN")!=NULL)
    {
        st = SIM_PIN;
    }
    else if(strstr(resp, "SIM PUK")!=NULL || strstr(resp, "SIM_PUK")!=NULL)
    {
        st = SIM_PUK;
    }
    else if(strstr(resp, "PH-NET")!=NULL)
    {
        st = SIM_NET_PERSO;
    }
    else if(strstr(resp, "not inserted")!=NULL ||
        strstr(resp, "CME ERROR: 10\r")!=NULL ||
        strstr(resp, "CME ERROR: 10\n")!=NULL)
    {
        st = SIM_ABSENT;
    }
    else if(strstr(resp, "busy")!=NULL || strstr(resp, "CME ERROR: 14")!=NULL
        || r < 0)
    {
        st = SIM_NOT_READY;
    }
    else if(strstr(resp, "failure")!=NULL ||
        strstr(resp, "CME ERROR: 13")!=NULL ||
        strstr(resp, "wrong")!=NULL)
    {
        st = SIM_BAD;
    }
    else
    {
        st = SIM_NOT_READY;
    }

    if(st!=g_sim_state)
    {
        logmsg("SIM state %d (%s)", st, st==SIM_READY ? "ready" :
            st==SIM_PIN ? "PIN required" : st==SIM_PUK ? "PUK required" :
            st==SIM_ABSENT ? "absent" : "not ready");
        g_sim_state = st;
    }
    status_print("CMD=SIMSTATUS,STATE=%d", st);

    return st;
}

static int ucs2hex_to_utf8(const char *hex, char *out, size_t outsz)
{
    size_t len = strlen(hex), i, n = 0;
    unsigned int cp;
    char tmp[5];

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
        memcpy(tmp, hex + i, 4);
        tmp[4] = '\0';
        cp = (unsigned int)strtoul(tmp, NULL, 16);
        if(cp < 0x80)
        {
            if(n + 1 >= outsz) break;
            out[n++] = (char)cp;
        }
        else if(cp < 0x800)
        {
            if(n + 2 >= outsz) break;
            out[n++] = (char)(0xC0 | (cp >> 6));
            out[n++] = (char)(0x80 | (cp & 0x3F));
        }
        else
        {
            if(n + 3 >= outsz) break;
            out[n++] = (char)(0xE0 | (cp >> 12));
            out[n++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[n++] = (char)(0x80 | (cp & 0x3F));
        }
    }
    out[n] = '\0';
    return 0;
}

/* Registration state of the best RAT: 1 home, 5 roaming, other = not
 * registered (2 searching, 3 denied, 0 idle). */
static int query_registration(int fd)
{
    static const char *cmds[] = {"AT+C5GREG?", "AT+CEREG?", "AT+CGREG?",
        NULL};
    static const char *pfx[] = {"+C5GREG:", "+CEREG:", "+CGREG:", NULL};
    char resp[AT_RESP_MAX], line[256];
    int i, st, best = 0;

    for(i=0;cmds[i]!=NULL;i++)
    {
        if(at_cmd(fd, cmds[i], resp, sizeof(resp), 5000)!=1 ||
            get_line_after(resp, pfx[i], line, sizeof(line))!=0)
        {
            continue;
        }
        st = (int)field_get_int(line, 1, 0);
        if(st==1 || st==5)
        {
            return st;
        }
        if(best==0)
        {
            best = st;
        }
    }
    return best;
}

/* Operator: AT^EONS=1 gives PLMN and the (UCS-2) network name without
 * touching the port-global AT+COPS format the web UI also relies on. */
static void report_operator(int fd, int reg_state)
{
    char resp[AT_RESP_MAX], line[512];
    char plmn[32] = "", raw[256] = "", name[256] = "";

    if(at_cmd(fd, "AT^EONS=1", resp, sizeof(resp), 5000)==1 &&
        get_line_after(resp, "^EONS:", line, sizeof(line))==0)
    {
        field_get(line, 1, plmn, sizeof(plmn));
        field_get(line, 2, raw, sizeof(raw));
        if(raw[0]=='\0')
        {
            field_get(line, 3, raw, sizeof(raw));
        }
        if(ucs2hex_to_utf8(raw, name, sizeof(name))!=0)
        {
            snprintf(name, sizeof(name), "%s", raw);
        }
    }

    if(name[0]=='\0' &&
        at_cmd(fd, "AT+COPS?", resp, sizeof(resp), 5000)==1 &&
        get_line_after(resp, "+COPS:", line, sizeof(line))==0)
    {
        /* +COPS: <mode>,<format>,"<oper>",<act> in whatever format is set */
        field_get(line, 2, raw, sizeof(raw));
        if(field_get_int(line, 1, 0)==2)
        {
            if(plmn[0]=='\0')
            {
                snprintf(plmn, sizeof(plmn), "%.30s", raw);
            }
        }
        else if(ucs2hex_to_utf8(raw, name, sizeof(name))!=0)
        {
            snprintf(name, sizeof(name), "%s", raw);
        }
    }

    status_sanitize(name);
    status_sanitize(plmn);

    status_print("CMD=REGSTATUS,STATE=%d,OPER=%s,PLMN=%s,ROAMING=%s",
        reg_state, name, plmn, reg_state==5 ? "YES" : "NO");
    if(plmn[0]!='\0' || name[0]!='\0')
    {
        status_print("CMD=ISPINFO,ALPHABET=0,FNN=%s,RPLMN=%s", name, plmn);
    }
}

/* Signal: AT^MONSC gives the serving cell's RAT and dBm values directly,
 *   ^MONSC: NR,<mcc>,<mnc>,<arfcn>,<scs>,<cellid>,<pci>,<tac>,<rsrp>,<rsrq>,<sinr>
 *   ^MONSC: LTE,<mcc>,<mnc>,<earfcn>,<cellid>,<pci>,<tac>,<rsrp>,<rsrq>,<rssi>
 *   ^MONSC: WCDMA,<mcc>,<mnc>,<uarfcn>,<psc>,<cellid>,<lac>,<rscp>,<rxlev>,<ecn0>,...
 * NR here means SA. On LTE an active EN-DC NR leg (NSA) shows in AT^LENDC
 * (5th field, NR PSCell present) and is reported as NR5G-NSA so that
 * pcat-manager counts it as 5G. */
static void report_signal(int fd)
{
    char resp[AT_RESP_MAX], line[512], rat[16];
    long rsrp, rsrq, rssi, rscp;
    int endc = 0;

    if(at_cmd(fd, "AT^MONSC", resp, sizeof(resp), 5000)!=1 ||
        get_line_after(resp, "^MONSC:", line, sizeof(line))!=0)
    {
        return;
    }
    field_get(line, 0, rat, sizeof(rat));

    if(strcmp(rat, "NR")==0)
    {
        rsrp = field_get_int(line, 8, -255);
        rsrq = field_get_int(line, 9, -255);
        if(rsrp <= -255 && rsrq <= -255)
        {
            return;
        }
        status_print("CMD=SIGNALINFO,MODE=NR5G-SA,RSRQ=%ld,RSRP=%ld", rsrq,
            rsrp);
    }
    else if(strcmp(rat, "LTE")==0)
    {
        rsrp = field_get_int(line, 7, -255);
        rsrq = field_get_int(line, 8, -255);
        rssi = field_get_int(line, 9, -255);

        if(at_cmd(fd, "AT^LENDC?", resp, sizeof(resp), 3000)==1 &&
            get_line_after(resp, "^LENDC:", line, sizeof(line))==0 &&
            field_get_int(line, 4, 0)==1)
        {
            endc = 1;
        }
        if(endc)
        {
            if(rsrp <= -255 && rsrq <= -255)
            {
                return;
            }
            status_print(
                "CMD=SIGNALINFO,MODE=NR5G-NSA,RSSI=%ld,RSRQ=%ld,RSRP=%ld",
                rssi, rsrq, rsrp);
        }
        else
        {
            status_print("CMD=SIGNALINFO,MODE=LTE,RSSI=%ld,RSRQ=%ld,RSRP=%ld",
                rssi, rsrq, rsrp);
        }
    }
    else if(strcmp(rat, "WCDMA")==0 || strcmp(rat, "TD-SCDMA")==0)
    {
        rscp = field_get_int(line, 7, -255);
        status_print("CMD=SIGNALINFO,MODE=WCDMA,RSCP=%ld", rscp);
    }
    else if(strcmp(rat, "GSM")==0)
    {
        rssi = field_get_int(line, 7, -255);
        status_print("CMD=SIGNALINFO,MODE=GSM,RSSI=%ld", rssi);
    }
}

/* ------------------------------------------------------------------------ */
/* data context / auto dial                                                 */
/* ------------------------------------------------------------------------ */

static const char *pdp_type(void)
{
    if(g_want_ipv4 && g_want_ipv6)
    {
        return "IPV4V6";
    }
    return g_want_ipv6 ? "IPV6" : "IP";
}

/* Put the APN/login into context 1 and into the firmware auto-dial record.
 * Writes only what differs, so a restart of this helper does not drop a
 * working bearer. Returns 1 when something changed (bearer must be
 * re-established), 0 when all was already in place. */
static int ensure_autodial(int fd)
{
    char resp[AT_RESP_MAX], line[512], cmd[512];
    char cur_type[16], cur_apn[128], cur_user[128], cur_pw[128];
    long cur_en, cur_cid, cur_auth;
    int changed = 0;

    /* ^SETAUTODIAL:<enable>,<cid>,"<type>","<apn>","<user>","<pw>",<auth> */
    if(at_cmd(fd, "AT^SETAUTODIAL?", resp, sizeof(resp), 5000)==1 &&
        get_line_after(resp, "^SETAUTODIAL:", line, sizeof(line))==0)
    {
        cur_en = field_get_int(line, 0, -1);
        cur_cid = field_get_int(line, 1, -1);
        field_get(line, 2, cur_type, sizeof(cur_type));
        field_get(line, 3, cur_apn, sizeof(cur_apn));
        field_get(line, 4, cur_user, sizeof(cur_user));
        field_get(line, 5, cur_pw, sizeof(cur_pw));
        cur_auth = field_get_int(line, 6, 0);

        if(cur_en==1 && cur_cid==MT5700_PDP_CID &&
            strcasecmp(cur_type, pdp_type())==0 &&
            strcmp(cur_apn, g_apn)==0 && strcmp(cur_user, g_user)==0 &&
            strcmp(cur_pw, g_password)==0 && cur_auth==g_auth)
        {
            return 0;
        }
        logmsg("auto-dial was enable=%ld cid=%ld type=%s apn='%s' auth=%ld, "
            "setting apn='%s' type=%s auth=%d", cur_en, cur_cid, cur_type,
            cur_apn, cur_auth, g_apn, pdp_type(), g_auth);
    }

    snprintf(cmd, sizeof(cmd), "AT+CGDCONT=%d,\"%s\",\"%s\"", MT5700_PDP_CID,
        pdp_type(), g_apn);
    if(at_cmd(fd, cmd, resp, sizeof(resp), 5000)!=1)
    {
        logmsg("%s failed", cmd);
    }

    snprintf(cmd, sizeof(cmd),
        "AT^SETAUTODIAL=1,%d,\"%s\",\"%s\",\"%s\",\"%s\",%d", MT5700_PDP_CID,
        pdp_type(), g_apn, g_user, g_password, g_auth);
    if(at_cmd(fd, cmd, resp, sizeof(resp), 5000)!=1)
    {
        logmsg("AT^SETAUTODIAL failed");
    }
    changed = 1;

    return changed;
}

/* Bearer state from AT^NDISSTATQRY?:
 *   ^NDISSTATQRY: <v4 stat>,<err>,<wx>,"IPV4",<v6 stat>,<err>,<wx>,"IPV6"
 * Returns a bitmask: 1 = IPv4 up, 2 = IPv6 up; -1 when the query failed. */
static int ndis_state(int fd)
{
    char resp[AT_RESP_MAX], line[256];
    int mask = 0;

    if(at_cmd(fd, "AT^NDISSTATQRY?", resp, sizeof(resp), 5000)!=1 ||
        get_line_after(resp, "^NDISSTATQRY:", line, sizeof(line))!=0)
    {
        return -1;
    }
    if(field_get_int(line, 0, 0)==1)
    {
        mask |= 1;
    }
    if(field_get_int(line, 4, 0)==1)
    {
        mask |= 2;
    }
    return mask;
}

static int bearer_up(int mask)
{
    if(mask < 0)
    {
        return 0;
    }
    if(g_want_ipv4)
    {
        return (mask & 1)!=0;
    }
    return (mask & 2)!=0;
}

/* IPv4 address of the bearer (AT+CGPADDR), "" if none. */
static void bearer_ipv4(int fd, char *out, size_t outsz)
{
    char resp[AT_RESP_MAX], line[256], cmd[32];

    out[0] = '\0';
    snprintf(cmd, sizeof(cmd), "AT+CGPADDR=%d", MT5700_PDP_CID);
    if(at_cmd(fd, cmd, resp, sizeof(resp), 5000)!=1 ||
        get_line_after(resp, "+CGPADDR:", line, sizeof(line))!=0)
    {
        return;
    }
    field_get(line, 1, out, outsz);
    if(strchr(out, '.')==NULL || strlen(out) > 15)
    {
        /* first field after cid is IPv6 on a v6-only context */
        out[0] = '\0';
    }
}

static void ndis_kick(int fd)
{
    char resp[AT_RESP_MAX], cmd[64];

    logmsg("bearer down, dialing (AT^NDISDUP=%d,1)", MT5700_PDP_CID);
    snprintf(cmd, sizeof(cmd), "AT^NDISDUP=%d,1", MT5700_PDP_CID);
    at_cmd(fd, cmd, resp, sizeof(resp), 30000);
}

static void ndis_redial(int fd)
{
    char resp[AT_RESP_MAX], cmd[64];

    logmsg("re-establishing the bearer for the new APN settings");
    snprintf(cmd, sizeof(cmd), "AT^NDISDUP=%d,0", MT5700_PDP_CID);
    at_cmd(fd, cmd, resp, sizeof(resp), 15000);
    sleep(2);
    ndis_kick(fd);
}

static void radio_cycle(int fd)
{
    char resp[AT_RESP_MAX];

    logmsg("bearer will not come up, cycling the radio (AT+CFUN=0/1)");
    at_cmd(fd, "AT+CFUN=0", resp, sizeof(resp), 20000);
    sleep(1);
    at_cmd(fd, "AT+CFUN=1", resp, sizeof(resp), 20000);
}

/* ------------------------------------------------------------------------ */
/* host network configuration                                               */
/* ------------------------------------------------------------------------ */

static void configure_firewall_openwrt(const char *netname)
{
    char buf[2048], zone_base[256], networks[1024];
    char *dot1, *dot2, *saveptr, *tok;

    if(run_cmd_read(buf, sizeof(buf),
        "uci show firewall | grep \"name='wan'\"")!=0 || buf[0]=='\0')
    {
        return;
    }
    /* firewall.@zone[1].name='wan' */
    dot1 = strchr(buf, '.');
    dot2 = dot1!=NULL ? strchr(dot1 + 1, '.') : NULL;
    if(dot1==NULL || dot2==NULL)
    {
        return;
    }
    snprintf(zone_base, sizeof(zone_base), "%.*s", (int)(dot2 - buf), buf);

    run_cmd_read(networks, sizeof(networks), "uci -q get %s.network",
        zone_base);
    for(tok=strtok_r(networks, " ", &saveptr);tok!=NULL;
        tok=strtok_r(NULL, " ", &saveptr))
    {
        if(strcmp(tok, netname)==0)
        {
            return;
        }
    }
    run_cmd("uci add_list %s.network=%s", zone_base, netname);
    run_cmd("uci commit firewall");
    run_cmd("/etc/init.d/firewall reload >/dev/null 2>&1");
}

/* Set an option only when it differs; returns 1 if it changed. */
static int uci_ensure(const char *opt, const char *value)
{
    char cur[256];

    run_cmd_read(cur, sizeof(cur), "uci -q get network.%s", opt);
    if(strcmp(cur, value)==0)
    {
        return 0;
    }
    run_cmd("uci set network.%s='%s'", opt, value);
    return 1;
}

static int uci_ensure_absent(const char *opt)
{
    if(run_cmd("uci -q get network.%s >/dev/null", opt)!=0)
    {
        return 0;
    }
    run_cmd("uci -q delete network.%s", opt);
    return 1;
}

/* The NCM function serves DHCP (and RA/DHCPv6), so the interface is plain
 * proto=dhcp. Rewritten from whatever the previous modem's helper left (the
 * FM350 dialer leaves a static address here). The metric is owned by
 * pcat-manager-web's WAN manager: kept when set, seeded high otherwise. */
static void configure_network(const char *iface)
{
    char metric[32] = "", opt[128];
    int changed = 0;
    const char *n = MT5700_OPENWRT_IFACE;

    if(!g_os_is_openwrt)
    {
        run_cmd("ip link set dev %s up", iface);
        run_cmd("udhcpc -q -n -i %s >/dev/null 2>&1 || "
            "dhclient -1 %s >/dev/null 2>&1", iface, iface);
        g_link_configured = 1;
        status_print("CMD=LINKSTATUS,STATE=1");
        return;
    }

    if(g_want_ipv4)
    {
        changed |= uci_ensure(n, "interface");
        snprintf(opt, sizeof(opt), "%s.proto", n);
        changed |= uci_ensure(opt, "dhcp");
        snprintf(opt, sizeof(opt), "%s.device", n);
        changed |= uci_ensure(opt, iface);
        snprintf(opt, sizeof(opt), "%s.auto", n);
        changed |= uci_ensure(opt, "1");
        static const char *stale[] = {"ifname", "ipaddr", "netmask",
            "gateway", "dns", "peerdns", "mtu", NULL};
        for(int i=0;stale[i]!=NULL;i++)
        {
            snprintf(opt, sizeof(opt), "%s.%s", n, stale[i]);
            changed |= uci_ensure_absent(opt);
        }
        run_cmd_read(metric, sizeof(metric), "uci -q get network.%s.metric",
            n);
        if(metric[0]=='\0')
        {
            snprintf(opt, sizeof(opt), "%s.metric", n);
            uci_ensure(opt, "50");
            snprintf(metric, sizeof(metric), "50");
            changed = 1;
        }
    }
    else
    {
        snprintf(opt, sizeof(opt), "%s.auto", n);
        changed |= uci_ensure(opt, "0");
    }

    snprintf(opt, sizeof(opt), "%s_6", n);
    if(g_want_ipv6)
    {
        changed |= uci_ensure(opt, "interface");
        snprintf(opt, sizeof(opt), "%s_6.proto", n);
        changed |= uci_ensure(opt, "dhcpv6");
        snprintf(opt, sizeof(opt), "%s_6.device", n);
        changed |= uci_ensure(opt, iface);
        snprintf(opt, sizeof(opt), "%s_6.reqaddress", n);
        changed |= uci_ensure(opt, "try");
        snprintf(opt, sizeof(opt), "%s_6.reqprefix", n);
        changed |= uci_ensure(opt, "no");
        snprintf(opt, sizeof(opt), "%s_6.auto", n);
        changed |= uci_ensure(opt, "1");
        snprintf(opt, sizeof(opt), "%s_6.peerdns", n);
        changed |= uci_ensure_absent(opt);
        if(metric[0]=='\0')
        {
            run_cmd_read(metric, sizeof(metric),
                "uci -q get network.%s_6.metric", n);
        }
        if(metric[0]=='\0')
        {
            snprintf(metric, sizeof(metric), "51");
            snprintf(opt, sizeof(opt), "%s_6.metric", n);
            changed |= uci_ensure(opt, metric);
        }
    }
    else if(run_cmd("uci -q get network.%s >/dev/null", opt)==0)
    {
        snprintf(opt, sizeof(opt), "%s_6.auto", n);
        changed |= uci_ensure(opt, "0");
        run_cmd("ifdown %s_6 >/dev/null 2>&1", n);
    }

    if(changed)
    {
        logmsg("network.%s reconfigured for DHCP on %s", n, iface);
        run_cmd("uci commit network");
        run_cmd("/etc/init.d/network reload >/dev/null 2>&1");
    }

    /* (Re)start DHCP so the lease matches the current bearer. */
    if(g_want_ipv4)
    {
        run_cmd("ifup %s >/dev/null 2>&1", n);
    }
    if(g_want_ipv6)
    {
        run_cmd("ifup %s_6 >/dev/null 2>&1", n);
    }

    configure_firewall_openwrt(n);
    if(g_want_ipv6)
    {
        snprintf(opt, sizeof(opt), "%s_6", n);
        configure_firewall_openwrt(opt);
    }

    g_link_configured = 1;
    status_print("CMD=LINKSTATUS,STATE=1");
}

static void link_down(void)
{
    if(!g_link_configured)
    {
        return;
    }
    g_link_configured = 0;
    g_link_ipv4[0] = '\0';
    status_print("CMD=LINKSTATUS,STATE=0");
}

/* ------------------------------------------------------------------------ */
/* main loop                                                                */
/* ------------------------------------------------------------------------ */

static void sleep_interruptible(int seconds)
{
    int i;

    for(i=0;i<seconds && !g_stop;i++)
    {
        sleep(1);
    }
}

static int wait_sim_ready(int fd)
{
    int st;

    for(;;)
    {
        if(g_stop)
        {
            return -1;
        }
        if(!modem_present())
        {
            return -2;
        }
        st = query_sim_state(fd);
        if(st==SIM_READY)
        {
            return 0;
        }
        sleep_interruptible(SIM_WAIT_POLL);
    }
}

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
    if(strcasecmp(s, "chap")==0 || strcasecmp(s, "mschapv2")==0)
    {
        return 2;
    }
    if(strcasecmp(s, "both")==0 || strcasecmp(s, "auto")==0 ||
        strcasecmp(s, "pap/chap")==0 || strcasecmp(s, "pap-chap")==0)
    {
        return 3;
    }
    return 0;
}

int main(int argc, char *argv[])
{
    char at_port[64], cand[8][64], resp[AT_RESP_MAX], ip[64];
    static char apn_buf[128], user_buf[128], pw_buf[128];
    int cand_count = 0, fd = -1, i, mask, poll = 0, down_polls = 0;
    int kicks = 0, ip_family_flag = 0, reg;
    struct sigaction sa;

    for(i=1;i<argc;i++)
    {
        if(strcmp(argv[i], "-4")==0)
        {
            ip_family_flag |= 1;
        }
        else if(strcmp(argv[i], "-6")==0)
        {
            ip_family_flag |= 2;
        }
        else if(strcmp(argv[i], "-s")==0 && i + 1 < argc)
        {
            shell_sanitize(argv[++i], apn_buf, sizeof(apn_buf));
            g_apn = apn_buf;
            if(i + 3 < argc && argv[i+1][0]!='-')
            {
                shell_sanitize(argv[++i], user_buf, sizeof(user_buf));
                shell_sanitize(argv[++i], pw_buf, sizeof(pw_buf));
                g_user = user_buf;
                g_password = pw_buf;
                g_auth = parse_auth_type(argv[++i]);
            }
        }
    }
    if(ip_family_flag!=0)
    {
        g_want_ipv4 = (ip_family_flag & 1)!=0;
        g_want_ipv6 = (ip_family_flag & 2)!=0;
    }

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    g_os_is_openwrt = access("/etc/openwrt_release", R_OK)==0;

    if(find_mt5700_sysfs(g_sysfs, sizeof(g_sysfs))!=0)
    {
        logmsg("no MT5700 modem (USB vendor %04x) found", MT5700_ID_VENDOR);
        return 1;
    }

    /* The serial and network functions bind a moment after the USB device
     * itself appears. */
    for(i=0;i<15;i++)
    {
        find_iface_and_ports(g_sysfs, g_iface, sizeof(g_iface), at_port,
            sizeof(at_port), cand, &cand_count, 8);
        if(g_iface[0]!='\0' && (at_port[0]!='\0' || cand_count > 0))
        {
            break;
        }
        sleep(2);
    }
    if(g_iface[0]=='\0' || (at_port[0]=='\0' && cand_count==0))
    {
        logmsg("modem at %s has no network interface or serial ports yet",
            g_sysfs);
        return 2;
    }

    for(i=0;i<20 && fd < 0;i++)
    {
        fd = find_at_port(at_port, cand, cand_count);
        if(fd < 0)
        {
            sleep(3);
        }
    }
    if(fd < 0)
    {
        logmsg("no serial port of the modem answers AT");
        return 3;
    }
    logmsg("modem %s, AT port %s, network interface %s, %s%s%s", g_sysfs,
        at_port, g_iface, g_want_ipv4 ? "IPv4" : "",
        g_want_ipv4 && g_want_ipv6 ? "+" : "", g_want_ipv6 ? "IPv6" : "");

    /* Periodic status URCs (^HCSQ, ^RSSI, ^CERSSI, ^ANLEVEL, ^SRVST, ...)
     * are on by default and arrive every few seconds. On a port shared with
     * pcat-manager-web they land in the middle of the other side's replies;
     * both sides poll what they need, so switch them off. RING and SMS
     * indications are not controlled by ^CURC. */
    at_cmd(fd, "AT^CURC=0", resp, sizeof(resp), 3000);

    /* Radio on (rfkill brings the module up with its previous CFUN). */
    if(at_cmd(fd, "AT+CFUN?", resp, sizeof(resp), 5000)==1 &&
        strstr(resp, "+CFUN: 1")==NULL)
    {
        logmsg("radio is off, turning it on");
        at_cmd(fd, "AT+CFUN=1", resp, sizeof(resp), 20000);
    }

    if(wait_sim_ready(fd)!=0)
    {
        close(fd);
        return g_stop ? 0 : 1;
    }

    if(ensure_autodial(fd))
    {
        if(bearer_up(ndis_state(fd)))
        {
            ndis_redial(fd);
        }
        else
        {
            ndis_kick(fd);
        }
    }

    while(!g_stop)
    {
        if(!modem_present())
        {
            logmsg("modem went away");
            link_down();
            close(fd);
            return 1;
        }

        mask = ndis_state(fd);
        g_ndis_event = 0;

        if(bearer_up(mask))
        {
            down_polls = 0;
            kicks = 0;
            bearer_ipv4(fd, ip, sizeof(ip));
            if(!g_link_configured ||
                (g_want_ipv4 && ip[0]!='\0' && strcmp(ip, g_link_ipv4)!=0))
            {
                logmsg("bearer up, address %s", ip[0]!='\0' ? ip : "(v6)");
                configure_network(g_iface);
                snprintf(g_link_ipv4, sizeof(g_link_ipv4), "%s", ip);
            }
        }
        else if(mask >= 0)
        {
            link_down();
            down_polls++;
            if(down_polls >= WATCH_DOWN_KICK_POLLS)
            {
                down_polls = 0;
                if(query_sim_state(fd)!=SIM_READY)
                {
                    if(wait_sim_ready(fd)!=0)
                    {
                        break;
                    }
                }
                reg = query_registration(fd);
                if(reg==1 || reg==5)
                {
                    kicks++;
                    if(kicks > WATCH_DOWN_KICK_MAX)
                    {
                        kicks = 0;
                        radio_cycle(fd);
                    }
                    else
                    {
                        ndis_kick(fd);
                    }
                }
            }
        }

        if(poll % WATCH_STATUS_EVERY==0)
        {
            query_sim_state(fd);
            reg = query_registration(fd);
            report_operator(fd, reg);
            report_signal(fd);
        }
        poll++;

        /* A ^NDISSTAT URC seen during the commands above means the bearer
         * just changed: check again right away instead of in 10 s. */
        if(g_ndis_event)
        {
            g_ndis_event = 0;
            sleep_interruptible(2);
            continue;
        }
        sleep_interruptible(WATCH_POLL_INTERVAL);
    }

    close(fd);
    return 0;
}
