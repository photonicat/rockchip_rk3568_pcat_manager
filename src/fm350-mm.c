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

#define FM350_ID_VENDOR 0x0E8D
#define FM350_ID_PRODUCT 0x7127
#define FM350_OPENWRT_IFACE "wwan_fm350"

#define USB_SYSFS_ROOT "/sys/bus/usb/devices"

#define AT_RESP_MAX 8192
#define MAX_SERIAL_PORTS 8

#define WATCH_POLL_INTERVAL 10      /* seconds between CGPADDR polls */
#define WATCH_SIGNAL_EVERY 3        /* signal info every N polls */
#define WATCH_MAX_MISSES 12         /* polls without IPv4 before re-dial */

#define MAX_ATTEMPTS 10
#define ATTEMPT_RETRY_DELAY 10      /* seconds between full retries */
#define ATTEMPT_RESET_UPTIME 600    /* stable secs before attempt reset */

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

/* Activate a PDP context. Returns the active context index, or -1. */
static int at_dial(int fd, int pdp_index, const char *apn)
{
    char resp[AT_RESP_MAX];
    int eps_state;
    int attempt;
    const char *pdp_types[] = {"IP", "IPV4V6", "IPV6"};
    size_t i;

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

    if(at_cmd(fd, "AT+ERAT?", resp, sizeof(resp), 5000)==1 &&
       get_line_after(resp, "+ERAT: ", line, sizeof(line))==0)
    {
        signal_type = (int)field_get_int(line, 0, 0);
    }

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
    else if(signal_type <= 14)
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

/* Watch the connection. Returns only on confirmed bearer loss so the
 * caller can re-dial. */
static void watch_loop(int fd, const char *iface, int pdp_index)
{
    int misses = 0;
    unsigned int cycle = 0;

    g_current_ip[0] = '\0';

    for(;;)
    {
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

    active_pdp = at_dial(fd, 1, apn);
    if(active_pdp < 0)
    {
        close(fd);

        return 6;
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
