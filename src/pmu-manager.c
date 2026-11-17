#include <unistd.h>
#include <stdio.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/file.h>
#include <fcntl.h>

#include "pmu-manager.h"
#include "modem-manager.h"
#include "common.h"

#define PCAT_PMU_MANAGER_PM_DEV "/dev/pcat-pm-ctl"
#define PCAT_PMU_MANAGER_BATTERY_SYSFS_PATH "/sys/class/power_supply/battery"
#define PCAT_PMU_MANAGER_CHARGER_SYSFS_PATH "/sys/class/power_supply/charger"
#define PCAT_PMU_MANAGER_STATEFS_BATTERY_PATH "/run/state/namespaces/Battery"
#define PCAT_PMU_MANAGER_COMMAND_TIMEOUT 1000000L
#define PCAT_PMU_MANAGER_COMMAND_QUEUE_MAX 128

/* How long after a charge-threshold set an answer from the MCU that still
 * carries another value is taken to be the answer to a read that was queued
 * before the set, and not allowed to overwrite the value just set. */
#define PCAT_PMU_MANAGER_CHARGE_THRESHOLD_SETTLE_TIME 3000000L

typedef enum
{
    PCAT_PMU_MANAGER_COMMAND_HEARTBEAT = 0x1,
    PCAT_PMU_MANAGER_COMMAND_HEARTBEAT_ACK = 0x2,
    PCAT_PMU_MANAGER_COMMAND_PMU_HW_VERSION_GET = 0x3,
    PCAT_PMU_MANAGER_COMMAND_PMU_HW_VERSION_GET_ACK = 0x4,
    PCAT_PMU_MANAGER_COMMAND_PMU_FW_VERSION_GET = 0x5,
    PCAT_PMU_MANAGER_COMMAND_PMU_FW_VERSION_GET_ACK = 0x6,
    PCAT_PMU_MANAGER_COMMAND_STATUS_REPORT = 0x7,
    PCAT_PMU_MANAGER_COMMAND_STATUS_REPORT_ACK = 0x8,
    PCAT_PMU_MANAGER_COMMAND_DATE_TIME_SYNC = 0x9,
    PCAT_PMU_MANAGER_COMMAND_DATE_TIME_SYNC_ACK = 0xA,
    PCAT_PMU_MANAGER_COMMAND_SCHEDULE_STARTUP_TIME_SET = 0xB,
    PCAT_PMU_MANAGER_COMMAND_SCHEDULE_STARTUP_TIME_SET_ACK = 0xC,
    PCAT_PMU_MANAGER_COMMAND_PMU_REQUEST_SHUTDOWN = 0xD,
    PCAT_PMU_MANAGER_COMMAND_PMU_REQUEST_SHUTDOWN_ACK = 0xE,
    PCAT_PMU_MANAGER_COMMAND_HOST_REQUEST_SHUTDOWN = 0xF,
    PCAT_PMU_MANAGER_COMMAND_HOST_REQUEST_SHUTDOWN_ACK = 0x10,
    PCAT_PMU_MANAGER_COMMAND_PMU_REQUEST_FACTORY_RESET = 0x11,
    PCAT_PMU_MANAGER_COMMAND_PMU_REQUEST_FACTORY_RESET_ACK = 0x12,
    PCAT_PMU_MANAGER_COMMAND_WATCHDOG_TIMEOUT_SET = 0x13,
    PCAT_PMU_MANAGER_COMMAND_WATCHDOG_TIMEOUT_SET_ACK = 0x14,
    PCAT_PMU_MANAGER_COMMAND_CHARGER_ON_AUTO_START = 0x15,
    PCAT_PMU_MANAGER_COMMAND_CHARGER_ON_AUTO_START_ACK = 0x16,
    PCAT_PMU_MANAGER_COMMAND_VOLTAGE_THRESHOLD_SET = 0x17,
    PCAT_PMU_MANAGER_COMMAND_VOLTAGE_THRESHOLD_SET_ACK = 0x18,
    PCAT_PMU_MANAGER_COMMAND_NET_STATUS_LED_SETUP = 0x19,
    PCAT_PMU_MANAGER_COMMAND_NET_STATUS_LED_SETUP_ACK = 0x1A,
    PCAT_PMU_MANAGER_COMMAND_POWER_ON_EVENT_GET = 0x1B,
    PCAT_PMU_MANAGER_COMMAND_POWER_ON_EVENT_GET_ACK = 0x1C,
    PCAT_PMU_MANAGER_COMMAND_STATUS_LED_BEEPER_V2_SET = 0x9B,
    PCAT_PMU_MANAGER_COMMAND_STATUS_LED_BEEPER_V2_SET_ACK = 0x9C,
    PCAT_PMU_MANAGER_COMMAND_POWER_ON_MODE_V2_SET = 0xA1,
    PCAT_PMU_MANAGER_COMMAND_POWER_ON_MODE_V2_SET_ACK = 0xA2,
    PCAT_PMU_MANAGER_COMMAND_USER_BEEP_PLAY = 0xA3,
    PCAT_PMU_MANAGER_COMMAND_USER_BEEP_PLAY_ACK = 0xA4,
    PCAT_PMU_MANAGER_COMMAND_CHARGE_THRESHOLD_SET = 0xA5,
    PCAT_PMU_MANAGER_COMMAND_CHARGE_THRESHOLD_SET_ACK = 0xA6,
    PCAT_PMU_MANAGER_COMMAND_CHARGE_THRESHOLD_GET = 0xA7,
    PCAT_PMU_MANAGER_COMMAND_CHARGE_THRESHOLD_GET_ACK = 0xA8,

    /* Battery info: learned full capacity, cycle count, nominal capacity.
     * Requires MCU firmware >= RA2E1260715004. Older firmware simply does not
     * answer; the request is retried 3 times and then dropped, and the getters
     * keep returning 0 / "not supported". */
    PCAT_PMU_MANAGER_COMMAND_BATTERY_INFO_GET = 0xA9,
    PCAT_PMU_MANAGER_COMMAND_BATTERY_INFO_GET_ACK = 0xAA,

    /* SOC gauge diagnostic ring (MCU fw >= RA2E1260727000). Request payload is
     * a u32 LE from_seq; the reply carries a 12-byte header plus up to
     * PCAT_PMU_MANAGER_SOC_LOG_MAX_REC_PER_FRAME packed 16-byte records. As
     * with battery info, older firmware simply never answers: the request is
     * retried 3 times and dropped, soc_log_supported stays FALSE and the
     * getter reports unsupported. */
    PCAT_PMU_MANAGER_COMMAND_SOC_LOG_GET = 0xAD,
    PCAT_PMU_MANAGER_COMMAND_SOC_LOG_GET_ACK = 0xAE,

    /* MCU-owned LED/beeper daily schedule (MCU fw >= RA2E1260808000, see
     * io_schedule.c there). The MCU evaluates the windows against its own
     * RTC -- which this daemon must therefore keep set to UTC via
     * DATE_TIME_SYNC (0x9), or a "timed" channel stays force-on: the MCU
     * refuses to go dark on an unsynced clock. SET carries 10 bytes
     * (mode/start_h/start_m/end_h/end_m for LED then beeper); GET_ACK
     * answers 13 (the schedule plus current_led/current_beeper/flags).
     * Older firmware never answers either; the request is retried 3 times
     * and dropped, and io_schedule_supported stays FALSE. */
    PCAT_PMU_MANAGER_COMMAND_IO_SCHEDULE_SET = 0xAF,
    PCAT_PMU_MANAGER_COMMAND_IO_SCHEDULE_SET_ACK = 0xB0,
    PCAT_PMU_MANAGER_COMMAND_IO_SCHEDULE_GET = 0xB1,
    PCAT_PMU_MANAGER_COMMAND_IO_SCHEDULE_GET_ACK = 0xB2,
}PCatPMUManagerCommandType;

/* First MCU firmware whose RTC may be written with UTC: the same build that
 * added the schedule engine. Never sync time to anything older -- unknown
 * consumers of the RTC on legacy firmware were the reason the original
 * boot-time sync was removed in 2023, and the engine is what makes a UTC
 * base unambiguous. */
#define PCAT_PMU_MANAGER_IO_SCHEDULE_MIN_FW "RA2E1260808000"

/* Wire constants, mirroring the MCU side: GET_SOC_LOG_HDR_LENGTH and
 * SOC_LOG_MAX_REC_PER_FRAME in uart_protocol_analysis.h, SOC_LOG_REC_SIZE in
 * soc_log.h. rec_size is also echoed in the reply header and validated against
 * this, so a firmware that grows the record cannot be silently misparsed. */
#define PCAT_PMU_MANAGER_SOC_LOG_HDR_LENGTH 12
#define PCAT_PMU_MANAGER_SOC_LOG_REC_SIZE 16
#define PCAT_PMU_MANAGER_SOC_LOG_MAX_REC_PER_FRAME 4

/* How much stitched history to keep. At the 300s standby heartbeat this is
 * about a week of powered-down time, and the records are 24 bytes each here,
 * so the cap costs well under 64 KiB. */
#define PCAT_PMU_MANAGER_SOC_LOG_HISTORY_MAX 2048

/* A drain walks the ring 4 records at a time, so catching up from empty takes
 * 8 frames. This ceiling only exists so a firmware that reports a seq_next it
 * never reaches cannot make us request forever. */
#define PCAT_PMU_MANAGER_SOC_LOG_MAX_DRAIN_FRAMES 64

typedef struct _PCatPMUManagerCommandData
{
    GByteArray *buffer;
    gsize written_size;
    guint16 command;
    gboolean need_ack;
    guint retry_count;
    guint16 frame_num;
    gint64 timestamp;
    gboolean firstrun;
}PCatPMUManagerCommandData;

typedef struct _PCatPMUManagerData
{
    gboolean initialized;

    guint check_timeout_id;

    int dev_fd;
    GIOChannel *dev_channel;
    guint dev_read_source;
    guint dev_write_source;
    GByteArray *dev_read_buffer;
    gchar *board_hwmon_device_path;

    PCatPMUManagerCommandData *dev_write_current_command_data;
    GQueue *dev_write_command_queue;

    gboolean shutdown_request;
    gboolean shutdown_planned;

    guint last_battery_voltage;
    guint last_charger_voltage;
    gboolean last_on_battery_state;
    guint last_battery_percentage;

    gchar *pmu_fw_version;
    gchar *pmu_hw_version;
    gint64 charger_on_auto_start_last_timestamp;
    gint64 pmu_time_set_timestamp;

    /* LED/beeper schedule engine state (MCU fw >= RA2E1260808000).
     * io_schedule_supported latches on the first SET/GET answer -- legacy
     * firmware never answers, so it doubles as the capability probe.
     * io_schedule_data is the raw 13-byte GET_ACK snapshot. */
    gboolean io_schedule_supported;
    gboolean io_schedule_valid;
    guint8 io_schedule_data[PCAT_PMU_MANAGER_IO_SCHEDULE_GET_LEN];
    gint64 date_time_sync_timestamp;

    guint power_on_event;
    guint modem_power_usage;
    gint board_temp;

    guint battery_discharge_table_normal[11];
    guint battery_discharge_table_5g[11];
    guint battery_charge_table[11];

    gboolean status_led_v2_state;
    gboolean beeper_state;
    gboolean power_on_mode_v2_state;
    guint charge_threshold;
    /* Monotonic time of the last charge-threshold set that has not been
     * confirmed by a read yet; 0 when there is none. */
    gint64 charge_threshold_set_timestamp;

    /* Battery info (MCU fw >= RA2E1260715004). battery_info_valid stays FALSE
     * on older firmware, which never answers the query. */
    gboolean battery_info_valid;
    guint battery_full_capacity_mah;
    guint battery_cycle_count;
    guint battery_nominal_capacity_mah;
    guint battery_info_flags;

    /* Extended battery info (MCU fw >= RA2E1260717006, 13-byte payload):
     * learned pack internal resistance and cumulative machine-on time.
     * battery_info_ext_valid stays FALSE on firmware that only sends the
     * 7-byte payload. */
    gboolean battery_info_ext_valid;
    guint battery_internal_resistance_mohm;
    guint battery_runtime_seconds;

    /* Battery middle-point tap voltage (MCU fw >= RA2E1260718001, 15-byte
     * payload): the 2P2S pack center-tap, measured on P015 through a
     * 180K/100K divider, in millivolts (~3700mV nominal at balance).
     * battery_mid_voltage_valid stays FALSE on firmware that sends the shorter
     * payload. */
    gboolean battery_mid_voltage_valid;
    guint battery_mid_voltage_mv;

    /* SOC display-factor diagnostics (MCU fw >= RA2E1260719001, 28-byte
     * payload): raw (pre-display) SoC, the auto-learned display empty point,
     * the resulting display transform, the charge-gain autolearn factor and
     * the per-unit current trim -- all ax+b, see pmu-manager.h.
     * battery_soc_factor_valid stays FALSE on firmware that sends the
     * shorter payload. */
    gboolean battery_soc_factor_valid;
    guint battery_soc_raw_x10;
    guint battery_soc_empty_pct;
    guint battery_disp_a_x1000;
    gint battery_disp_b_x100;
    guint battery_chg_gain_x1000;
    guint battery_cur_trim_a_x1000;
    gint battery_cur_trim_b_ma;

    /* Remaining capacity and energy counters (MCU fw >= RA2E1260719002,
     * 38-byte payload): raw coulomb-counter values, not run through the
     * display factor. The energy counters reset when the RK re-anchors at
     * boot and at the full-charge anchor. battery_energy_valid stays FALSE
     * on firmware that sends the shorter payload. */
    gboolean battery_energy_valid;
    guint battery_remain_mah;
    guint battery_consumed_mwh;
    guint battery_charged_mwh;

    /* Explicit battery-info protocol version + health + time estimates
     * (MCU fw >= RA2E1260719003, 44-byte payload). health_pct 0xFF means
     * capacity not learned yet; minute fields 0xFFFF mean not in steady
     * charge/discharge. battery_proto_valid stays FALSE on firmware that
     * sends the shorter payload. */
    gboolean battery_proto_valid;
    guint battery_proto_ver;
    guint battery_health_pct;
    guint battery_minutes_to_empty;
    guint battery_minutes_to_full;

    /* Temperature-compensation diagnostics (MCU fw >= RA2E1260719009,
     * 48-byte payload, proto ver >= 7): the gauge feeds the on-board NTC
     * into the coulomb counter. gauge_temp_c is the temperature the gauge is
     * actually using (holds the last valid value on NTC fault);
     * temp_empty_extra_x10 is the cold-weather display-empty uplift in 0.1%
     * (0 above 15C -- how much earlier the displayed SoC hits 0);
     * r_temp_factor_x1000 is the internal-resistance multiplier k(T)
     * (1000 = 25C; IR de-compensation uses R25 x k). Note: from proto v7 the
     * internal-resistance field is normalized to 25C. battery_temp_comp_valid
     * stays FALSE on firmware that sends the shorter payload. */
    gboolean battery_temp_comp_valid;
    gint battery_gauge_temp_c;
    guint battery_temp_empty_extra_x10;
    guint battery_r_temp_factor_x1000;

    /* Loop parasitic resistance (MCU fw >= RA2E1260721001, 49-byte payload,
     * proto ver >= 8): the fixed non-cell series resistance the measured pack
     * internal resistance always includes -- wiring + connector (~20mOhm) plus
     * the protection-board MOSFET (~15mOhm), 35mOhm total. A board hardware
     * constant, owned by the firmware. The measured internal_resistance_mohm is
     * the whole-loop value; the cell-only resistance is that minus this (floored
     * at 0). battery_rint_parasitic_valid stays FALSE on firmware that sends the
     * shorter payload. */
    gboolean battery_rint_parasitic_valid;
    guint battery_rint_parasitic_mohm;

    /* MCU uptime diagnostics (MCU fw >= RA2E1260721006, 59-byte payload,
     * proto ver >= 9): wall-clock seconds since the MCU last reset (awake
     * tick time plus RTC-measured standby time -- a watchdog/fault reset
     * zeroes it, so this is "how long without a reset"), seconds since the
     * MCU last woke from standby (equals uptime when it has never slept),
     * and the standby-entry count (saturating u16; the ~50s AGT poll wake
     * while the RK is off re-enters standby every round, so large values are
     * normal after long power-off periods). mcu_uptime_recv_time is the
     * monotonic stamp of the ACK, used to age the counters between the
     * battery-info polls. mcu_uptime_valid stays FALSE on firmware that
     * sends shorter payloads. */
    gboolean mcu_uptime_valid;
    guint mcu_uptime_seconds;
    guint mcu_since_wake_seconds;
    guint mcu_sleep_count;
    gint64 mcu_uptime_recv_time;

    /* Last raw uptime seen, used to spot an MCU reset: the counter is
     * monotonic between resets, so a value going backwards means the MCU
     * restarted (watchdog/fault/OTA/power loss) and any RAM-only setting it
     * held is now back at its power-on default. Raw (not aged) so the
     * comparison is against what the MCU actually reported. */
    gboolean mcu_uptime_prev_valid;
    guint mcu_uptime_prev_seconds;

    /* SOC gauge diagnostic log (MCU fw >= RA2E1260727000).
     *
     * soc_log_records is the stitched history: PCatPMUManagerSOCLogRecord in
     * ascending seq order, capped at PCAT_PMU_MANAGER_SOC_LOG_HISTORY_MAX. The
     * MCU's own ring holds only 32 records, so this accumulation is what makes
     * the powered-down window readable long after the fact.
     *
     * soc_log_next_wanted is the drain cursor: the next seq we have not stored
     * yet. Records can be lost when the ring wraps faster than we drain, which
     * shows up as seq_oldest running past the cursor; the gap is accepted (the
     * data is simply gone) and the cursor jumps forward.
     *
     * soc_log_supported latches TRUE on the first well-formed reply, so a
     * firmware that never answers stays reported as unsupported rather than
     * looking like an empty log. */
    GArray *soc_log_records;
    guint32 soc_log_seq_oldest;
    guint32 soc_log_seq_next;
    guint soc_log_version;
    gboolean soc_log_supported;
    guint32 soc_log_next_wanted;
    guint soc_log_drain_frames;
}PCatPMUManagerData;

static PCatPMUManagerData g_pcat_pmu_manager_data = {0};

static guint g_pat_pmu_manager_battery_discharge_table_normal[11] =
{
    4200, 4060, 3980, 3920, 3870, 3820, 3790, 3770, 3740, 3680, 3450
};

static guint g_pat_pmu_manager_battery_discharge_table_5g[11] =
{
    4200, 4060, 3980, 3920, 3870, 3820, 3790, 3770, 3740, 3680, 3600
};

static guint g_pat_pmu_manager_battery_charge_table[11] =
{
    4200, 4150, 4100, 4050, 4000, 3950, 3900, 3850, 3800, 3750, 3700
};

static gboolean pcat_pmu_pm_dev_open(PCatPMUManagerData *pmu_data);
static void pcat_pmu_pm_dev_close(PCatPMUManagerData *pmu_data);

static void pcat_pmu_manager_command_data_free(
    PCatPMUManagerCommandData *data)
{
    if(data==NULL)
    {
        return;
    }

    if(data->buffer!=NULL)
    {
        g_byte_array_unref(data->buffer);
    }

    g_free(data);
}

static inline guint16 pcat_pmu_compute_crc16(const guint8 *data,
    gsize len)
{
    guint16 crc = 0xFFFF;
    gsize i;
    guint j;

    for(i=0;i<len;i++)
    {
        crc ^= data[i];
        for(j=0;j<8;j++)
        {
            if(crc & 1)
            {
                crc = (crc >> 1) ^ 0xA001;
            }
            else
            {
                crc >>= 1;
            }
        }
    }

    return crc;
}

static void pcat_pmu_poweroff_request(PCatPMUManagerData *pmu_data)
{
    GError *error = NULL;

    if(pmu_data->shutdown_request)
    {
        return;
    }

    if(g_spawn_command_line_async("poweroff", &error))
    {
        pmu_data->shutdown_request = TRUE;

        g_file_set_contents("/tmp/pcat-shutdown-flag.tmp", "shutdown",
            -1, NULL);

        g_message("Request poweroff.");
    }
    else
    {
        g_warning("Failed to poweroff: %s!",
            error!=NULL ? error->message : "Unknown");
    }
}

static gboolean pcat_pmu_pm_dev_write_watch_func(GIOChannel *source,
    GIOCondition condition, gpointer user_data)
{
    PCatPMUManagerData *pmu_data = (PCatPMUManagerData *)user_data;
    gssize wsize = 0;
    guint remaining_size;
    gboolean ret = FALSE;
    gint64 now;
    GByteArray *buffer;

    now = g_get_monotonic_time();

    do
    {
        if(pmu_data->dev_write_current_command_data==NULL)
        {
            pmu_data->dev_write_current_command_data =
                g_queue_pop_head(pmu_data->dev_write_command_queue);
        }
        if(pmu_data->dev_write_current_command_data==NULL)
        {
            break;
        }
        if(!pmu_data->dev_write_current_command_data->firstrun &&
            pmu_data->dev_write_current_command_data->written_size==0)
        {
            if(now <= pmu_data->dev_write_current_command_data->timestamp +
                PCAT_PMU_MANAGER_COMMAND_TIMEOUT)
            {
                break;
            }
            else if(
                pmu_data->dev_write_current_command_data->retry_count==0)
            {
                pcat_pmu_manager_command_data_free(
                    pmu_data->dev_write_current_command_data);
                pmu_data->dev_write_current_command_data = NULL;

                continue;
            }
        }

        buffer = pmu_data->dev_write_current_command_data->buffer;

        if(buffer->len <=
           pmu_data->dev_write_current_command_data->written_size)
        {
            if(pmu_data->dev_write_current_command_data->need_ack)
            {
                break;
            }
            else
            {
                pcat_pmu_manager_command_data_free(
                    pmu_data->dev_write_current_command_data);
                pmu_data->dev_write_current_command_data = NULL;

                continue;
            }
        }

        remaining_size = buffer->len -
            pmu_data->dev_write_current_command_data->written_size;

        wsize = write(pmu_data->dev_fd,
            buffer->data +
            pmu_data->dev_write_current_command_data->written_size,
            remaining_size > 4096 ? 4096 : remaining_size);

        if(wsize > 0)
        {
            pmu_data->dev_write_current_command_data->written_size += wsize;
            pmu_data->dev_write_current_command_data->timestamp = now;
            pmu_data->dev_write_current_command_data->firstrun = FALSE;
        }
        else
        {
            break;
        }
    }
    while(1);

    if(pmu_data->dev_write_current_command_data!=NULL &&
       pmu_data->dev_write_current_command_data->written_size >=
       pmu_data->dev_write_current_command_data->buffer->len)
    {
        if(pmu_data->dev_write_current_command_data->need_ack &&
           pmu_data->dev_write_current_command_data->retry_count > 0)
        {
            pmu_data->dev_write_current_command_data->retry_count--;
            pmu_data->dev_write_current_command_data->written_size = 0;
        }
        else
        {
            pcat_pmu_manager_command_data_free(
                pmu_data->dev_write_current_command_data);
            pmu_data->dev_write_current_command_data = NULL;
        }
    }

    if(wsize < 0)
    {
        if(errno==EAGAIN)
        {
            ret = TRUE;
        }
        else
        {
            g_warning("PM device write error: %s", strerror(errno));

            pcat_pmu_pm_dev_close(pmu_data);
        }
    }

    if(!ret)
    {
        pmu_data->dev_write_source = 0;
    }

    return ret;
}

static void pcat_pmu_pm_dev_write_data_request(
    PCatPMUManagerData *pmu_data, guint16 command,
    const guint8 *extra_data, guint16 extra_data_len, gboolean need_ack)
{
    GByteArray *ba;
    guint16 sv;
    guint16 dp_size;
    PCatPMUManagerCommandData *new_data, *old_data;

    ba = g_byte_array_new();

    g_byte_array_append(ba, (const guint8 *)"\xA5\x01\x81", 3);
    sv = GUINT16_TO_LE(0);
    g_byte_array_append(ba, (const guint8 *)&sv, 2);

    if(extra_data!=NULL && extra_data_len > 0 && extra_data_len <= 65532)
    {
        sv = extra_data_len + 3;
        sv = GUINT16_TO_LE(sv);
        g_byte_array_append(ba, (const guint8 *)&sv, 2);

        sv = command;
        sv = GUINT16_TO_LE(sv);
        g_byte_array_append(ba, (const guint8 *)&sv, 2);

        g_byte_array_append(ba, extra_data, extra_data_len);

        dp_size = extra_data_len + 3;
    }
    else
    {
        sv = 3;
        sv = GUINT16_TO_LE(sv);

        g_byte_array_append(ba, (const guint8 *)&sv, 2);

        sv = command;
        sv = GUINT16_TO_LE(sv);
        g_byte_array_append(ba, (const guint8 *)&sv, 2);

        dp_size = 3;
    }

    g_byte_array_append(ba,
        need_ack ? (const guint8 *)"\x01" : (const guint8 *)"\x00", 1);

    sv = pcat_pmu_compute_crc16(ba->data + 1, dp_size + 6);
    sv = GUINT16_TO_LE(sv);
    g_byte_array_append(ba, (const guint8 *)&sv, 2);

    g_byte_array_append(ba, (const guint8 *)"\x5A", 1);

    while(g_queue_get_length(pmu_data->dev_write_command_queue) >
       PCAT_PMU_MANAGER_COMMAND_QUEUE_MAX)
    {
        old_data = g_queue_pop_head(pmu_data->dev_write_command_queue);
        pcat_pmu_manager_command_data_free(old_data);
    }

    new_data = g_new0(PCatPMUManagerCommandData, 1);
    new_data->buffer = ba;
    new_data->timestamp = g_get_monotonic_time();
    new_data->need_ack = need_ack;
    new_data->retry_count = need_ack ? 3 : 1;
    new_data->command = command;
    new_data->firstrun = TRUE;

    g_queue_push_tail(pmu_data->dev_write_command_queue, new_data);

    if(pmu_data->dev_write_current_command_data==NULL)
    {
        pmu_data->dev_write_current_command_data = g_queue_pop_head(
            pmu_data->dev_write_command_queue);
    }

    if(pmu_data->dev_write_source==0)
    {
        pmu_data->dev_write_source = g_io_add_watch(
            pmu_data->dev_channel, G_IO_OUT,
            pcat_pmu_pm_dev_write_watch_func, pmu_data);
    }
}

static void pcat_pmu_manager_schedule_time_update_internal(
    PCatPMUManagerData *pmu_data)
{
    guint i;
    const PCatManagerUserConfigData *uconfig_data;
    const PCatManagerPowerScheduleData *sdata;
    GByteArray *startup_setup_buffer;
    guint8 v;

    uconfig_data = pcat_main_user_config_data_get();
    if(uconfig_data->power_schedule_data!=NULL)
    {
        startup_setup_buffer = g_byte_array_new();

        for(i=0;i<uconfig_data->power_schedule_data->len;i++)
        {
            sdata = g_ptr_array_index(uconfig_data->power_schedule_data, i);
            if(!sdata->enabled || !sdata->action)
            {
                continue;
            }

            v = sdata->year & 0xFF;
            g_byte_array_append(startup_setup_buffer, &v, 1);
            v = (sdata->year >> 8) & 0xFF;
            g_byte_array_append(startup_setup_buffer, &v, 1);

            v = sdata->month;
            g_byte_array_append(startup_setup_buffer, &v, 1);

            v = sdata->day;
            g_byte_array_append(startup_setup_buffer, &v, 1);

            v = sdata->hour;
            g_byte_array_append(startup_setup_buffer, &v, 1);

            v = sdata->minute;
            g_byte_array_append(startup_setup_buffer, &v, 1);

            v = sdata->dow_bits;
            g_byte_array_append(startup_setup_buffer, &v, 1);

            v = sdata->enable_bits;
            g_byte_array_append(startup_setup_buffer, &v, 1);

            if(startup_setup_buffer->len >= 48)
            {
                break;
            }
        }

        if(startup_setup_buffer->len > 0)
        {
            pcat_pmu_pm_dev_write_data_request(pmu_data,
                PCAT_PMU_MANAGER_COMMAND_SCHEDULE_STARTUP_TIME_SET,
                startup_setup_buffer->data, startup_setup_buffer->len, TRUE);

            g_message("Updated PMU schedule startup data.");
        }
        else
        {
            pcat_pmu_pm_dev_write_data_request(pmu_data,
                PCAT_PMU_MANAGER_COMMAND_SCHEDULE_STARTUP_TIME_SET,
                NULL, 0, TRUE);

            g_message("Cleared PMU schedule startup data.");
        }

        g_byte_array_unref(startup_setup_buffer);
    }
    else
    {
        pcat_pmu_pm_dev_write_data_request(pmu_data,
            PCAT_PMU_MANAGER_COMMAND_SCHEDULE_STARTUP_TIME_SET, NULL, 0, TRUE);

        g_message("Cleared PMU schedule startup data.");
    }
}

static void pcat_pmu_manager_charger_on_auto_start_internal(
    PCatPMUManagerData *pmu_data, gboolean state)
{
    guint8 v = state ? 1 : 0;

    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_CHARGER_ON_AUTO_START, &v, 1, TRUE);
}

static void pcat_pmu_manager_pmu_fw_version_get_internal(
    PCatPMUManagerData *pmu_data)
{
    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_PMU_FW_VERSION_GET, NULL, 0, TRUE);
}

static void pcat_pmu_manager_pmu_hw_version_get_internal(
    PCatPMUManagerData *pmu_data)
{
    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_PMU_HW_VERSION_GET, NULL, 0, TRUE);
}

/* TRUE when the reported MCU firmware carries the schedule engine (and a
 * UTC-safe RTC). Version format RA2E1YYMMDDNNN: fixed-width digits, so a
 * lexicographic compare of the 9-digit tail is a numeric compare. */
static gboolean pcat_pmu_manager_fw_has_io_schedule(
    PCatPMUManagerData *pmu_data)
{
    const gchar *v = pmu_data->pmu_fw_version;

    if(v==NULL || strlen(v) < 14 || strncmp(v, "RA2E1", 5)!=0)
    {
        return FALSE;
    }

    return strncmp(v + 5, &PCAT_PMU_MANAGER_IO_SCHEDULE_MIN_FW[5], 9) >= 0;
}

/* Push the host's UTC wall clock into the MCU RTC (7-byte payload: year LE,
 * month 1-12, day, hour, minute, second). UTC on purpose: the schedule
 * engine's windows are pushed as UTC, and the RTC also feeds the MCU's
 * standby-time measurement, which only cares about deltas. The MCU latches
 * time_valid off a successful set, which is what allows a "timed" channel
 * to actually switch off. */
static void pcat_pmu_manager_date_time_sync_internal(
    PCatPMUManagerData *pmu_data)
{
    guint8 data[7];
    GDateTime *dt;
    gint y, m, d;

    dt = g_date_time_new_now_utc();
    g_date_time_get_ymd(dt, &y, &m, &d);

    data[0] = y & 0xFF;
    data[1] = (y >> 8) & 0xFF;
    data[2] = m;
    data[3] = d;
    data[4] = g_date_time_get_hour(dt);
    data[5] = g_date_time_get_minute(dt);
    data[6] = g_date_time_get_second(dt);

    g_date_time_unref(dt);

    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_DATE_TIME_SYNC, data, 7, TRUE);
    pmu_data->date_time_sync_timestamp = g_get_monotonic_time();
}

static void pcat_pmu_manager_io_schedule_get_internal(
    PCatPMUManagerData *pmu_data)
{
    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_IO_SCHEDULE_GET, NULL, 0, TRUE);
}

static void pcat_pmu_manager_io_schedule_set_internal(
    PCatPMUManagerData *pmu_data,
    const guint8 sched[PCAT_PMU_MANAGER_IO_SCHEDULE_SET_LEN])
{
    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_IO_SCHEDULE_SET, sched,
        PCAT_PMU_MANAGER_IO_SCHEDULE_SET_LEN, TRUE);
}

static void pcat_pmu_manager_power_on_event_get_internal(
    PCatPMUManagerData *pmu_data)
{
    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_POWER_ON_EVENT_GET, NULL, 0, TRUE);
}

static void pcat_pmu_manager_net_status_led_setup_internal(
    PCatPMUManagerData *pmu_data, guint on_time, guint down_time,
    guint repeat)
{
    guint8 buffer[6];
    guint16 v;

    v = GUINT16_TO_LE(on_time);
    memcpy(buffer, &v, 2);

    v = GUINT16_TO_LE(down_time);
    memcpy(buffer + 2, &v, 2);

    v = GUINT16_TO_LE(repeat);
    memcpy(buffer + 4, &v, 2);

    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_NET_STATUS_LED_SETUP, buffer, 6, TRUE);
}

static void pcat_pmu_manager_voltage_threshold_set_interval(
    PCatPMUManagerData *pmu_data, guint led_vh, guint led_vm,
    guint led_vl, guint startup_voltage, guint charger_voltage,
    guint shutdown_voltage, guint led_work_vl, guint charger_fast_voltage)
{
    guint8 buffer[18];
    const PCatManagerMainConfigData *main_config_data;
    guint battery_full_threshold;

    main_config_data = pcat_main_config_data_get();

    if(led_vh==0)
    {
        led_vh = main_config_data->pm_led_high_voltage;
    }
    if(led_vm==0)
    {
        led_vm = main_config_data->pm_led_medium_voltage;
    }
    if(led_vl==0)
    {
        led_vl = main_config_data->pm_led_low_voltage;;
    }
    if(startup_voltage==0)
    {
        startup_voltage = main_config_data->pm_startup_voltage;
    }
    if(charger_voltage==0)
    {
        charger_voltage = main_config_data->pm_charger_limit_voltage;
    }
    if(shutdown_voltage==0)
    {
        shutdown_voltage = main_config_data->pm_auto_shutdown_voltage_general;
    }
    if(led_work_vl==0)
    {
        led_work_vl = main_config_data->pm_led_work_low_voltage;
    }
    if(charger_fast_voltage==0)
    {
        charger_fast_voltage = main_config_data->pm_charger_fast_voltage;
    }

    battery_full_threshold = main_config_data->pm_battery_full_threshold;

    buffer[0] = led_vh & 0xFF;
    buffer[1] = (led_vh >> 8) & 0xFF;
    buffer[2] = led_vm & 0xFF;
    buffer[3] = (led_vm >> 8) & 0xFF;
    buffer[4] = led_vl & 0xFF;
    buffer[5] = (led_vl >> 8) & 0xFF;
    buffer[6] = startup_voltage & 0xFF;
    buffer[7] = (startup_voltage >> 8) & 0xFF;
    buffer[8] = charger_voltage & 0xFF;
    buffer[9] = (charger_voltage >> 8) & 0xFF;
    buffer[10] = shutdown_voltage & 0xFF;
    buffer[11] = (shutdown_voltage >> 8) & 0xFF;
    buffer[12] = led_work_vl & 0xFF;
    buffer[13] = (led_work_vl >> 8) & 0xFF;
    buffer[14] = charger_fast_voltage & 0xFF;
    buffer[15] = (charger_fast_voltage >> 8) & 0xFF;

    buffer[16] = battery_full_threshold & 0xFF;
    buffer[17] = (battery_full_threshold >> 8) & 0xFF;

    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_VOLTAGE_THRESHOLD_SET, buffer, 18, TRUE);
}

static void pcat_pmu_manager_status_led_beeper_v2_set_interval(
    PCatPMUManagerData *pmu_data, gboolean led_enabled,
    gboolean beeper_enabled)
{
    guint8 state;

    state = led_enabled ? 1 : 0;
    state |= beeper_enabled ? 2 : 0;

    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_STATUS_LED_BEEPER_V2_SET, &state, 1, TRUE);
}

static void pcat_pmu_manager_status_led_beeper_v2_get_interval(
    PCatPMUManagerData *pmu_data)
{
    guint8 state = 0xFF;

    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_STATUS_LED_BEEPER_V2_SET, &state, 1, TRUE);
}

static void pcat_pmu_manager_power_on_mode_v2_set_interval(
    PCatPMUManagerData *pmu_data, gboolean state)
{
    guint8 mode = state ? 0x1 : 0x2;

    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_POWER_ON_MODE_V2_SET, &mode, 1, TRUE);
}

static void pcat_pmu_manager_power_on_mode_v2_get_interval(
    PCatPMUManagerData *pmu_data)
{
    guint8 mode = 0xFF;

    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_POWER_ON_MODE_V2_SET, &mode, 1, TRUE);
}

static guint pcat_pmu_manager_charge_threshold_clamp(guint threshold)
{
    if(threshold < 50)
    {
        return 50;
    }
    else if(threshold > 100)
    {
        return 100;
    }

    return threshold;
}

static void pcat_pmu_manager_charge_threshold_set_interval(
    PCatPMUManagerData *pmu_data, guint threshold)
{
    guint8 value = pcat_pmu_manager_charge_threshold_clamp(threshold);

    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_CHARGE_THRESHOLD_SET, &value, 1, TRUE);
}

static void pcat_pmu_manager_charge_threshold_get_interval(
    PCatPMUManagerData *pmu_data)
{
    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_CHARGE_THRESHOLD_GET, NULL, 0, TRUE);
}

static void pcat_pmu_manager_battery_info_get_interval(
    PCatPMUManagerData *pmu_data)
{
    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_BATTERY_INFO_GET, NULL, 0, TRUE);
}

/* Ask the MCU for SOC log records starting at from_seq. The MCU answers with
 * the records it still holds from max(from_seq, seq_oldest) onwards, at most
 * PCAT_PMU_MANAGER_SOC_LOG_MAX_REC_PER_FRAME of them, so a full catch-up takes
 * several frames; the ACK handler drives that continuation. */
static void pcat_pmu_manager_soc_log_get_interval(
    PCatPMUManagerData *pmu_data, guint32 from_seq)
{
    guint8 payload[4];

    payload[0] = (guint8)(from_seq & 0xFF);
    payload[1] = (guint8)((from_seq >> 8) & 0xFF);
    payload[2] = (guint8)((from_seq >> 16) & 0xFF);
    payload[3] = (guint8)((from_seq >> 24) & 0xFF);

    pcat_pmu_pm_dev_write_data_request(pmu_data,
        PCAT_PMU_MANAGER_COMMAND_SOC_LOG_GET, payload, 4, TRUE);
}

/* Decode one packed 16-byte soc_log_rec_t. Layout (little-endian, no padding
 * on the wire, so this cannot be a struct cast):
 *   [0..3]  t_sec u32      [4..5]  v_mv u16      [6..7]  i_ma s16
 *   [8..9]  vbus_mv u16    [10..11] soc_raw_x10 u16
 *   [12]    soc_disp_pct   [13]    temp_c s8
 *   [14]    event (bit7 = PRE)      [15]    flags
 */
static void pcat_pmu_manager_soc_log_record_parse(const guint8 *p,
    guint32 seq, PCatPMUManagerSOCLogRecord *rec)
{
    rec->seq = seq;
    rec->t_sec = (guint32)p[0] | ((guint32)p[1] << 8) |
        ((guint32)p[2] << 16) | ((guint32)p[3] << 24);
    rec->v_mv = (guint16)((guint)p[4] | ((guint)p[5] << 8));
    rec->i_ma = (gint16)((guint16)((guint)p[6] | ((guint)p[7] << 8)));
    rec->vbus_mv = (guint16)((guint)p[8] | ((guint)p[9] << 8));
    rec->soc_raw_x10 = (guint16)((guint)p[10] | ((guint)p[11] << 8));
    rec->soc_disp_pct = p[12];
    rec->temp_c = (gint8)p[13];
    /* Split the PRE marker out of the event byte so callers can compare event
     * against SOC_LOG_EVT_* directly and still see which half of an anchor
     * pair this is. */
    rec->event = (guint8)(p[14] & 0x7F);
    rec->pre = (p[14] & 0x80) != 0;
    rec->flags = p[15];
}

static void pcat_pmu_pm_status_get(PCatPMUManagerData *pmu_data)
{
    guint battery_voltage = 0, charger_voltage = 0;
    FILE *fp;
    gchar *fname;
    guint battery_percentage = 100;
    gboolean on_battery = TRUE;
    guint charger_online;
    gint board_temp = 0;
    const PCatManagerMainConfigData *config_data;
    guint charge_detection_threshold = 4200;
    static guint statefs_last_percentage = G_MAXUINT;
    static guint statefs_last_voltage = G_MAXUINT;
    static gint statefs_last_on_battery = -1;

    config_data = pcat_main_config_data_get();
    if(config_data->pm_battery_charge_detection_threshold > 0)
    {
        charge_detection_threshold =
            config_data->pm_battery_charge_detection_threshold;
    }

    fname = g_build_filename(PCAT_PMU_MANAGER_BATTERY_SYSFS_PATH,
        "voltage_now", NULL);
    fp = fopen(fname, "r");
    g_free(fname);
    if(fp!=NULL)
    {
        fscanf(fp, "%u", &battery_voltage);
        battery_voltage /= 1000;
        fclose(fp);
    }

    fname = g_build_filename(PCAT_PMU_MANAGER_BATTERY_SYSFS_PATH,
        "capacity", NULL);
    fp = fopen(fname, "r");
    g_free(fname);
    if(fp!=NULL)
    {
        fscanf(fp, "%u", &battery_percentage);
        fclose(fp);
    }

    fname = g_build_filename(PCAT_PMU_MANAGER_CHARGER_SYSFS_PATH,
        "voltage_now", NULL);
    fp = fopen(fname, "r");
    g_free(fname);
    if(fp!=NULL)
    {
        fscanf(fp, "%u", &charger_voltage);
        charger_voltage /= 1000;
        fclose(fp);
    }

    fname = g_build_filename(PCAT_PMU_MANAGER_CHARGER_SYSFS_PATH,
        "online", NULL);
    fp = fopen(fname, "r");
    g_free(fname);
    if(fp!=NULL)
    {
        fscanf(fp, "%u", &charger_online);
        on_battery = !charger_online;
        fclose(fp);
    }

    if(pmu_data->board_hwmon_device_path!=NULL)
    {
        fp = fopen(pmu_data->board_hwmon_device_path, "r");
        if(fp!=NULL)
        {
            fscanf(fp, "%d", &board_temp);
            fclose(fp);
        }
    }

    on_battery = (charger_voltage < charge_detection_threshold);

    pmu_data->last_on_battery_state = on_battery;

    pmu_data->last_battery_voltage = battery_voltage;

    pmu_data->last_charger_voltage = charger_voltage;
    pmu_data->board_temp = board_temp / 1000;

    pmu_data->last_battery_percentage = battery_percentage * 100;

    /* Only rewrite statefs files when the value actually changed; this
     * runs every second and the voltage jitters, so quantize it to
     * 10mV steps for change detection. */
    if(battery_percentage!=statefs_last_percentage)
    {
        fp = fopen(PCAT_PMU_MANAGER_STATEFS_BATTERY_PATH"/ChargePercentage",
            "w");
        if(fp!=NULL)
        {
            fprintf(fp, "%lf\n", (double)battery_percentage);
            fclose(fp);

            statefs_last_percentage = battery_percentage;
        }
    }

    if(battery_voltage / 10!=statefs_last_voltage / 10)
    {
        fp = fopen(PCAT_PMU_MANAGER_STATEFS_BATTERY_PATH"/Voltage", "w");
        if(fp!=NULL)
        {
            fprintf(fp, "%u\n", battery_voltage * 1000);
            fclose(fp);

            statefs_last_voltage = battery_voltage;
        }
    }

    if((on_battery ? 1 : 0)!=statefs_last_on_battery)
    {
        fp = fopen(PCAT_PMU_MANAGER_STATEFS_BATTERY_PATH"/OnBattery", "w");
        if(fp!=NULL)
        {
            fprintf(fp, "%u\n", on_battery ? 1 : 0);
            fclose(fp);

            statefs_last_on_battery = on_battery ? 1 : 0;
        }
    }
}

static void pcat_pmu_pm_dev_read_data_parse(PCatPMUManagerData *pmu_data)
{
    guint i;
    gsize used_size = 0, remaining_size;
    GByteArray *buffer = pmu_data->dev_read_buffer;
    guint16 expect_len, extra_data_len;
    const guint8 *p, *extra_data;
    guint16 checksum, rchecksum;
    guint16 command;
    guint8 src, dst;
    gboolean need_ack;

    if(buffer->len < 13)
    {
        return;
    }

    for(i=0;i<buffer->len;i++)
    {
        if(buffer->data[i]==0xA5)
        {
            p = buffer->data + i;
            remaining_size = buffer->len - i;
            used_size = i;

            if(remaining_size < 13)
            {
                break;
            }

            expect_len = p[5] + ((guint16)p[6] << 8);
            if(expect_len < 3 || expect_len > 65532)
            {
                used_size = i;
                continue;
            }
            if(expect_len + 10 > remaining_size)
            {
                if(used_size > 0)
                {
                    g_byte_array_remove_range(
                        pmu_data->dev_read_buffer, 0, used_size);
                }

                return;
            }

            if(p[9+expect_len]!=0x5A)
            {
                used_size = i;
                continue;
            }

            checksum = p[7+expect_len] + ((guint16)p[8+expect_len] << 8);
            rchecksum = pcat_pmu_compute_crc16(p+1, 6+expect_len);

            if(checksum!=rchecksum)
            {
                g_warning("PM device got incorrect checksum %X, "
                    "should be %X!", checksum ,rchecksum);

                i += 9 + expect_len;
                used_size = i + 1;
                continue;
            }

            src = p[1];
            dst = p[2];

            command = p[7] + ((guint16)p[8] << 8);
            extra_data_len = expect_len - 3;
            if(expect_len > 3)
            {
                extra_data = p + 9;
            }
            else
            {
                extra_data = NULL;
            }
            need_ack = (p[6 + expect_len]!=0);

            g_debug("Got command %X from %X to %X.", command, src, dst);

            if(pmu_data->dev_write_current_command_data!=NULL)
            {
                if(pmu_data->dev_write_current_command_data->command + 1==
                    command)
                {
                    pcat_pmu_manager_command_data_free(
                        pmu_data->dev_write_current_command_data);
                    pmu_data->dev_write_current_command_data = NULL;
                }
            }

            if(dst==0x1 || dst==0x80 || dst==0xFF)
            {
                switch(command)
                {
                    case PCAT_PMU_MANAGER_COMMAND_PMU_REQUEST_SHUTDOWN:
                    {
                        pcat_pmu_poweroff_request(pmu_data);

                        if(need_ack)
                        {
                            pcat_pmu_pm_dev_write_data_request(pmu_data,
                                command+1, NULL, 0, FALSE);
                        }

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_PMU_REQUEST_FACTORY_RESET:
                    {
                        guint8 state = 0;

                        g_spawn_command_line_async(
                            "pcat-factory-reset.sh", NULL);

                        if(need_ack)
                        {
                            pcat_pmu_pm_dev_write_data_request(pmu_data,
                                command+1, &state, 1, FALSE);
                        }

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_PMU_FW_VERSION_GET_ACK:
                    {
                        if(extra_data_len < 14)
                        {
                            break;
                        }

                        if(pmu_data->pmu_fw_version!=NULL)
                        {
                            g_free(pmu_data->pmu_fw_version);
                        }
                        pmu_data->pmu_fw_version =
                            g_strndup((const gchar *)extra_data,
                            extra_data_len);

                        g_message("PMU FW Version: %s",
                            pmu_data->pmu_fw_version);

                        /* The schedule-capable firmware is only identifiable
                         * once the version string arrives, so this is where
                         * its RTC gets its first UTC sync (a "timed" channel
                         * is force-on until one lands) and where the cached
                         * schedule snapshot is primed. Older firmware: never
                         * sent, nothing to answer. */
                        if(pcat_pmu_manager_fw_has_io_schedule(pmu_data))
                        {
                            pcat_pmu_manager_date_time_sync_internal(pmu_data);
                            pcat_pmu_manager_io_schedule_get_internal(pmu_data);
                        }

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_PMU_HW_VERSION_GET_ACK:
                    {
                        /* Board revision string: legacy firmware replies
                         * "NT2421A4" (8 chars, jumper-blind); firmware >=
                         * RA2E1260807000 replies "PCAT2-REV1" (A1~A3) or
                         * "PCAT2-REV2" (A4) read from the P012 jumper. */
                        if(extra_data_len < 8)
                        {
                            break;
                        }

                        if(pmu_data->pmu_hw_version!=NULL)
                        {
                            g_free(pmu_data->pmu_hw_version);
                        }
                        pmu_data->pmu_hw_version =
                            g_strndup((const gchar *)extra_data,
                            extra_data_len);

                        g_message("PMU HW Version: %s",
                            pmu_data->pmu_hw_version);

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_POWER_ON_EVENT_GET_ACK:
                    {
                        if(extra_data_len < 1)
                        {
                            break;
                        }

                        pmu_data->power_on_event = extra_data[0];

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_STATUS_LED_BEEPER_V2_SET_ACK:
                    {
                        if(extra_data_len < 1)
                        {
                            break;
                        }

                        if(extra_data[0] <= 3)
                        {
                            pmu_data->status_led_v2_state = extra_data[0] & 1;
                            pmu_data->beeper_state = (extra_data[0] >> 1) & 1;
                        }

                        g_message("PMU IO operation status: %X",
                            extra_data[0]);

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_DATE_TIME_SYNC_ACK:
                    {
                        /* Non-zero is the MCU's rtc_date_time_conversion
                         * error code -- a rejected sync leaves time_valid
                         * unlatched and every "timed" window force-on, so
                         * it must not pass silently. */
                        if(extra_data_len >= 1 && extra_data[0]!=0)
                        {
                            g_warning("PMU rejected date-time sync: %u",
                                extra_data[0]);
                        }
                        else
                        {
                            g_message("PMU RTC synced to UTC");
                        }

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_IO_SCHEDULE_SET_ACK:
                    {
                        if(extra_data_len < 1)
                        {
                            break;
                        }

                        /* 0x55 is the engine's accept code (same convention
                         * as the sound/light set). Any answer at all proves
                         * the engine exists. */
                        pmu_data->io_schedule_supported = TRUE;
                        if(extra_data[0]==0x55)
                        {
                            /* Refresh the snapshot so a client's read-back
                             * verification sees the MCU's own state, not an
                             * echo of what we sent. */
                            pcat_pmu_manager_io_schedule_get_internal(
                                pmu_data);
                        }
                        else
                        {
                            g_warning("PMU rejected IO schedule set: %X",
                                extra_data[0]);
                        }

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_IO_SCHEDULE_GET_ACK:
                    {
                        if(extra_data_len <
                            PCAT_PMU_MANAGER_IO_SCHEDULE_GET_LEN)
                        {
                            break;
                        }

                        memcpy(pmu_data->io_schedule_data, extra_data,
                            PCAT_PMU_MANAGER_IO_SCHEDULE_GET_LEN);
                        pmu_data->io_schedule_supported = TRUE;
                        pmu_data->io_schedule_valid = TRUE;

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_POWER_ON_MODE_V2_SET_ACK:
                    {
                        if(extra_data_len < 1)
                        {
                            break;
                        }

                        if(extra_data[0]==0x82)
                        {
                            pmu_data->power_on_mode_v2_state = FALSE;
                        }
                        else if(extra_data[0]==0x81)
                        {
                            pmu_data->power_on_mode_v2_state = TRUE;
                        }

                        g_message("Power On mode status: %X",
                            extra_data[0]);

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_USER_BEEP_PLAY_ACK:
                    {
                        if(extra_data_len < 1)
                        {
                            break;
                        }

                        g_message("User beep play status: %X",
                            extra_data[0]);

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_CHARGE_THRESHOLD_GET_ACK:
                    {
                        if(extra_data_len < 1)
                        {
                            break;
                        }

                        if(extra_data[0] >= 50 && extra_data[0] <= 100)
                        {
                            if(pmu_data->charge_threshold_set_timestamp!=0 &&
                               extra_data[0]!=pmu_data->charge_threshold)
                            {
                                /* A read that was queued before the set that
                                 * is still settling: it reports the old
                                 * limit. Taking it made a client see
                                 * new -> old -> new. The check timer reads
                                 * again once the settle time is over. */
                                g_message("Ignored charge threshold %u read "
                                    "back while %u is being set.",
                                    extra_data[0], pmu_data->charge_threshold);

                                break;
                            }

                            pmu_data->charge_threshold = extra_data[0];
                            pmu_data->charge_threshold_set_timestamp = 0;
                        }

                        g_message("Get charge threshold: %u",
                            extra_data[0]);

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_BATTERY_INFO_GET_ACK:
                    {
                        /* Payload (7 bytes, little-endian):
                         *   [0..1] learned full capacity (mAh)
                         *   [2..3] cycle count
                         *   [4..5] nominal full capacity (mAh)
                         *   [6]    flags: bit0 capacity learned (not nominal),
                         *                 bit1 learning window active
                         */
                        if(extra_data_len < 7)
                        {
                            break;
                        }

                        pmu_data->battery_full_capacity_mah =
                            (guint)extra_data[0] | ((guint)extra_data[1] << 8);
                        pmu_data->battery_cycle_count =
                            (guint)extra_data[2] | ((guint)extra_data[3] << 8);
                        pmu_data->battery_nominal_capacity_mah =
                            (guint)extra_data[4] | ((guint)extra_data[5] << 8);
                        pmu_data->battery_info_flags = extra_data[6];
                        pmu_data->battery_info_valid = TRUE;

                        /* Extended payload (fw >= RA2E1260717006):
                         *   [7..8]  learned pack internal resistance (mOhm)
                         *   [9..12] cumulative machine-on time (seconds)
                         */
                        if(extra_data_len >= 13)
                        {
                            pmu_data->battery_internal_resistance_mohm =
                                (guint)extra_data[7] |
                                ((guint)extra_data[8] << 8);
                            pmu_data->battery_runtime_seconds =
                                (guint)extra_data[9] |
                                ((guint)extra_data[10] << 8) |
                                ((guint)extra_data[11] << 16) |
                                ((guint)extra_data[12] << 24);
                            pmu_data->battery_info_ext_valid = TRUE;
                        }

                        /* Middle-point payload (fw >= RA2E1260718001):
                         *   [13..14] 2P2S pack center-tap voltage (mV),
                         *            measured on P015 via a 180K/100K divider.
                         */
                        if(extra_data_len >= 15)
                        {
                            pmu_data->battery_mid_voltage_mv =
                                (guint)extra_data[13] |
                                ((guint)extra_data[14] << 8);
                            pmu_data->battery_mid_voltage_valid = TRUE;
                        }

                        /* SOC display-factor payload (fw >= RA2E1260719001):
                         *   [15..16] raw (pre-display) SoC x10
                         *   [17]     learned display empty point % (0 = none)
                         *   [18..19] display transform a x1000
                         *   [20..21] display transform b x100 (signed)
                         *   [22..23] charge-direction gain x1000
                         *   [24..25] current trim a x1000
                         *   [26..27] current trim b mA (signed)
                         */
                        if(extra_data_len >= 28)
                        {
                            pmu_data->battery_soc_raw_x10 =
                                (guint)extra_data[15] |
                                ((guint)extra_data[16] << 8);
                            pmu_data->battery_soc_empty_pct = extra_data[17];
                            pmu_data->battery_disp_a_x1000 =
                                (guint)extra_data[18] |
                                ((guint)extra_data[19] << 8);
                            pmu_data->battery_disp_b_x100 =
                                (gint)(gint16)((guint16)extra_data[20] |
                                ((guint16)extra_data[21] << 8));
                            pmu_data->battery_chg_gain_x1000 =
                                (guint)extra_data[22] |
                                ((guint)extra_data[23] << 8);
                            pmu_data->battery_cur_trim_a_x1000 =
                                (guint)extra_data[24] |
                                ((guint)extra_data[25] << 8);
                            pmu_data->battery_cur_trim_b_ma =
                                (gint)(gint16)((guint16)extra_data[26] |
                                ((guint16)extra_data[27] << 8));
                            pmu_data->battery_soc_factor_valid = TRUE;
                        }

                        /* Remaining capacity / energy counters
                         * (fw >= RA2E1260719002):
                         *   [28..29] estimated remaining capacity (mAh)
                         *   [30..33] consumed energy (mWh)
                         *   [34..37] charged-in energy (mWh)
                         */
                        if(extra_data_len >= 38)
                        {
                            pmu_data->battery_remain_mah =
                                (guint)extra_data[28] |
                                ((guint)extra_data[29] << 8);
                            pmu_data->battery_consumed_mwh =
                                (guint)extra_data[30] |
                                ((guint)extra_data[31] << 8) |
                                ((guint)extra_data[32] << 16) |
                                ((guint)extra_data[33] << 24);
                            pmu_data->battery_charged_mwh =
                                (guint)extra_data[34] |
                                ((guint)extra_data[35] << 8) |
                                ((guint)extra_data[36] << 16) |
                                ((guint)extra_data[37] << 24);
                            pmu_data->battery_energy_valid = TRUE;
                        }

                        /* Explicit protocol version + health + time estimates
                         * (fw >= RA2E1260719003):
                         *   [38]     battery-info protocol version
                         *   [39]     health %% (0xFF = not learned yet)
                         *   [40..41] est. minutes to empty (0xFFFF = n/a)
                         *   [42..43] est. minutes to full (0xFFFF = n/a)
                         */
                        if(extra_data_len >= 44)
                        {
                            pmu_data->battery_proto_ver = extra_data[38];
                            pmu_data->battery_health_pct = extra_data[39];
                            pmu_data->battery_minutes_to_empty =
                                (guint)extra_data[40] |
                                ((guint)extra_data[41] << 8);
                            pmu_data->battery_minutes_to_full =
                                (guint)extra_data[42] |
                                ((guint)extra_data[43] << 8);
                            pmu_data->battery_proto_valid = TRUE;
                        }

                        /* Temperature-compensation diagnostics
                         * (fw >= RA2E1260719009, proto ver >= 7):
                         *   [44]     gauge temperature C (signed)
                         *   [45]     cold display-empty uplift x10 %%
                         *   [46..47] R_int temperature factor k(T) x1000
                         */
                        if(extra_data_len >= 48)
                        {
                            pmu_data->battery_gauge_temp_c =
                                (gint)(gint8)extra_data[44];
                            pmu_data->battery_temp_empty_extra_x10 =
                                extra_data[45];
                            pmu_data->battery_r_temp_factor_x1000 =
                                (guint)extra_data[46] |
                                ((guint)extra_data[47] << 8);
                            pmu_data->battery_temp_comp_valid = TRUE;
                        }

                        /* Loop parasitic resistance (fw >= RA2E1260721001,
                         * proto ver >= 8):
                         *   [48] parasitic resistance (mOhm): wiring/connector
                         *        + protection-board MOSFET, a board constant.
                         *        Cell-only R = internal_resistance_mohm - this.
                         */
                        if(extra_data_len >= 49)
                        {
                            pmu_data->battery_rint_parasitic_mohm =
                                extra_data[48];
                            pmu_data->battery_rint_parasitic_valid = TRUE;
                        }

                        /* MCU uptime diagnostics (fw >= RA2E1260721006,
                         * proto ver >= 9):
                         *   [49..52] seconds since MCU reset (incl. standby)
                         *   [53..56] seconds since last standby wake
                         *   [57..58] standby-entry count (saturating)
                         */
                        if(extra_data_len >= 59)
                        {
                            pmu_data->mcu_uptime_seconds =
                                (guint)extra_data[49] |
                                ((guint)extra_data[50] << 8) |
                                ((guint)extra_data[51] << 16) |
                                ((guint)extra_data[52] << 24);
                            pmu_data->mcu_since_wake_seconds =
                                (guint)extra_data[53] |
                                ((guint)extra_data[54] << 8) |
                                ((guint)extra_data[55] << 16) |
                                ((guint)extra_data[56] << 24);
                            pmu_data->mcu_sleep_count =
                                (guint)extra_data[57] |
                                ((guint)extra_data[58] << 8);
                            pmu_data->mcu_uptime_recv_time =
                                g_get_monotonic_time();
                            pmu_data->mcu_uptime_valid = TRUE;

                            /* Uptime went backwards => the MCU reset since the
                             * last poll. Firmware before RA2E1260726005 keeps
                             * the charge limit in RAM only and comes back at
                             * 100 (unlimited), so re-push the user's value or
                             * the pack quietly charges to full. Harmless on
                             * newer firmware that restores it from its own NV:
                             * it just re-sets the same number. */
                            if(pmu_data->mcu_uptime_prev_valid &&
                               pmu_data->mcu_uptime_seconds <
                               pmu_data->mcu_uptime_prev_seconds)
                            {
                                PCatManagerUserConfigData *uconfig_data;

                                g_message("MCU restart detected (uptime %us < "
                                    "%us), re-applying host-side settings.",
                                    pmu_data->mcu_uptime_seconds,
                                    pmu_data->mcu_uptime_prev_seconds);

                                uconfig_data =
                                    pcat_main_user_config_data_get();
                                if(uconfig_data!=NULL &&
                                   uconfig_data->charge_threshold!=0)
                                {
                                    pcat_pmu_manager_charge_threshold_set_interval(
                                        pmu_data,
                                        uconfig_data->charge_threshold);
                                }
                            }

                            pmu_data->mcu_uptime_prev_seconds =
                                pmu_data->mcu_uptime_seconds;
                            pmu_data->mcu_uptime_prev_valid = TRUE;
                        }

                        g_message("Battery info: capacity %umAh (nominal "
                            "%umAh), %u cycles, flags 0x%X, R_int %umOhm, "
                            "runtime %us, mid %umV",
                            pmu_data->battery_full_capacity_mah,
                            pmu_data->battery_nominal_capacity_mah,
                            pmu_data->battery_cycle_count,
                            pmu_data->battery_info_flags,
                            pmu_data->battery_internal_resistance_mohm,
                            pmu_data->battery_runtime_seconds,
                            pmu_data->battery_mid_voltage_mv);

                        break;
                    }
                    case PCAT_PMU_MANAGER_COMMAND_SOC_LOG_GET_ACK:
                    {
                        /* Reply header (12 bytes, little-endian), then n_rec
                         * packed 16-byte records:
                         *   [0..3]  seq_oldest -- oldest seq still in the ring
                         *   [4..7]  seq_next   -- next seq the MCU will write
                         *   [8]     log_ver    -- SOC_LOG_VERSION
                         *   [9]     rec_size   -- bytes per record
                         *   [10]    n_rec      -- records in this frame
                         *   [11]    reserved
                         */
                        guint32 seq_oldest, seq_next, seq, last_seq = 0;
                        guint log_ver, rec_size, n_rec, i;
                        const guint8 *p;
                        PCatPMUManagerSOCLogRecord rec;
                        gboolean stored_any = FALSE;

                        if(extra_data_len <
                            PCAT_PMU_MANAGER_SOC_LOG_HDR_LENGTH)
                        {
                            break;
                        }

                        seq_oldest = (guint32)extra_data[0] |
                            ((guint32)extra_data[1] << 8) |
                            ((guint32)extra_data[2] << 16) |
                            ((guint32)extra_data[3] << 24);
                        seq_next = (guint32)extra_data[4] |
                            ((guint32)extra_data[5] << 8) |
                            ((guint32)extra_data[6] << 16) |
                            ((guint32)extra_data[7] << 24);
                        log_ver = extra_data[8];
                        rec_size = extra_data[9];
                        n_rec = extra_data[10];

                        /* Refuse to guess at a record layout we do not know.
                         * A firmware that grows soc_log_rec_t must bump
                         * SOC_LOG_VERSION and be taught here; misparsing it
                         * into plausible-looking numbers would be worse than
                         * reporting nothing. */
                        if(rec_size!=PCAT_PMU_MANAGER_SOC_LOG_REC_SIZE)
                        {
                            g_warning("PMU SOC log record size %u is not the "
                                "expected %d, ignoring frame!", rec_size,
                                PCAT_PMU_MANAGER_SOC_LOG_REC_SIZE);
                            pmu_data->soc_log_drain_frames = 0;
                            break;
                        }
                        if(n_rec > PCAT_PMU_MANAGER_SOC_LOG_MAX_REC_PER_FRAME)
                        {
                            n_rec = PCAT_PMU_MANAGER_SOC_LOG_MAX_REC_PER_FRAME;
                        }
                        if(extra_data_len < PCAT_PMU_MANAGER_SOC_LOG_HDR_LENGTH +
                            n_rec * rec_size)
                        {
                            g_warning("PMU SOC log frame is short: %u bytes "
                                "for %u records!", (guint)extra_data_len,
                                n_rec);
                            pmu_data->soc_log_drain_frames = 0;
                            break;
                        }

                        /* A well-formed reply is the only proof the firmware
                         * has this feature at all. */
                        pmu_data->soc_log_supported = TRUE;
                        pmu_data->soc_log_seq_oldest = seq_oldest;
                        pmu_data->soc_log_seq_next = seq_next;
                        pmu_data->soc_log_version = log_ver;

                        /* The ring wrapped past our cursor while we were not
                         * looking: those records are gone for good, so skip
                         * the hole rather than asking for them forever. */
                        if(pmu_data->soc_log_next_wanted < seq_oldest)
                        {
                            g_message("PMU SOC log lost records %u..%u to ring "
                                "overwrite.", pmu_data->soc_log_next_wanted,
                                seq_oldest - 1);
                            pmu_data->soc_log_next_wanted = seq_oldest;
                        }

                        /* The MCU starts the frame at max(from_seq,
                         * seq_oldest), and from_seq is exactly the cursor we
                         * sent, so after the clamp above the first record is
                         * the cursor itself. */
                        seq = pmu_data->soc_log_next_wanted;

                        for(i=0;i<n_rec;i++)
                        {
                            p = extra_data +
                                PCAT_PMU_MANAGER_SOC_LOG_HDR_LENGTH +
                                i * rec_size;

                            pcat_pmu_manager_soc_log_record_parse(p, seq + i,
                                &rec);
                            g_array_append_val(pmu_data->soc_log_records, rec);

                            last_seq = seq + i;
                            stored_any = TRUE;
                        }

                        if(stored_any)
                        {
                            pmu_data->soc_log_next_wanted = last_seq + 1;

                            if(pmu_data->soc_log_records->len >
                                PCAT_PMU_MANAGER_SOC_LOG_HISTORY_MAX)
                            {
                                g_array_remove_range(pmu_data->soc_log_records,
                                    0, pmu_data->soc_log_records->len -
                                    PCAT_PMU_MANAGER_SOC_LOG_HISTORY_MAX);
                            }
                        }

                        /* Keep draining: one frame carries at most 4 records,
                         * so catching up takes several round trips. Stop when
                         * the MCU has nothing newer, when it returned an empty
                         * frame (otherwise a firmware reporting an unreachable
                         * seq_next would spin us forever), or when the frame
                         * budget for this drain runs out. */
                        if(stored_any &&
                            pmu_data->soc_log_next_wanted < seq_next &&
                            pmu_data->soc_log_drain_frames <
                            PCAT_PMU_MANAGER_SOC_LOG_MAX_DRAIN_FRAMES)
                        {
                            pmu_data->soc_log_drain_frames++;
                            pcat_pmu_manager_soc_log_get_interval(pmu_data,
                                pmu_data->soc_log_next_wanted);
                        }
                        else
                        {
                            pmu_data->soc_log_drain_frames = 0;
                        }

                        break;
                    }
                    default:
                    {
                        break;
                    }
                }
            }

            i += 9 + expect_len;
            used_size = i + 1;
        }
        else
        {
            used_size = i;
        }
    }

    if(used_size > 0)
    {
        g_byte_array_remove_range(pmu_data->dev_read_buffer, 0, used_size);
    }
}

static gboolean pcat_pmu_pm_dev_read_watch_func(GIOChannel *source,
    GIOCondition condition, gpointer user_data)
{
    PCatPMUManagerData *pmu_data = (PCatPMUManagerData *)user_data;
    gssize rsize;
    guint8 buffer[4096];

    while((rsize=read(pmu_data->dev_fd, buffer, 4096))>0)
    {
        g_byte_array_append(pmu_data->dev_read_buffer, buffer, rsize);
        if(pmu_data->dev_read_buffer->len > 131072)
        {
            g_byte_array_remove_range(pmu_data->dev_read_buffer, 0,
                pmu_data->dev_read_buffer->len - 65536);
        }

        pcat_pmu_pm_dev_read_data_parse(pmu_data);
    }

    if(rsize < 0)
    {
        if(errno!=EAGAIN)
        {
            g_warning("Read PM device with error %s!", strerror(errno));

            pcat_pmu_pm_dev_close(pmu_data);
        }
    }

    return TRUE;
}

static gboolean pcat_pmu_pm_dev_open(PCatPMUManagerData *pmu_data)
{
    int fd;
    GIOChannel *channel;

    fd = open(PCAT_PMU_MANAGER_PM_DEV, O_RDWR | O_NDELAY);
    if(fd < 0)
    {
        g_warning("Failed to open PM device %s", strerror(errno));

        return FALSE;
    }

    if(flock(fd, LOCK_EX)!=0)
    {
        g_warning("Failed to lock PM device %s, maybe "
            "another process using this device!", strerror(errno));
        close(fd);

        return FALSE;
    }

    channel = g_io_channel_unix_new(fd);
    if(channel==NULL)
    {
        g_warning("Cannot open channel for PM device!");
        close(fd);

        return FALSE;
    }
    g_io_channel_set_flags(channel, G_IO_FLAG_NONBLOCK, NULL);

    if(pmu_data->dev_write_source > 0)
    {
        g_source_remove(pmu_data->dev_write_source);
        pmu_data->dev_write_source = 0;
    }

    if(pmu_data->dev_read_source > 0)
    {
        g_source_remove(pmu_data->dev_read_source);
        pmu_data->dev_read_source = 0;
    }
    if(pmu_data->dev_channel!=NULL)
    {
        g_io_channel_unref(pmu_data->dev_channel);
    }
    if(pmu_data->dev_fd > 0)
    {
        close(pmu_data->dev_fd);
        pmu_data->dev_fd = -1;
    }

    pmu_data->dev_fd = fd;
    pmu_data->dev_channel = channel;

    pmu_data->dev_read_source = g_io_add_watch(channel,
        G_IO_IN, pcat_pmu_pm_dev_read_watch_func, pmu_data);

    g_message("Open PM device successfully.");

    return TRUE;
}

static void pcat_pmu_pm_dev_close(PCatPMUManagerData *pmu_data)
{
    if(pmu_data->dev_write_source > 0)
    {
        g_source_remove(pmu_data->dev_write_source);
        pmu_data->dev_write_source = 0;
    }

    if(pmu_data->dev_read_source > 0)
    {
        g_source_remove(pmu_data->dev_read_source);
        pmu_data->dev_read_source = 0;
    }

    if(pmu_data->dev_channel!=NULL)
    {
        g_io_channel_unref(pmu_data->dev_channel);
        pmu_data->dev_channel = NULL;
    }

    if(pmu_data->dev_fd > 0)
    {
        flock(pmu_data->dev_fd, LOCK_UN);
        close(pmu_data->dev_fd);
        pmu_data->dev_fd = -1;
    }
}

static gboolean pcat_pmu_manager_check_timeout_func(gpointer user_data)
{
    PCatPMUManagerData *pmu_data = (PCatPMUManagerData *)user_data;
    const PCatManagerMainConfigData *config_data;
    const PCatManagerUserConfigData *uconfig_data;
    const PCatManagerPowerScheduleData *sdata;
    guint i;
    GDateTime *dt;
    gboolean need_action = FALSE;
    guint dow;
    gint64 now;
    guint modem_power_usage;
    guint shutdown_voltage = 0;
    guint charge_detection_threshold = 4200;
    static guint dev_reopen_wait = 0;
    static guint battery_info_refresh_count = 0;
    /* Starts at the trigger value so the first drain happens on the first tick:
     * the interesting records are the ones written while the host was off, and
     * they are already in the ring waiting when this daemon starts. */
    static guint soc_log_refresh_count = 60;

    /* The PM device may be missing at startup (driver not loaded yet) or
     * closed after an I/O error; retry opening it periodically instead
     * of staying dead until restart. */
    if(pmu_data->dev_channel==NULL)
    {
        if(dev_reopen_wait > 0)
        {
            dev_reopen_wait--;
        }
        else
        {
            dev_reopen_wait = 10;
            pcat_pmu_pm_dev_open(pmu_data);
        }
    }

    pcat_pmu_pm_status_get(pmu_data);

    /* Refresh battery info every 5 minutes. Capacity is only re-learned after a
     * full discharge and the cycle count ticks about once a day, so this is
     * cheap, but it must not be a fetch-once-at-startup value or it would go
     * stale until the daemon restarts. */
    battery_info_refresh_count++;
    if(battery_info_refresh_count >= 300)
    {
        battery_info_refresh_count = 0;
        pcat_pmu_manager_battery_info_get_interval(pmu_data);

        /* Re-query the charge limit on the same cadence: the MCU is the
         * source of truth (keeps it across host reboots), and without a
         * periodic re-read the cache only refreshed at daemon startup. */
        pcat_pmu_manager_charge_threshold_get_interval(pmu_data);
    }

    /* A charge-threshold set whose confirmation was held back (see the
     * CHARGE_THRESHOLD_GET_ACK handler): read the MCU once more now that it
     * has had time to apply it, and take whatever it says. */
    if(pmu_data->charge_threshold_set_timestamp!=0 &&
        g_get_monotonic_time() > pmu_data->charge_threshold_set_timestamp +
        PCAT_PMU_MANAGER_CHARGE_THRESHOLD_SETTLE_TIME)
    {
        pmu_data->charge_threshold_set_timestamp = 0;
        pcat_pmu_manager_charge_threshold_get_interval(pmu_data);
    }

    /* Re-sync the MCU RTC daily. The RA2E1's LOCO drifts minutes per month,
     * and the schedule engine compares wall-clock minutes against it; without
     * a periodic correction a long-uptime box slides its LED window. Only on
     * engine-capable firmware -- legacy RTC consumers are not ours to move. */
    if(pmu_data->date_time_sync_timestamp > 0 &&
        g_get_monotonic_time() - pmu_data->date_time_sync_timestamp >
        (gint64)24 * 3600 * 1000000 &&
        pcat_pmu_manager_fw_has_io_schedule(pmu_data))
    {
        pcat_pmu_manager_date_time_sync_internal(pmu_data);
    }

    /* Drain the SOC diagnostic ring every 60s. The MCU only has 32 slots and
     * writes a heartbeat every 60s while the host is up, so roughly half an
     * hour of slack -- but anchors write a pre/post pair each, and those pairs
     * are the whole point of the log, so do not let the margin get thin. When
     * there is nothing new the MCU answers with an empty frame, which is one
     * short exchange per minute. */
    soc_log_refresh_count++;
    if(soc_log_refresh_count >= 60)
    {
        soc_log_refresh_count = 0;
        pcat_pmu_manager_soc_log_refresh();
    }

    config_data = pcat_main_config_data_get();

    if(config_data->pm_battery_charge_detection_threshold > 0)
    {
        charge_detection_threshold =
            config_data->pm_battery_charge_detection_threshold;
    }

    now = g_get_monotonic_time();
    if(pmu_data->last_charger_voltage >= charge_detection_threshold)
    {
        pmu_data->charger_on_auto_start_last_timestamp = now;
    }

    if(!pmu_data->shutdown_request)
    {
        uconfig_data = pcat_main_user_config_data_get();
        if(uconfig_data->charger_on_auto_start)
        {
            if((pmu_data->power_on_event==3 || pmu_data->power_on_event==4) &&
               now > pmu_data->charger_on_auto_start_last_timestamp +
               (gint64)uconfig_data->charger_on_auto_start_timeout * 1000000L)
            {
                pcat_pmu_poweroff_request(pmu_data);
                pmu_data->shutdown_planned = TRUE;
            }
        }
        else if(uconfig_data->power_schedule_data!=NULL &&
            !pmu_data->shutdown_planned)
        {
            dt = g_date_time_new_now_utc();

            for(i=0;i<uconfig_data->power_schedule_data->len;i++)
            {
                sdata = g_ptr_array_index(
                    uconfig_data->power_schedule_data, i);

                if(!sdata->enabled || sdata->action)
                {
                    continue;
                }

                if(!(sdata->enable_bits &
                    PCAT_MANAGER_POWER_SCHEDULE_ENABLE_MINUTE))
                {
                    continue;
                }

                if(sdata->enable_bits &
                    PCAT_MANAGER_POWER_SCHEDULE_ENABLE_YEAR)
                {
                    if(g_date_time_get_year(dt)==sdata->year &&
                       g_date_time_get_month(dt)==sdata->month &&
                       g_date_time_get_day_of_month(dt)==sdata->day &&
                       g_date_time_get_hour(dt)==sdata->hour &&
                       g_date_time_get_minute(dt)==sdata->minute)
                    {
                        need_action = TRUE;
                    }
                }
                else if(sdata->enable_bits &
                    PCAT_MANAGER_POWER_SCHEDULE_ENABLE_MONTH)
                {
                    if(g_date_time_get_month(dt)==sdata->month &&
                       g_date_time_get_day_of_month(dt)==sdata->day &&
                       g_date_time_get_hour(dt)==sdata->hour &&
                       g_date_time_get_minute(dt)==sdata->minute)
                    {
                        need_action = TRUE;
                    }
                }
                else if(sdata->enable_bits &
                    PCAT_MANAGER_POWER_SCHEDULE_ENABLE_DAY)
                {
                    if(g_date_time_get_day_of_month(dt)==sdata->day &&
                       g_date_time_get_hour(dt)==sdata->hour &&
                       g_date_time_get_minute(dt)==sdata->minute)
                    {
                        need_action = TRUE;
                    }
                }
                else if(sdata->enable_bits &
                    PCAT_MANAGER_POWER_SCHEDULE_ENABLE_DOW)
                {
                    dow = g_date_time_get_day_of_week(dt) % 7;

                    if(((sdata->dow_bits >> dow) & 1) &&
                       g_date_time_get_hour(dt)==sdata->hour &&
                       g_date_time_get_minute(dt)==sdata->minute)
                    {
                        need_action = TRUE;

                    }
                }
                else if(sdata->enable_bits &
                    PCAT_MANAGER_POWER_SCHEDULE_ENABLE_HOUR)
                {
                    if(g_date_time_get_hour(dt)==sdata->hour &&
                       g_date_time_get_minute(dt)==sdata->minute)
                    {
                        need_action = TRUE;
                    }
                }
                else
                {
                    if(g_date_time_get_minute(dt)==sdata->minute)
                    {
                        need_action = TRUE;
                    }
                }

                if(need_action)
                {
                    pcat_pmu_poweroff_request(pmu_data);
                    pmu_data->shutdown_planned = TRUE;
                }
            }

            g_date_time_unref(dt);
        }
    }

    modem_power_usage = pcat_modem_manager_device_power_usage_get();

    if(pmu_data->modem_power_usage!=modem_power_usage)
    {
        switch(modem_power_usage)
        {
            case 2:
            {
                shutdown_voltage = config_data->pm_auto_shutdown_voltage_5g;
                break;
            }
            case 1:
            {
                shutdown_voltage = config_data->pm_auto_shutdown_voltage_lte;
                break;
            }
            default:
            {
                shutdown_voltage =
                    config_data->pm_auto_shutdown_voltage_general;
                break;
            }
        }

        pmu_data->modem_power_usage = modem_power_usage;
        pcat_pmu_manager_voltage_threshold_set_interval(pmu_data,
            0, 0, 0, 0, 0, shutdown_voltage, 0, 0);

        g_message("Detected modem power usage level %u, "
            "set shutdown voltage to %u.", modem_power_usage,
            shutdown_voltage);
    }

    if(pmu_data->dev_channel!=NULL &&
       pmu_data->dev_write_source==0 &&
       pmu_data->dev_write_current_command_data==NULL &&
       !g_queue_is_empty(pmu_data->dev_write_command_queue))
    {
        pmu_data->dev_write_source = g_io_add_watch(
            pmu_data->dev_channel, G_IO_OUT,
            pcat_pmu_pm_dev_write_watch_func, pmu_data);
    }

    if(pmu_data->dev_channel!=NULL &&
       pmu_data->dev_write_source==0 &&
       pmu_data->dev_write_current_command_data!=NULL &&
        (pmu_data->dev_write_current_command_data->firstrun ||
        now > pmu_data->dev_write_current_command_data->timestamp +
        PCAT_PMU_MANAGER_COMMAND_TIMEOUT))
    {
        pmu_data->dev_write_source = g_io_add_watch(
            pmu_data->dev_channel, G_IO_OUT,
            pcat_pmu_pm_dev_write_watch_func, pmu_data);
    }

    return TRUE;
}

gboolean pcat_pmu_manager_init()
{
    const PCatManagerMainConfigData *config_data;
    const PCatManagerUserConfigData *uconfig_data;
    guint i;
    gboolean valid;
    guint tmp;
    GDir *hwmon_dir;
    const gchar *hwmon_dname;
    gchar *hwmon_name_file;
    gchar hwmon_name[64] = {0};
    FILE *hwmon_name_fp;

    if(g_pcat_pmu_manager_data.initialized)
    {
        return TRUE;
    }

    g_pcat_pmu_manager_data.shutdown_request = FALSE;
    g_pcat_pmu_manager_data.charger_on_auto_start_last_timestamp =
        g_get_monotonic_time();
    g_pcat_pmu_manager_data.power_on_event = 0;

    if(g_pcat_pmu_manager_data.soc_log_records==NULL)
    {
        g_pcat_pmu_manager_data.soc_log_records = g_array_new(FALSE, FALSE,
            sizeof(PCatPMUManagerSOCLogRecord));
    }

    g_mkdir_with_parents(PCAT_PMU_MANAGER_STATEFS_BATTERY_PATH, 0755);

    g_pcat_pmu_manager_data.dev_read_buffer = g_byte_array_new();
    g_pcat_pmu_manager_data.dev_write_command_queue = g_queue_new();
    g_pcat_pmu_manager_data.dev_write_current_command_data = NULL;
    g_pcat_pmu_manager_data.status_led_v2_state = TRUE;
    g_pcat_pmu_manager_data.beeper_state = TRUE;
    g_pcat_pmu_manager_data.charge_threshold = 100;

    if(!pcat_pmu_pm_dev_open(&g_pcat_pmu_manager_data))
    {
        g_warning("Failed to open PMU PM device! Try it later....");
    }

    for(i=0;i<11;i++)
    {
        g_pcat_pmu_manager_data.battery_discharge_table_normal[i] =
            g_pat_pmu_manager_battery_discharge_table_normal[i];
        g_pcat_pmu_manager_data.battery_discharge_table_5g[i] =
            g_pat_pmu_manager_battery_discharge_table_5g[i];
        g_pcat_pmu_manager_data.battery_charge_table[i] =
            g_pat_pmu_manager_battery_charge_table[i];
    }

    config_data = pcat_main_config_data_get();

    valid = TRUE;
    tmp = config_data->pm_battery_discharge_table_normal[0];
    for(i=1;i<11;i++)
    {
        if(tmp <= config_data->pm_battery_discharge_table_normal[i])
        {
            valid = FALSE;
            break;
        }
        tmp = config_data->pm_battery_discharge_table_normal[i];
    }
    if(valid)
    {
        for(i=0;i<11;i++)
        {
            g_pcat_pmu_manager_data.battery_discharge_table_normal[i] =
                config_data->pm_battery_discharge_table_normal[i];
        }
    }

    valid = TRUE;
    tmp = config_data->pm_battery_discharge_table_5g[0];
    for(i=1;i<11;i++)
    {
        if(tmp <= config_data->pm_battery_discharge_table_5g[i])
        {
            valid = FALSE;
            break;
        }
        tmp = config_data->pm_battery_discharge_table_5g[i];
    }
    if(valid)
    {
        for(i=0;i<11;i++)
        {
            g_pcat_pmu_manager_data.battery_discharge_table_5g[i] =
                config_data->pm_battery_discharge_table_5g[i];
        }
    }

    valid = TRUE;
    tmp = config_data->pm_battery_charge_table[0];
    for(i=1;i<11;i++)
    {
        if(tmp <= config_data->pm_battery_charge_table[i])
        {
            valid = FALSE;
            break;
        }
        tmp = config_data->pm_battery_charge_table[i];
    }
    if(valid)
    {
        for(i=0;i<11;i++)
        {
            g_pcat_pmu_manager_data.battery_charge_table[i] =
                config_data->pm_battery_charge_table[i];
        }
    }

    hwmon_dir = g_dir_open("/sys/class/hwmon", 0, NULL);
    if(hwmon_dir!=NULL)
    {
        while((hwmon_dname=g_dir_read_name(hwmon_dir))!=NULL)
        {
            hwmon_name_file = g_build_filename("/sys/class/hwmon",
                hwmon_dname, "name", NULL);
            hwmon_name_fp = fopen(hwmon_name_file, "r");
            g_free(hwmon_name_file);

            if(hwmon_name_fp!=NULL)
            {
                fread(hwmon_name, 63, 1, hwmon_name_fp);

                if(g_str_has_prefix(hwmon_name, "pcat_pm_hwmon_temp_mb"))
                {
                    g_pcat_pmu_manager_data.board_hwmon_device_path =
                        g_build_filename("/sys/class/hwmon", hwmon_dname,
                        "temp1_input", NULL);
                }

                fclose(hwmon_name_fp);
            }

            if(g_pcat_pmu_manager_data.board_hwmon_device_path!=NULL)
            {
                break;
            }
        }

        g_dir_close(hwmon_dir);
    }

    g_pcat_pmu_manager_data.check_timeout_id = g_timeout_add_seconds(1,
        pcat_pmu_manager_check_timeout_func, &g_pcat_pmu_manager_data);

    g_pcat_pmu_manager_data.initialized = TRUE;

    pcat_pmu_manager_schedule_time_update_internal(&g_pcat_pmu_manager_data);

    uconfig_data = pcat_main_user_config_data_get();

    pcat_pmu_manager_charger_on_auto_start_internal(&g_pcat_pmu_manager_data,
        uconfig_data->charger_on_auto_start);
    pcat_pmu_manager_voltage_threshold_set_interval(&g_pcat_pmu_manager_data,
        0, 0, 0, 0, 0, config_data->pm_auto_shutdown_voltage_general, 0, 0);
    pcat_pmu_manager_pmu_fw_version_get_internal(&g_pcat_pmu_manager_data);
    pcat_pmu_manager_pmu_hw_version_get_internal(&g_pcat_pmu_manager_data);
    pcat_pmu_manager_power_on_event_get_internal(&g_pcat_pmu_manager_data);
    pcat_pmu_manager_status_led_beeper_v2_get_interval(
        &g_pcat_pmu_manager_data);
    pcat_pmu_manager_power_on_mode_v2_get_interval(&g_pcat_pmu_manager_data);
    /* Re-assert the user's charge limit before reading it back: if the MCU
     * restarted while the daemon was down (or its firmware keeps the limit in
     * RAM only, pre-RA2E1260726005), it is sitting at 100 = unlimited and the
     * read alone would just cache that wrong value. Skipped when the user has
     * never set a limit, so we don't override an MCU that knows better. */
    if(uconfig_data!=NULL && uconfig_data->charge_threshold!=0)
    {
        /* Report the user's limit from the first moment as well. The cache
         * started at 100 and only changed when the MCU answered the read
         * below, several seconds into the start, so charge-threshold-get
         * said 100 for a limit that was 85 in the config and in the MCU. */
        g_pcat_pmu_manager_data.charge_threshold =
            pcat_pmu_manager_charge_threshold_clamp(
            uconfig_data->charge_threshold);
        g_pcat_pmu_manager_data.charge_threshold_set_timestamp =
            g_get_monotonic_time();
        pcat_pmu_manager_charge_threshold_set_interval(
            &g_pcat_pmu_manager_data, uconfig_data->charge_threshold);
    }
    pcat_pmu_manager_charge_threshold_get_interval(&g_pcat_pmu_manager_data);
    pcat_pmu_manager_battery_info_get_interval(&g_pcat_pmu_manager_data);

    return TRUE;
}

void pcat_pmu_manager_uninit()
{
    if(!g_pcat_pmu_manager_data.initialized)
    {
        return;
    }

    if(g_pcat_pmu_manager_data.check_timeout_id > 0)
    {
        g_source_remove(g_pcat_pmu_manager_data.check_timeout_id);
        g_pcat_pmu_manager_data.check_timeout_id = 0;
    }

    pcat_pmu_pm_dev_close(&g_pcat_pmu_manager_data);

    if(g_pcat_pmu_manager_data.dev_write_current_command_data!=NULL)
    {
        pcat_pmu_manager_command_data_free(
            g_pcat_pmu_manager_data.dev_write_current_command_data);
        g_pcat_pmu_manager_data.dev_write_current_command_data = NULL;
    }
    if(g_pcat_pmu_manager_data.dev_write_command_queue!=NULL)
    {
        g_queue_free_full(g_pcat_pmu_manager_data.dev_write_command_queue,
            (GDestroyNotify)pcat_pmu_manager_command_data_free);
        g_pcat_pmu_manager_data.dev_write_command_queue = NULL;
    }

    if(g_pcat_pmu_manager_data.soc_log_records!=NULL)
    {
        g_array_unref(g_pcat_pmu_manager_data.soc_log_records);
        g_pcat_pmu_manager_data.soc_log_records = NULL;
    }

    if(g_pcat_pmu_manager_data.dev_read_buffer!=NULL)
    {
        g_byte_array_unref(g_pcat_pmu_manager_data.dev_read_buffer);
        g_pcat_pmu_manager_data.dev_read_buffer = NULL;
    }

    if(g_pcat_pmu_manager_data.pmu_fw_version!=NULL)
    {
        g_free(g_pcat_pmu_manager_data.pmu_fw_version);
        g_pcat_pmu_manager_data.pmu_fw_version = NULL;
    }

    if(g_pcat_pmu_manager_data.pmu_hw_version!=NULL)
    {
        g_free(g_pcat_pmu_manager_data.pmu_hw_version);
        g_pcat_pmu_manager_data.pmu_hw_version = NULL;
    }

    if(g_pcat_pmu_manager_data.board_hwmon_device_path!=NULL)
    {
        g_free(g_pcat_pmu_manager_data.board_hwmon_device_path);
        g_pcat_pmu_manager_data.board_hwmon_device_path = NULL;
    }

    g_pcat_pmu_manager_data.initialized = FALSE;
}

gboolean pcat_pmu_manager_pmu_status_get(guint *battery_voltage,
    guint *charger_voltage, gboolean *on_battery, guint *battery_percentage)
{
    if(!g_pcat_pmu_manager_data.initialized)
    {
        return FALSE;
    }

    if(battery_voltage!=NULL)
    {
        *battery_voltage = g_pcat_pmu_manager_data.last_battery_voltage;
    }
    if(charger_voltage!=NULL)
    {
        *charger_voltage = g_pcat_pmu_manager_data.last_charger_voltage;
    }
    if(on_battery!=NULL)
    {
        *on_battery = g_pcat_pmu_manager_data.last_on_battery_state;
    }
    if(battery_percentage!=NULL)
    {
        *battery_percentage = g_pcat_pmu_manager_data.last_battery_percentage;
    }

    return TRUE;
}

void pcat_pmu_manager_schedule_time_update()
{
    if(!g_pcat_pmu_manager_data.initialized)
    {
        return;
    }

    pcat_pmu_manager_schedule_time_update_internal(&g_pcat_pmu_manager_data);
}

void pcat_pmu_manager_charger_on_auto_start(gboolean state)
{
    if(!g_pcat_pmu_manager_data.initialized)
    {
        return;
    }

    pcat_pmu_manager_charger_on_auto_start_internal(&g_pcat_pmu_manager_data,
        state);
}

void pcat_pmu_manager_net_status_led_setup(guint on_time, guint off_time,
    guint repeat)
{
    if(!g_pcat_pmu_manager_data.initialized)
    {
        return;
    }

    pcat_pmu_manager_net_status_led_setup_internal(&g_pcat_pmu_manager_data,
        on_time, off_time, repeat);
}

const gchar *pcat_pmu_manager_pmu_fw_version_get()
{
    return g_pcat_pmu_manager_data.pmu_fw_version;
}

const gchar *pcat_pmu_manager_pmu_hw_version_get()
{
    return g_pcat_pmu_manager_data.pmu_hw_version;
}

void pcat_pmu_manager_date_time_sync()
{
    if(!g_pcat_pmu_manager_data.initialized)
    {
        return;
    }

    /* Guarded even on explicit request: a UTC RTC is only known-safe where
     * the schedule engine defines the time base. On older firmware this is
     * a silent no-op, exactly like the schedule commands themselves. */
    if(!pcat_pmu_manager_fw_has_io_schedule(&g_pcat_pmu_manager_data))
    {
        return;
    }

    pcat_pmu_manager_date_time_sync_internal(&g_pcat_pmu_manager_data);
}

gboolean pcat_pmu_manager_io_schedule_set(const guint8 *sched)
{
    if(!g_pcat_pmu_manager_data.initialized || sched==NULL)
    {
        return FALSE;
    }

    pcat_pmu_manager_io_schedule_set_internal(&g_pcat_pmu_manager_data,
        sched);

    return TRUE;
}

void pcat_pmu_manager_io_schedule_refresh()
{
    if(!g_pcat_pmu_manager_data.initialized)
    {
        return;
    }

    pcat_pmu_manager_io_schedule_get_internal(&g_pcat_pmu_manager_data);
}

gboolean pcat_pmu_manager_io_schedule_snapshot_get(guint8 *snapshot,
    gboolean *supported)
{
    if(supported!=NULL)
    {
        *supported = g_pcat_pmu_manager_data.io_schedule_supported;
    }

    if(!g_pcat_pmu_manager_data.io_schedule_valid)
    {
        return FALSE;
    }

    if(snapshot!=NULL)
    {
        memcpy(snapshot, g_pcat_pmu_manager_data.io_schedule_data,
            PCAT_PMU_MANAGER_IO_SCHEDULE_GET_LEN);
    }

    return TRUE;
}

gint64 pcat_pmu_manager_charger_on_auto_start_last_timestamp_get()
{
    return g_pcat_pmu_manager_data.charger_on_auto_start_last_timestamp;
}

void pcat_pmu_manager_voltage_threshold_set(guint led_vh, guint led_vm,
    guint led_vl, guint startup_voltage, guint charger_voltage,
    guint shutdown_voltage, guint led_work_vl, guint charger_fast_voltage)
{
    if(!g_pcat_pmu_manager_data.initialized)
    {
        return;
    }

    pcat_pmu_manager_voltage_threshold_set_interval(&g_pcat_pmu_manager_data,
        led_vh, led_vm, led_vl, startup_voltage, charger_voltage,
        shutdown_voltage, led_work_vl, charger_fast_voltage);
}

gint pcat_pmu_manager_board_temp_get()
{
    return g_pcat_pmu_manager_data.board_temp;
}

void pcat_pmu_manager_status_led_v2_state_set(gboolean state)
{
    g_pcat_pmu_manager_data.status_led_v2_state = state;

    pcat_pmu_manager_status_led_beeper_v2_set_interval(
        &g_pcat_pmu_manager_data, g_pcat_pmu_manager_data.status_led_v2_state,
        g_pcat_pmu_manager_data.beeper_state);
}

gboolean pcat_pmu_manager_status_led_v2_state_get()
{
    return g_pcat_pmu_manager_data.status_led_v2_state;
}

void pcat_pmu_manager_beeper_state_set(gboolean state)
{
    g_pcat_pmu_manager_data.beeper_state = state;

    pcat_pmu_manager_status_led_beeper_v2_set_interval(
        &g_pcat_pmu_manager_data, g_pcat_pmu_manager_data.status_led_v2_state,
        g_pcat_pmu_manager_data.beeper_state);
}

gboolean pcat_pmu_manager_beeper_state_get()
{
    return g_pcat_pmu_manager_data.beeper_state;
}

gboolean pcat_pmu_manager_beeper_play(const guint16 *tone_hz,
    const guint16 *tone_ms, guint step_count, gboolean loop)
{
    GByteArray *payload;
    guint i;
    guint16 sv;
    guint8 loop_mode;

    /* Each step is 4 bytes (frequency + duration, both LE u16) followed by a
     * single loop_mode byte. The MCU rejects sequences with no steps or more
     * than it can store, so bail out early on an empty request. */
    if(tone_hz==NULL || tone_ms==NULL || step_count==0)
    {
        return FALSE;
    }

    payload = g_byte_array_new();

    for(i=0;i<step_count;i++)
    {
        sv = GUINT16_TO_LE(tone_hz[i]);
        g_byte_array_append(payload, (const guint8 *)&sv, 2);

        sv = GUINT16_TO_LE(tone_ms[i]);
        g_byte_array_append(payload, (const guint8 *)&sv, 2);
    }

    /* MCU wire semantics are inverted from this API: loop_mode 0 repeats the
     * sequence forever, 1 plays it once. */
    loop_mode = loop ? 0 : 1;
    g_byte_array_append(payload, &loop_mode, 1);

    pcat_pmu_pm_dev_write_data_request(&g_pcat_pmu_manager_data,
        PCAT_PMU_MANAGER_COMMAND_USER_BEEP_PLAY, payload->data, payload->len,
        TRUE);

    g_byte_array_unref(payload);

    return TRUE;
}

gboolean pcat_pmu_manager_raw_command_send(guint16 command,
    const guint8 *payload, guint16 payload_len, gboolean need_ack)
{
    if(payload_len > 0 && payload==NULL)
    {
        return FALSE;
    }

    /* pcat_pmu_pm_dev_write_data_request() silently drops the payload and sends
     * a bare command when the length exceeds this, which would look like a
     * success to the caller. Reject it here instead. */
    if(payload_len > 65532)
    {
        return FALSE;
    }

    pcat_pmu_pm_dev_write_data_request(&g_pcat_pmu_manager_data, command,
        payload, payload_len, need_ack);

    return TRUE;
}

void pcat_pmu_manager_power_on_mode_v2_state_set(gboolean state)
{
    g_pcat_pmu_manager_data.power_on_mode_v2_state = state;

    pcat_pmu_manager_power_on_mode_v2_set_interval(
        &g_pcat_pmu_manager_data, state);
}

gboolean pcat_pmu_manager_power_on_mode_v2_state_get()
{
    return g_pcat_pmu_manager_data.power_on_mode_v2_state;
}

void pcat_pmu_manager_charge_threshold_set(guint threshold)
{
    PCatManagerUserConfigData *uconfig_data;

    /* What is sent to the MCU and what it will report back: the clamped
     * value, not the raw request. */
    g_pcat_pmu_manager_data.charge_threshold =
        pcat_pmu_manager_charge_threshold_clamp(threshold);
    g_pcat_pmu_manager_data.charge_threshold_set_timestamp =
        g_get_monotonic_time();

    pcat_pmu_manager_charge_threshold_set_interval(
        &g_pcat_pmu_manager_data, threshold);

    /* Mirror to the host config so the limit survives an MCU reset even on
     * firmware that keeps it in RAM only (before RA2E1260726005). Without
     * this the user's cap silently reverts to 100 and the pack charges to
     * full. See the restart re-apply in the battery-info ACK handler. */
    uconfig_data = pcat_main_user_config_data_get();
    if(uconfig_data!=NULL && uconfig_data->charge_threshold!=threshold)
    {
        uconfig_data->charge_threshold = threshold;
        uconfig_data->dirty = TRUE;
        pcat_main_user_config_data_sync();
    }
}

guint pcat_pmu_manager_charge_threshold_get()
{
    return g_pcat_pmu_manager_data.charge_threshold;
}

void pcat_pmu_manager_charge_threshold_refresh()
{
    /* Async re-query of the MCU's actual limit; the ACK lands in the cache
     * that pcat_pmu_manager_charge_threshold_get() reads. Clients fire this
     * and read again shortly after to converge on the real value.
     * NOTE: the MCU is the source of truth for the *current* value, but it is
     * not durable storage on firmware before RA2E1260726005 -- there the limit
     * lives in RAM and resets to 100. That is why the host mirrors it in
     * user config and re-applies it on MCU restart; do not "simplify" this
     * back to a read-only cache. */
    if(!g_pcat_pmu_manager_data.initialized)
    {
        return;
    }

    pcat_pmu_manager_charge_threshold_get_interval(&g_pcat_pmu_manager_data);
}

gboolean pcat_pmu_manager_battery_info_get(guint *full_capacity_mah,
    guint *cycle_count, guint *nominal_capacity_mah, guint *flags)
{
    if(!g_pcat_pmu_manager_data.battery_info_valid)
    {
        return FALSE;
    }

    if(full_capacity_mah!=NULL)
    {
        *full_capacity_mah = g_pcat_pmu_manager_data.battery_full_capacity_mah;
    }
    if(cycle_count!=NULL)
    {
        *cycle_count = g_pcat_pmu_manager_data.battery_cycle_count;
    }
    if(nominal_capacity_mah!=NULL)
    {
        *nominal_capacity_mah =
            g_pcat_pmu_manager_data.battery_nominal_capacity_mah;
    }
    if(flags!=NULL)
    {
        *flags = g_pcat_pmu_manager_data.battery_info_flags;
    }

    return TRUE;
}

gboolean pcat_pmu_manager_battery_info_ext_get(
    guint *internal_resistance_mohm, guint *runtime_seconds,
    guint *parasitic_mohm, gboolean *parasitic_valid)
{
    if(!g_pcat_pmu_manager_data.battery_info_ext_valid)
    {
        return FALSE;
    }

    if(internal_resistance_mohm!=NULL)
    {
        *internal_resistance_mohm =
            g_pcat_pmu_manager_data.battery_internal_resistance_mohm;
    }
    if(runtime_seconds!=NULL)
    {
        *runtime_seconds = g_pcat_pmu_manager_data.battery_runtime_seconds;
    }

    /* Parasitic resistance arrives in a later (v8) payload than the ext block,
     * so it has its own validity: report it only when the firmware sent it. */
    if(parasitic_valid!=NULL)
    {
        *parasitic_valid =
            g_pcat_pmu_manager_data.battery_rint_parasitic_valid;
    }
    if(parasitic_mohm!=NULL &&
        g_pcat_pmu_manager_data.battery_rint_parasitic_valid)
    {
        *parasitic_mohm =
            g_pcat_pmu_manager_data.battery_rint_parasitic_mohm;
    }

    return TRUE;
}

gboolean pcat_pmu_manager_battery_mid_voltage_get(guint *mid_voltage_mv)
{
    if(!g_pcat_pmu_manager_data.battery_mid_voltage_valid)
    {
        return FALSE;
    }

    if(mid_voltage_mv!=NULL)
    {
        *mid_voltage_mv = g_pcat_pmu_manager_data.battery_mid_voltage_mv;
    }

    return TRUE;
}

gboolean pcat_pmu_manager_battery_soc_factor_get(guint *soc_raw_x10,
    guint *soc_empty_pct, guint *disp_a_x1000, gint *disp_b_x100,
    guint *chg_gain_x1000, guint *cur_trim_a_x1000, gint *cur_trim_b_ma)
{
    if(!g_pcat_pmu_manager_data.battery_soc_factor_valid)
    {
        return FALSE;
    }

    if(soc_raw_x10!=NULL)
    {
        *soc_raw_x10 = g_pcat_pmu_manager_data.battery_soc_raw_x10;
    }
    if(soc_empty_pct!=NULL)
    {
        *soc_empty_pct = g_pcat_pmu_manager_data.battery_soc_empty_pct;
    }
    if(disp_a_x1000!=NULL)
    {
        *disp_a_x1000 = g_pcat_pmu_manager_data.battery_disp_a_x1000;
    }
    if(disp_b_x100!=NULL)
    {
        *disp_b_x100 = g_pcat_pmu_manager_data.battery_disp_b_x100;
    }
    if(chg_gain_x1000!=NULL)
    {
        *chg_gain_x1000 = g_pcat_pmu_manager_data.battery_chg_gain_x1000;
    }
    if(cur_trim_a_x1000!=NULL)
    {
        *cur_trim_a_x1000 = g_pcat_pmu_manager_data.battery_cur_trim_a_x1000;
    }
    if(cur_trim_b_ma!=NULL)
    {
        *cur_trim_b_ma = g_pcat_pmu_manager_data.battery_cur_trim_b_ma;
    }

    return TRUE;
}

gboolean pcat_pmu_manager_battery_energy_get(guint *remain_mah,
    guint *consumed_mwh, guint *charged_mwh)
{
    if(!g_pcat_pmu_manager_data.battery_energy_valid)
    {
        return FALSE;
    }

    if(remain_mah!=NULL)
    {
        *remain_mah = g_pcat_pmu_manager_data.battery_remain_mah;
    }
    if(consumed_mwh!=NULL)
    {
        *consumed_mwh = g_pcat_pmu_manager_data.battery_consumed_mwh;
    }
    if(charged_mwh!=NULL)
    {
        *charged_mwh = g_pcat_pmu_manager_data.battery_charged_mwh;
    }

    return TRUE;
}

gboolean pcat_pmu_manager_battery_proto_get(guint *proto_ver,
    guint *health_pct, guint *minutes_to_empty, guint *minutes_to_full)
{
    if(!g_pcat_pmu_manager_data.battery_proto_valid)
    {
        return FALSE;
    }

    if(proto_ver!=NULL)
    {
        *proto_ver = g_pcat_pmu_manager_data.battery_proto_ver;
    }
    if(health_pct!=NULL)
    {
        *health_pct = g_pcat_pmu_manager_data.battery_health_pct;
    }
    if(minutes_to_empty!=NULL)
    {
        *minutes_to_empty = g_pcat_pmu_manager_data.battery_minutes_to_empty;
    }
    if(minutes_to_full!=NULL)
    {
        *minutes_to_full = g_pcat_pmu_manager_data.battery_minutes_to_full;
    }

    return TRUE;
}

gboolean pcat_pmu_manager_battery_temp_comp_get(gint *gauge_temp_c,
    guint *temp_empty_extra_x10, guint *r_temp_factor_x1000)
{
    if(!g_pcat_pmu_manager_data.battery_temp_comp_valid)
    {
        return FALSE;
    }

    if(gauge_temp_c!=NULL)
    {
        *gauge_temp_c = g_pcat_pmu_manager_data.battery_gauge_temp_c;
    }
    if(temp_empty_extra_x10!=NULL)
    {
        *temp_empty_extra_x10 =
            g_pcat_pmu_manager_data.battery_temp_empty_extra_x10;
    }
    if(r_temp_factor_x1000!=NULL)
    {
        *r_temp_factor_x1000 =
            g_pcat_pmu_manager_data.battery_r_temp_factor_x1000;
    }

    return TRUE;
}

gboolean pcat_pmu_manager_mcu_uptime_get(guint *uptime_seconds,
    guint *since_sleep_seconds, guint *sleep_count)
{
    gint64 age_seconds;

    if(!g_pcat_pmu_manager_data.mcu_uptime_valid)
    {
        return FALSE;
    }

    /* Battery info is only polled every ~300s; age the counters by the time
     * since the ACK arrived so consumers always see current values. The MCU
     * cannot enter standby while the RK (and this daemon) is running, so the
     * aging is always awake time on both clocks. */
    age_seconds = (g_get_monotonic_time() -
        g_pcat_pmu_manager_data.mcu_uptime_recv_time) / G_USEC_PER_SEC;
    if(age_seconds < 0)
    {
        age_seconds = 0;
    }

    if(uptime_seconds!=NULL)
    {
        *uptime_seconds = g_pcat_pmu_manager_data.mcu_uptime_seconds +
            (guint)age_seconds;
    }
    if(since_sleep_seconds!=NULL)
    {
        *since_sleep_seconds =
            g_pcat_pmu_manager_data.mcu_since_wake_seconds +
            (guint)age_seconds;
    }
    if(sleep_count!=NULL)
    {
        *sleep_count = g_pcat_pmu_manager_data.mcu_sleep_count;
    }

    return TRUE;
}

void pcat_pmu_manager_soc_log_refresh()
{
    PCatPMUManagerData *pmu_data = &g_pcat_pmu_manager_data;

    if(!pmu_data->initialized)
    {
        return;
    }

    /* A drain already in flight will walk the ring to the end on its own;
     * starting a second one would just queue duplicate requests. */
    if(pmu_data->soc_log_drain_frames > 0)
    {
        return;
    }

    pmu_data->soc_log_drain_frames = 1;
    pcat_pmu_manager_soc_log_get_interval(pmu_data,
        pmu_data->soc_log_next_wanted);
}

gboolean pcat_pmu_manager_soc_log_read(gboolean have_from_seq,
    guint32 from_seq, guint max_records, GArray **records,
    guint32 *seq_oldest, guint32 *seq_next, guint *log_version)
{
    PCatPMUManagerData *pmu_data = &g_pcat_pmu_manager_data;
    GArray *result;
    const PCatPMUManagerSOCLogRecord *rec;
    guint i, first;

    if(!pmu_data->soc_log_supported || pmu_data->soc_log_records==NULL)
    {
        return FALSE;
    }

    if(max_records < 1)
    {
        max_records = 1;
    }

    if(records!=NULL)
    {
        result = g_array_new(FALSE, FALSE,
            sizeof(PCatPMUManagerSOCLogRecord));

        if(have_from_seq)
        {
            /* Records are appended in ascending seq with no duplicates, so the
             * first match is the start of the wanted range. */
            for(first=0;first<pmu_data->soc_log_records->len;first++)
            {
                rec = &g_array_index(pmu_data->soc_log_records,
                    PCatPMUManagerSOCLogRecord, first);
                if(rec->seq >= from_seq)
                {
                    break;
                }
            }
        }
        else
        {
            /* No cursor: hand back the newest max_records. */
            first = pmu_data->soc_log_records->len > max_records ?
                pmu_data->soc_log_records->len - max_records : 0;
        }

        for(i=first;i<pmu_data->soc_log_records->len &&
            result->len < max_records;i++)
        {
            rec = &g_array_index(pmu_data->soc_log_records,
                PCatPMUManagerSOCLogRecord, i);
            g_array_append_val(result, *rec);
        }

        *records = result;
    }

    if(seq_oldest!=NULL)
    {
        /* Report the oldest seq this daemon still holds, not the MCU ring's
         * seq_oldest: the stitched history normally reaches further back, and
         * the caller uses this to tell the user how far the log goes. */
        if(pmu_data->soc_log_records->len > 0)
        {
            rec = &g_array_index(pmu_data->soc_log_records,
                PCatPMUManagerSOCLogRecord, 0);
            *seq_oldest = rec->seq;
        }
        else
        {
            *seq_oldest = pmu_data->soc_log_seq_oldest;
        }
    }
    if(seq_next!=NULL)
    {
        *seq_next = pmu_data->soc_log_seq_next;
    }
    if(log_version!=NULL)
    {
        *log_version = pmu_data->soc_log_version;
    }

    return TRUE;
}
