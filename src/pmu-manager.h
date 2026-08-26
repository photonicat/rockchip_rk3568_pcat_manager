#ifndef HAVE_PCAT_PMU_MANAGER_H
#define HAVE_PCAT_PMU_MANAGER_H

#include <glib.h>

G_BEGIN_DECLS

gboolean pcat_pmu_manager_init();
void pcat_pmu_manager_uninit();
gboolean pcat_pmu_manager_pmu_status_get(guint *battery_voltage,
    guint *charger_voltage, gboolean *on_battery, guint *battery_percentage);
void pcat_pmu_manager_schedule_time_update();
void pcat_pmu_manager_charger_on_auto_start(gboolean state);
void pcat_pmu_manager_net_status_led_setup(guint on_time, guint off_time,
    guint repeat);
const gchar *pcat_pmu_manager_pmu_fw_version_get();
const gchar *pcat_pmu_manager_pmu_hw_version_get();
gint64 pcat_pmu_manager_charger_on_auto_start_last_timestamp_get();
void pcat_pmu_manager_voltage_threshold_set(guint led_vh, guint led_vm,
    guint led_vl, guint startup_voltage, guint charger_voltage,
    guint shutdown_voltage, guint led_work_vl, guint charger_fast_voltage);
gint pcat_pmu_manager_board_temp_get();

void pcat_pmu_manager_status_led_v2_state_set(gboolean state);
gboolean pcat_pmu_manager_status_led_v2_state_get();
void pcat_pmu_manager_beeper_state_set(gboolean state);
gboolean pcat_pmu_manager_beeper_state_get();

/* Play a beep sequence on the MCU buzzer. Each of the step_count steps is a
 * tone of tone_hz[i] Hz held for tone_ms[i] milliseconds; when loop is TRUE the
 * MCU repeats the sequence. Returns FALSE if the request is empty. Requires the
 * beeper to be enabled (see pcat_pmu_manager_beeper_state_set). */
gboolean pcat_pmu_manager_beeper_play(const guint16 *tone_hz,
    const guint16 *tone_ms, guint step_count, gboolean loop);
/* Send an arbitrary command id and opaque payload straight to the MCU.
 *
 * This is a transport-level escape hatch, deliberately generic: this daemon
 * does not interpret the command id or the payload, and does not need to know
 * which ids are meaningful. It exists so that commands documented outside this
 * repository (factory / service commands) can be issued without teaching this
 * daemon about them. The kernel module forwards any command id it does not
 * handle itself, so those commands need no change there either.
 *
 * need_ack follows the usual convention: the MCU answers with command+1, and
 * the frame is retried up to 3 times on a 1s timeout. Returns FALSE only if the
 * request is malformed; TRUE means the frame was queued, NOT that the MCU
 * accepted or even answered it. */
gboolean pcat_pmu_manager_raw_command_send(guint16 command,
    const guint8 *payload, guint16 payload_len, gboolean need_ack);

/* MCU-owned LED/beeper daily schedule (MCU fw >= RA2E1260808000). The MCU
 * evaluates the windows against its own RTC, which the daemon keeps set to
 * UTC -- see pcat_pmu_manager_date_time_sync. Wire shapes below mirror the
 * firmware's io_schedule.c. */
#define PCAT_PMU_MANAGER_IO_SCHEDULE_SET_LEN 10
#define PCAT_PMU_MANAGER_IO_SCHEDULE_GET_LEN 13

/* Push host UTC into the MCU RTC. No-op on firmware without the schedule
 * engine (a UTC RTC is only known-safe there) and until init. Also fired
 * automatically when a capable firmware version is first read, and daily
 * after that. */
void pcat_pmu_manager_date_time_sync();

/* Queue a schedule write: 10 bytes, mode/start_h/start_m/end_h/end_m for the
 * LED channel then the beeper channel (modes 0=off 1=on 2=timed, times UTC).
 * TRUE means queued, not accepted -- read the snapshot back to verify. */
gboolean pcat_pmu_manager_io_schedule_set(const guint8 *sched);

/* Fire an async GET so the cached snapshot converges to the MCU's state. */
void pcat_pmu_manager_io_schedule_refresh();

/* Copy the last 13-byte GET_ACK (schedule + current_led + current_beeper +
 * flags) into `snapshot`. Returns FALSE while no answer has arrived yet.
 * `supported` reports whether the MCU has ever answered a schedule command
 * at all -- legacy firmware never does, so FALSE doubles as "engine absent". */
gboolean pcat_pmu_manager_io_schedule_snapshot_get(guint8 *snapshot,
    gboolean *supported);
void pcat_pmu_manager_power_on_mode_v2_state_set(gboolean state);
gboolean pcat_pmu_manager_power_on_mode_v2_state_get();
void pcat_pmu_manager_charge_threshold_set(guint threshold);
guint pcat_pmu_manager_charge_threshold_get();
/* Fire an async CHARGE_THRESHOLD_GET at the MCU so the cached value
 * converges to the MCU's actual limit; read the cache again shortly after. */
void pcat_pmu_manager_charge_threshold_refresh();

/* Battery info reported by the MCU: learned full capacity, charge cycle count,
 * nominal capacity and flags (bit0 capacity learned, bit1 learning active).
 * Returns FALSE when the MCU has not answered, which is the case on firmware
 * older than RA2E1260715004; output arguments are left untouched then.
 * Any output pointer may be NULL. */
gboolean pcat_pmu_manager_battery_info_get(guint *full_capacity_mah,
    guint *cycle_count, guint *nominal_capacity_mah, guint *flags);

/* Extended battery info (MCU fw >= RA2E1260717006): learned pack internal
 * resistance (mOhm) and cumulative machine-on time (seconds, persisted by
 * the MCU). Returns FALSE on older firmware that only sends the short
 * payload; output arguments are left untouched then. Any output pointer may
 * be NULL.
 *
 * internal_resistance_mohm is the whole-loop measured resistance: the battery
 * cells plus the fixed wiring/connector + protection-board MOSFET parasitic.
 * parasitic_mohm (fw >= RA2E1260721001, proto ver >= 8) is that parasitic
 * board constant, so the cell-only resistance is internal minus parasitic
 * (floored at 0). *parasitic_valid tells whether the firmware reported it;
 * it is FALSE (and *parasitic_mohm untouched) on older firmware. Pass NULL
 * for parasitic_mohm/parasitic_valid to ignore. */
gboolean pcat_pmu_manager_battery_info_ext_get(
    guint *internal_resistance_mohm, guint *runtime_seconds,
    guint *parasitic_mohm, gboolean *parasitic_valid);

/* Battery middle-point tap voltage (MCU fw >= RA2E1260718001): the 2P2S pack
 * center-tap voltage in millivolts, measured on P015 through a 180K/100K
 * divider (~3700mV nominal at balance). Returns FALSE on older firmware that
 * does not report it; the output pointer is left untouched then and may be
 * NULL. */
gboolean pcat_pmu_manager_battery_mid_voltage_get(guint *mid_voltage_mv);

/* SOC display-factor diagnostics (MCU fw >= RA2E1260719001). The MCU
 * auto-learns the per-unit "display empty point" (the raw SoC at which the
 * machine actually died from an empty battery, e.g. the 20%-then-poweroff
 * case) and remaps the reported SoC linearly so that point reads 0%, plus a
 * Tesla-style display curve (real 4% -> 1%, 96% -> 100%). Everything is an
 * ax+b transform:
 *   soc_raw_x10       raw (pre-display) SoC estimate, x10
 *   soc_empty_pct     learned empty point in raw %, 0 = not learned yet
 *   disp_a_x1000/disp_b_x100
 *                     combined display transform disp = a*raw + b (mid-range)
 *   chg_gain_x1000    charge-direction current-gain autolearn factor
 *   cur_trim_a_x1000/cur_trim_b_ma
 *                     per-unit current meter trim I' = a*I + b (multimeter
 *                     calibration constants compiled into the MCU firmware)
 * Returns FALSE on older firmware; output args untouched, any may be NULL. */
gboolean pcat_pmu_manager_battery_soc_factor_get(guint *soc_raw_x10,
    guint *soc_empty_pct, guint *disp_a_x1000, gint *disp_b_x100,
    guint *chg_gain_x1000, guint *cur_trim_a_x1000, gint *cur_trim_b_ma);

/* Remaining capacity and energy counters (MCU fw >= RA2E1260719002): the
 * coulomb counter's raw estimated remaining capacity (mAh, not run through
 * the display factor) and its consumed / charged-in energy accumulators
 * (mWh, reset when the RK re-anchors at boot and at the full-charge
 * anchor). Returns FALSE on older firmware; output args untouched, any may
 * be NULL. */
gboolean pcat_pmu_manager_battery_energy_get(guint *remain_mah,
    guint *consumed_mwh, guint *charged_mwh);

/* Explicit battery-info protocol version, MCU-computed battery health and
 * charge/discharge time estimates (MCU fw >= RA2E1260719003). health_pct is
 * learned-capacity/nominal capped at 100 (0xFF = capacity not learned yet);
 * the minute estimates use a slow-EMA current so they don't jump around
 * (0xFFFF = not in steady charge/discharge). Returns FALSE on older
 * firmware; output args untouched, any may be NULL. */
gboolean pcat_pmu_manager_battery_proto_get(guint *proto_ver,
    guint *health_pct, guint *minutes_to_empty, guint *minutes_to_full);

/* Temperature-compensation diagnostics (MCU fw >= RA2E1260719009, battery-info
 * proto ver >= 7). The MCU gauge feeds its on-board NTC into the coulomb
 * counter: gauge_temp_c is the temperature in use (last valid value held on
 * NTC fault); temp_empty_extra_x10 is the cold-weather display-empty uplift
 * in 0.1% steps (0 above 15C -- how much earlier displayed SoC reaches 0%);
 * r_temp_factor_x1000 is the internal-resistance temperature multiplier k(T),
 * 1000 = 25C (IR de-compensation uses R25 x k; the reported
 * internal-resistance is normalized to 25C from proto v7 on). Returns FALSE
 * on older firmware; output args untouched, any may be NULL. */
gboolean pcat_pmu_manager_battery_temp_comp_get(gint *gauge_temp_c,
    guint *temp_empty_extra_x10, guint *r_temp_factor_x1000);

/* MCU uptime diagnostics (MCU fw >= RA2E1260721006, battery-info proto
 * ver >= 9): uptime_seconds is the wall-clock time since the MCU last reset
 * (awake time plus RTC-measured standby time -- a watchdog/fault reset zeroes
 * it, so it reads as "how long without a reset"); since_sleep_seconds is the
 * time since the MCU last woke from standby (equals uptime_seconds when it
 * has never slept); sleep_count is the standby-entry count (saturating u16,
 * large values are normal after long power-off periods because of the ~50s
 * AGT poll wake). Values are aged since the last poll, so they are current.
 * Returns FALSE on older firmware; output args untouched, any may be NULL. */
gboolean pcat_pmu_manager_mcu_uptime_get(guint *uptime_seconds,
    guint *since_sleep_seconds, guint *sleep_count);

/* One SOC gauge diagnostic record, decoded from the MCU's packed 16-byte
 * soc_log_rec_t (photonicat_v2/freertos_ek_ra2e1_ep/src/soc_log.h).
 *
 * t_sec is MCU uptime (awake + standby), not wall clock: the MCU has no
 * calendar the host can trust across its own power cycles, and the whole point
 * of this log is the window where the host was off. event has had the PRE bit
 * (SOC_LOG_EVT_PRE, 0x80) split out into the pre flag, so it compares directly
 * against the SOC_LOG_EVT_* values. Anchors are written as a pre/post pair
 * sharing an event code; the difference in soc_raw_x10 across the pair is how
 * far that anchor moved the estimate. */
typedef struct _PCatPMUManagerSOCLogRecord
{
    guint32 seq;
    guint32 t_sec;
    guint16 v_mv;
    gint16 i_ma;            /* + discharge, - charge */
    guint16 vbus_mv;
    guint16 soc_raw_x10;    /* internal SoC x10, before display shaping */
    guint8 soc_disp_pct;
    gint8 temp_c;
    guint8 event;           /* SOC_LOG_EVT_*, PRE bit removed */
    gboolean pre;           /* snapshot taken before the event took effect */
    guint8 flags;           /* SOC_LOG_F_* */
}PCatPMUManagerSOCLogRecord;

/* Read from the daemon's stitched SOC log history.
 *
 * The MCU keeps only a 32-slot RAM ring, which at the 60s awake heartbeat is
 * barely half an hour; this daemon drains it periodically and accumulates a
 * much longer history, so from_seq can reach further back than the ring.
 *
 * When have_from_seq is FALSE the newest max_records are returned; otherwise
 * records with seq >= from_seq are, oldest first. *records is set to a new
 * GArray of PCatPMUManagerSOCLogRecord which the caller must g_array_unref().
 *
 * Returns FALSE when the MCU has never answered a SOC log request, which is the
 * case on firmware older than RA2E1260727000; nothing is written then. Any
 * output pointer may be NULL. */
gboolean pcat_pmu_manager_soc_log_read(gboolean have_from_seq,
    guint32 from_seq, guint max_records, GArray **records,
    guint32 *seq_oldest, guint32 *seq_next, guint *log_version);

/* Kick an asynchronous drain of the MCU ring into the history. Returns
 * immediately; call pcat_pmu_manager_soc_log_read() to read what is already
 * there. Harmless on firmware without SOC log support (the request simply goes
 * unanswered and is dropped after the usual retries). */
void pcat_pmu_manager_soc_log_refresh();

G_END_DECLS

#endif

