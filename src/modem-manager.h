#ifndef HAVE_PCAT_MODEM_MANAGER_H
#define HAVE_PCAT_MODEM_MANAGER_H

#include <glib.h>

G_BEGIN_DECLS

typedef enum
{
    PCAT_MODEM_MANAGER_MODE_NONE,
    PCAT_MODEM_MANAGER_MODE_2G,
    PCAT_MODEM_MANAGER_MODE_3G,
    PCAT_MODEM_MANAGER_MODE_LTE,
    PCAT_MODEM_MANAGER_MODE_5G
}PCatModemManagerMode;

typedef enum
{
    PCAT_MODEM_MANAGER_DEVICE_NONE,
    PCAT_MODEM_MANAGER_DEVICE_GENERAL,
    PCAT_MODEM_MANAGER_DEVICE_5G
}PCatModemManagerDeviceType;

typedef enum {
    PCAT_MODEM_MANAGER_SIM_STATE_ABSENT = 0,
    PCAT_MODEM_MANAGER_SIM_STATE_NOT_READY = 1,
    PCAT_MODEM_MANAGER_SIM_STATE_READY = 2,
    PCAT_MODEM_MANAGER_SIM_STATE_PIN = 3,
    PCAT_MODEM_MANAGER_SIM_STATE_PUK = 4,
    PCAT_MODEM_MANAGER_SIM_STATE_NETWORK_PERSONALIZATION = 5,
    PCAT_MODEM_MANAGER_SIM_STATE_BAD = 6
}PCatModemManagerSIMState;

gboolean pcat_modem_manager_init();
void pcat_modem_manager_uninit();
gboolean pcat_modem_manager_status_get(PCatModemManagerMode *mode,
    PCatModemManagerSIMState *sim_state, gboolean *rfkill_state,
    gint *signal_strength, gchar **isp_name, gchar **isp_plmn);
PCatModemManagerDeviceType pcat_modem_manager_device_type_get();
void pcat_modem_manager_device_rfkill_mode_set(gboolean state);
guint pcat_modem_manager_device_power_usage_get();
void pcat_modem_manager_iface_state_set(gboolean enabled);
gboolean pcat_modem_manager_iface_state_get();

/* Read a chunk of the in-memory modem dial log (external helper stdout).
 * Offsets are absolute (monotonic since daemon start); pass G_MAXUINT64 as
 * offset to get the last max_size bytes. Returned data/exec_name are copies
 * owned by the caller. */
gboolean pcat_modem_manager_log_read(guint64 offset, gsize max_size,
    gchar **data, gsize *data_size, guint64 *chunk_offset,
    guint64 *total_offset, guint64 *tail_offset, gchar **exec_name,
    guint *id_vendor, guint *id_product);

G_END_DECLS

#endif


