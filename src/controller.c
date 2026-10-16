#include <string.h>
#include <glib/gstdio.h>
#include <gio/gio.h>
#include <gio/gunixsocketaddress.h>
#include <json.h>
#include "controller.h"
#include "pmu-manager.h"
#include "modem-manager.h"
#include "common.h"

#define PCAT_CONTROLLER_SOCKET_FILE "/tmp/pcat-manager.sock"

typedef struct _PCatControllerConnectionData
{
    GSocketConnection *connection;
    GInputStream *input_stream;
    GOutputStream *output_stream;
    GSource *input_stream_source;
    GSource *output_stream_source;
    GByteArray *input_buffer;
    GByteArray *output_buffer;
}PCatControllerConnectionData;

typedef struct _PCatControllerData
{
    gboolean initialized;
    GSocketService *control_socket_service;
    GHashTable *control_connection_table;
    guint connection_check_timeout_id;
    GHashTable *command_table;
}PCatControllerData;

typedef void (*PCatControllerCommandCallback)(PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data, const gchar *command,
    struct json_object *root);

typedef struct _PCatControllerCommandData
{
    const gchar *command;
    PCatControllerCommandCallback callback;
}PCatControllerCommandData;

static PCatControllerData g_pcat_controller_data = {0};

static void pcat_controller_connection_data_free(
    PCatControllerConnectionData *data)
{
    if(data==NULL)
    {
        return;
    }

    if(data->output_stream_source!=NULL)
    {
        g_source_destroy(data->output_stream_source);
        g_source_unref(data->output_stream_source);
    }
    if(data->input_stream_source!=NULL)
    {
        g_source_destroy(data->input_stream_source);
        g_source_unref(data->input_stream_source);
    }

    if(data->output_buffer!=NULL)
    {
        g_byte_array_unref(data->output_buffer);
    }
    if(data->input_buffer!=NULL)
    {
        g_byte_array_unref(data->input_buffer);
    }

    if(data->connection!=NULL)
    {
        g_object_unref(data->connection);
    }

    g_free(data);
}

static gboolean pcat_controller_unix_socket_output_watch_func(
    GObject *stream, gpointer user_data)
{
    PCatControllerData *ctrl_data = &g_pcat_controller_data;
    PCatControllerConnectionData *connection_data =
        (PCatControllerConnectionData *)user_data;
    gssize wsize = 0;
    gsize total_write_size = 0, remaining_size;
    GError *error = NULL;
    gboolean ret = FALSE;
    gboolean need_close = FALSE;

    do
    {
        if(total_write_size >= connection_data->output_buffer->len)
        {
            break;
        }

        remaining_size = connection_data->output_buffer->len -
            total_write_size;

        wsize = g_pollable_output_stream_write_nonblocking(
            G_POLLABLE_OUTPUT_STREAM(stream),
            connection_data->output_buffer->data + total_write_size,
            remaining_size > 4096 ? 4096 : remaining_size, NULL, &error);
        if(wsize > 0)
        {
            total_write_size += wsize;
        }
    }
    while(wsize > 0);

    if(total_write_size > 0)
    {
        g_byte_array_remove_range(connection_data->output_buffer, 0,
            total_write_size);
    }

    if(error!=NULL)
    {
        if(g_error_matches(error, G_IO_ERROR, G_IO_ERROR_WOULD_BLOCK))
        {
            ret = TRUE;
        }
        else if(g_error_matches(error, G_IO_ERROR,
            G_IO_ERROR_CONNECTION_CLOSED))
        {
            ret = FALSE;
            need_close = TRUE;

            g_message("A Unix socket connection closed.");
        }
        else
        {
            ret = FALSE;
            need_close = TRUE;

            g_warning("A Unix socket connection broke with error %s!",
                error->message);
        }

        g_clear_error(&error);
    }
    else if(wsize==0)
    {
        ret = FALSE;
        need_close = TRUE;

        g_message("A Unix socket connection closed.");
    }

    if(need_close)
    {
        g_hash_table_remove(ctrl_data->control_connection_table,
            connection_data->connection);
    }
    else if(!ret)
    {
        g_source_destroy(connection_data->output_stream_source);
        g_source_unref(connection_data->output_stream_source);
        connection_data->output_stream_source = NULL;
    }

    return ret;
}

static void pcat_controller_unix_socket_output_json_push(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data, struct json_object *root)
{
    GHashTableIter iter;
    const gchar *json_data;

    if(ctrl_data==NULL || root==NULL)
    {
        return;
    }

    json_data = json_object_to_json_string(root);
    if(json_data==NULL)
    {
        return;
    }

    if(connection_data!=NULL)
    {
        if(connection_data->output_buffer->len > 2097152)
        {
            connection_data->output_buffer->len = 0;
        }

        g_byte_array_append(connection_data->output_buffer,
            (const guint8 *)json_data, strlen(json_data)+1);

        if(connection_data->output_stream_source==NULL)
        {
            connection_data->output_stream_source =
                g_pollable_output_stream_create_source(
                G_POLLABLE_OUTPUT_STREAM(connection_data->output_stream),
                NULL);
            g_source_set_callback(connection_data->output_stream_source,
                (GSourceFunc)pcat_controller_unix_socket_output_watch_func,
                connection_data, NULL);
            g_source_attach(connection_data->output_stream_source, NULL);
        }
    }
    else
    {
        g_hash_table_iter_init(&iter, ctrl_data->control_connection_table);
        while(g_hash_table_iter_next(&iter, NULL,
            (gpointer *)&connection_data))
        {
            g_byte_array_append(connection_data->output_buffer,
                (const guint8 *)json_data, strlen(json_data)+1);

            if(connection_data->output_stream_source==NULL)
            {
                connection_data->output_stream_source =
                    g_pollable_output_stream_create_source(
                    G_POLLABLE_OUTPUT_STREAM(connection_data->output_stream),
                    NULL);
                g_source_set_callback(connection_data->output_stream_source,
                    (GSourceFunc)
                    pcat_controller_unix_socket_output_watch_func,
                    connection_data, NULL);
                g_source_attach(connection_data->output_stream_source, NULL);
            }
        }
    }
}

static void pcat_controller_unix_socket_input_parse(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data)
{
    gsize i;
    gsize used_size = 0;
    const gchar *start = (const gchar *)connection_data->input_buffer->data;
    struct json_tokener *tokener;
    struct json_object *root, *child;
    const gchar *command;
    PCatControllerCommandCallback callback;

    for(i=0;i<connection_data->input_buffer->len;i++)
    {
        if(connection_data->input_buffer->data[i]==0)
        {
            if(i > used_size)
            {
                tokener = json_tokener_new();
                root = json_tokener_parse_ex(tokener, start, i - used_size);
                json_tokener_free(tokener);

                if(root!=NULL)
                {
                    command = NULL;
                    if(json_object_object_get_ex(root, "command", &child))
                    {
                        command = json_object_get_string(child);
                    }
                    if(command!=NULL)
                    {
                        callback = g_hash_table_lookup(
                            ctrl_data->command_table, command);
                        if(callback!=NULL)
                        {
                            callback(ctrl_data, connection_data, command,
                                root);
                        }

                        g_debug("Controller got command %s.", command);
                    }

                    json_object_put(root);
                }
            }

            used_size = i + 1;
            start = (const gchar *)connection_data->input_buffer->data +
                i + 1;
        }
    }

    if(used_size > 0)
    {
        g_byte_array_remove_range(connection_data->input_buffer, 0, used_size);
    }
}

static gboolean pcat_controller_unix_socket_input_watch_func(
    GObject *stream, gpointer user_data)
{
    PCatControllerData *ctrl_data = &g_pcat_controller_data;
    PCatControllerConnectionData *connection_data =
        (PCatControllerConnectionData *)user_data;
    guint8 buffer[4096];
    gssize rsize;
    GError *error = NULL;
    gboolean ret = TRUE;

    while((rsize=g_pollable_input_stream_read_nonblocking(
        G_POLLABLE_INPUT_STREAM(stream), buffer, 4096, NULL, &error))>0)
    {
        if(connection_data->input_buffer->len > 2097152)
        {
            g_byte_array_remove_range(connection_data->input_buffer, 0,
                1048576);
        }
        g_byte_array_append(connection_data->input_buffer, buffer, rsize);

        pcat_controller_unix_socket_input_parse(ctrl_data, connection_data);
    }

    if(error!=NULL)
    {
        if(g_error_matches(error, G_IO_ERROR, G_IO_ERROR_WOULD_BLOCK))
        {

        }
        else if(g_error_matches(error, G_IO_ERROR,
            G_IO_ERROR_CONNECTION_CLOSED))
        {
            ret = FALSE;

            g_message("A Unix socket connection closed.");
        }
        else
        {
            ret = FALSE;

            g_warning("A Unix socket connection broke with error %s!",
                error->message);
        }

        g_clear_error(&error);
    }
    else if(rsize==0)
    {
        ret = FALSE;

        g_message("A Unix socket connection closed.");
    }

    if(!ret)
    {
        g_hash_table_remove(ctrl_data->control_connection_table,
            connection_data->connection);
    }

    return ret;
}

static gboolean pcat_controller_unix_socket_incoming_func(
    GSocketService *service, GSocketConnection *connection,
    GObject *source_object, gpointer user_data)
{
    PCatControllerData *ctrl_data = (PCatControllerData *)user_data;
    PCatControllerConnectionData *connection_data;

    connection_data = g_new0(PCatControllerConnectionData, 1);
    connection_data->connection = g_object_ref(connection);
    connection_data->input_stream = g_io_stream_get_input_stream(
        G_IO_STREAM(connection_data->connection));
    connection_data->output_stream = g_io_stream_get_output_stream(
        G_IO_STREAM(connection_data->connection));
    connection_data->input_buffer = g_byte_array_new();
    connection_data->output_buffer = g_byte_array_new();

    connection_data->input_stream_source =
        g_pollable_input_stream_create_source(
        G_POLLABLE_INPUT_STREAM(connection_data->input_stream), NULL);
    g_source_set_callback(connection_data->input_stream_source,
        (GSourceFunc)pcat_controller_unix_socket_input_watch_func,
        connection_data, NULL);
    g_source_attach(connection_data->input_stream_source, NULL);

    g_hash_table_replace(ctrl_data->control_connection_table,
        connection_data->connection, connection_data);

    g_message("Controller client connected.");

    return TRUE;
}

static gboolean pcat_controller_unix_socket_connection_check_timeout_func(
    gpointer user_data)
{
    PCatControllerData *ctrl_data = (PCatControllerData *)user_data;
    PCatControllerConnectionData *connection_data;
    GHashTableIter iter;

    g_hash_table_iter_init(&iter, ctrl_data->control_connection_table);
    while(g_hash_table_iter_next(&iter, NULL, (gpointer *)&connection_data))
    {
        if(connection_data==NULL || connection_data->output_stream==NULL)
        {
            continue;
        }

        if(connection_data->output_stream_source==NULL &&
           connection_data->output_buffer->len > 0)
        {
            connection_data->output_stream_source =
                g_pollable_output_stream_create_source(
                G_POLLABLE_OUTPUT_STREAM(connection_data->output_stream),
                NULL);
            g_source_set_callback(connection_data->output_stream_source,
                (GSourceFunc)pcat_controller_unix_socket_output_watch_func,
                connection_data, NULL);
            g_source_attach(connection_data->output_stream_source, NULL);
        }
    }

    return TRUE;
}

static void pcat_controller_command_pmu_status_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    guint battery_voltage = 0, charger_voltage = 0, battery_percentage = 0;
    gint board_temp;
    gboolean on_battery = FALSE;

    rroot = json_object_new_object();

    pcat_pmu_manager_pmu_status_get(&battery_voltage, &charger_voltage,
        &on_battery, &battery_percentage);
    board_temp = pcat_pmu_manager_board_temp_get();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    child = json_object_new_int(battery_voltage);
    json_object_object_add(rroot, "battery-voltage", child);

    child = json_object_new_int(charger_voltage);
    json_object_object_add(rroot, "charger-voltage", child);

    child = json_object_new_int(on_battery ? 1 : 0);
    json_object_object_add(rroot, "on-battery", child);

    child = json_object_new_int(battery_percentage);
    json_object_object_add(rroot, "charge-percentage", child);

    child = json_object_new_int(board_temp);
    json_object_object_add(rroot, "board-temperature", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

/* Rotate a day-of-week mask (bit 0 = Sunday .. bit 6 = Saturday) forward by
 * `days` (taken mod 7); bit 7 is not a weekday and is kept as-is.
 *
 * Schedule events are stored -- and matched, by the daemon for power-off and
 * by the MCU for power-on -- in UTC, but the user picks the weekdays in local
 * time. When converting the time of day to UTC crosses midnight (00:00-07:59
 * in UTC+8), the weekdays have to move with it, or the event fires a day
 * early (or late, west of UTC). */
static guint8 pcat_controller_dow_bits_rotate(guint8 bits, gint days)
{
    guint8 out = bits & 0x80;
    guint i;

    days = ((days % 7) + 7) % 7;
    for(i=0;i<7;i++)
    {
        if(bits & (1U << i))
        {
            out |= (guint8)(1U << ((i + days) % 7));
        }
    }

    return out;
}

/* Days from a's weekday to b's weekday, 0..6 (a and b are the same instant
 * seen in two zones, so in practice this is 0, 1 or 6). */
static gint pcat_controller_dow_diff(GDateTime *a, GDateTime *b)
{
    return (g_date_time_get_day_of_week(b) % 7 -
        g_date_time_get_day_of_week(a) % 7 + 7) % 7;
}

static void pcat_controller_command_schedule_power_event_set_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child, *array, *node;
    guint array_len;
    guint i;
    gint iv;
    PCatManagerPowerScheduleData *sdata;
    PCatManagerUserConfigData *uconfig_data;
    guint count_on = 0, count_off = 0;
    gboolean action = FALSE;
    gint y, m, d, h, min;
    gint dow_shift;
    GDateTime *dt1, *dt2;

    uconfig_data = pcat_main_user_config_data_get();

    if(uconfig_data->power_schedule_data!=NULL)
    {
        g_ptr_array_unref(uconfig_data->power_schedule_data);
        uconfig_data->power_schedule_data = NULL;
    }

    uconfig_data->power_schedule_data = g_ptr_array_new();
    uconfig_data->dirty = TRUE;

    if(json_object_object_get_ex(root, "event-list", &array))
    {
        array_len = json_object_array_length(array);

        if(array_len > 0)
        {
            for(i=0;i<array_len;i++)
            {
                node = json_object_array_get_idx(array, i);
                if(node==NULL)
                {
                    continue;
                }

                if(json_object_object_get_ex(node, "action", &child))
                {
                    action = (json_object_get_int(child)!=0);
                }
                if(action)
                {
                    count_on++;

                    if(count_on > 6)
                    {
                        continue;
                    }
                }
                else
                {
                    count_off++;

                    if(count_off > 6)
                    {
                        continue;
                    }
                }

                sdata = g_new0(PCatManagerPowerScheduleData, 1);
                sdata->action = action;

                if(json_object_object_get_ex(node, "enabled", &child))
                {
                    iv = json_object_get_int(child);
                    sdata->enabled = (iv!=0);
                    sdata->enable_bits = (iv!=0 ?
                        PCAT_MANAGER_POWER_SCHEDULE_ENABLE_MINUTE : 0);
                }
                if(json_object_object_get_ex(node, "enable-bits", &child))
                {
                    iv = json_object_get_int(child);
                    sdata->enable_bits |= (iv & 0xFF);
                }
                y = 2000;
                m = 1;
                d = 1;
                h = 0;
                min = 0;
                if(json_object_object_get_ex(node, "year", &child))
                {
                    y = json_object_get_int(child);
                }
                if(json_object_object_get_ex(node, "month", &child))
                {
                    m = json_object_get_int(child);
                }
                if(json_object_object_get_ex(node, "day", &child))
                {
                    d = json_object_get_int(child);
                }

                if(json_object_object_get_ex(node, "hour", &child))
                {
                    h = json_object_get_int(child);
                }
                if(json_object_object_get_ex(node, "minute", &child))
                {
                    min = json_object_get_int(child);
                }

                dt1 = g_date_time_new_local(y, m, d, h, min, 0);
                dt2 = NULL;
                dow_shift = 0;
                if(dt1!=NULL)
                {
                    dt2 = g_date_time_to_utc(dt1);
                    if(dt2!=NULL)
                    {
                        dow_shift = pcat_controller_dow_diff(dt1, dt2);
                    }
                    g_date_time_unref(dt1);
                }
                if(dt2!=NULL)
                {
                    sdata->year = g_date_time_get_year(dt2);
                    sdata->month = g_date_time_get_month(dt2);
                    sdata->day = g_date_time_get_day_of_month(dt2);
                    sdata->hour = g_date_time_get_hour(dt2);
                    sdata->minute = g_date_time_get_minute(dt2);

                    g_date_time_unref(dt2);
                }
                else
                {
                    sdata->year = 2000;
                    sdata->month = 1;
                    sdata->day = 1;
                    sdata->hour = 0;
                    sdata->minute = 0;
                }

                if(json_object_object_get_ex(node, "dow-bits", &child))
                {
                    sdata->dow_bits = pcat_controller_dow_bits_rotate(
                        json_object_get_int(child) & 0xFF, dow_shift);
                }

                g_ptr_array_add(uconfig_data->power_schedule_data, sdata);
            }
        }
    }
    pcat_main_user_config_data_sync();

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);

    pcat_pmu_manager_schedule_time_update();
}

static void pcat_controller_command_schedule_power_event_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child, *array, *node;
    guint i;
    PCatManagerPowerScheduleData *sdata;
    const PCatManagerUserConfigData *uconfig_data;
    GDateTime *dt1, *dt2;
    gint dow_shift;

    uconfig_data = pcat_main_user_config_data_get();

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    array = json_object_new_array();

    if(uconfig_data->power_schedule_data!=NULL)
    {
        for(i=0;i<uconfig_data->power_schedule_data->len;i++)
        {
            sdata = g_ptr_array_index(uconfig_data->power_schedule_data, i);
            node = json_object_new_object();

            child = json_object_new_int(sdata->enabled ? 1 : 0);
            json_object_object_add(node, "enabled", child);

            child = json_object_new_int(sdata->enable_bits);
            json_object_object_add(node, "enable-bits", child);

            child = json_object_new_int(sdata->action ? 1 : 0);
            json_object_object_add(node, "action", child);

            dt1 = g_date_time_new_utc(sdata->year, sdata->month,
                sdata->day, sdata->hour, sdata->minute, 0);
            dt2 = NULL;
            dow_shift = 0;
            if(dt1!=NULL)
            {
                dt2 = g_date_time_to_local(dt1);
                if(dt2!=NULL)
                {
                    dow_shift = pcat_controller_dow_diff(dt1, dt2);
                }
                g_date_time_unref(dt1);
            }

            if(dt2!=NULL)
            {
                child = json_object_new_int(g_date_time_get_year(dt2));
                json_object_object_add(node, "year", child);

                child = json_object_new_int(g_date_time_get_month(dt2));
                json_object_object_add(node, "month", child);

                child = json_object_new_int(g_date_time_get_day_of_month(dt2));
                json_object_object_add(node, "day", child);

                child = json_object_new_int(g_date_time_get_hour(dt2));
                json_object_object_add(node, "hour", child);

                child = json_object_new_int(g_date_time_get_minute(dt2));
                json_object_object_add(node, "minute", child);

                g_date_time_unref(dt2);
            }
            else
            {
                child = json_object_new_int(2000);
                json_object_object_add(node, "year", child);

                child = json_object_new_int(1);
                json_object_object_add(node, "month", child);

                child = json_object_new_int(1);
                json_object_object_add(node, "day", child);

                child = json_object_new_int(0);
                json_object_object_add(node, "hour", child);

                child = json_object_new_int(0);
                json_object_object_add(node, "minute", child);
            }

            /* Back to the user's local weekdays; see
             * pcat_controller_dow_bits_rotate(). */
            child = json_object_new_int(pcat_controller_dow_bits_rotate(
                sdata->dow_bits, dow_shift));
            json_object_object_add(node, "dow-bits", child);

            json_object_array_add(array, node);
        }
    }

    json_object_object_add(rroot, "event-list", array);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_modem_status_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    PCatModemManagerMode mode = PCAT_MODEM_MANAGER_MODE_NONE;
    PCatModemManagerSIMState sim_state = PCAT_MODEM_MANAGER_SIM_STATE_ABSENT;
    gint signal_strength = 0;
    gchar *isp_name = NULL;
    gchar *isp_plmn = NULL;
    gint code = 0;
    const gchar *mode_str = "none", *sim_state_str = "absent";
    gboolean rfkill_state = FALSE;
    gboolean iface_enabled;

    rroot = json_object_new_object();
    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    if(!pcat_modem_manager_status_get(&mode, &sim_state, &rfkill_state,
        &signal_strength, &isp_name, &isp_plmn))
    {
        code = 1;
    }

    child = json_object_new_int(code);
    json_object_object_add(rroot, "code", child);

    switch(mode)
    {
        case PCAT_MODEM_MANAGER_MODE_2G:
        {
            mode_str = "2g";
            break;
        }
        case PCAT_MODEM_MANAGER_MODE_3G:
        {
            mode_str = "3g";
            break;
        }
        case PCAT_MODEM_MANAGER_MODE_LTE:
        {
            mode_str = "lte";
            break;
        }
        case PCAT_MODEM_MANAGER_MODE_5G:
        {
            mode_str = "5g";
            break;
        }
        default:
        {
            break;
        }
    }

    iface_enabled = pcat_modem_manager_iface_state_get();

    if(iface_enabled)
    {
        switch(sim_state)
        {
            case PCAT_MODEM_MANAGER_SIM_STATE_ABSENT:
            {
                sim_state_str = "absent";
                break;
            }
            case PCAT_MODEM_MANAGER_SIM_STATE_NOT_READY:
            {
                sim_state_str = "not-ready";
                break;
            }
            case PCAT_MODEM_MANAGER_SIM_STATE_READY:
            {
                sim_state_str = "ready";
                break;
            }
            case PCAT_MODEM_MANAGER_SIM_STATE_PIN:
            {
                sim_state_str = "need-pin";
                break;
            }
            case PCAT_MODEM_MANAGER_SIM_STATE_PUK:
            {
                sim_state_str = "need-puk";
                break;
            }
            case PCAT_MODEM_MANAGER_SIM_STATE_NETWORK_PERSONALIZATION:
            {
                sim_state_str = "personalized-network";
                break;
            }
            case PCAT_MODEM_MANAGER_SIM_STATE_BAD:
            {
                sim_state_str = "bad";
                break;
            }
            default:
            {
                break;
            }
        }
    }
    else
    {
        sim_state_str = "unknown";
        signal_strength = -1;
    }

    child = json_object_new_string(mode_str);
    json_object_object_add(rroot, "mode", child);

    child = json_object_new_int(iface_enabled ? 1 : 0);
    json_object_object_add(rroot, "interface-enabled", child);

    child = json_object_new_int(rfkill_state ? 1 : 0);
    json_object_object_add(rroot, "rfkill-state", child);

    child = json_object_new_string(sim_state_str);
    json_object_object_add(rroot, "sim-state", child);

    child = json_object_new_string(isp_name!=NULL ? isp_name : "");
    json_object_object_add(rroot, "isp-name", child);

    child = json_object_new_string(isp_plmn!=NULL ? isp_plmn : "");
    json_object_object_add(rroot, "isp-lpmn", child);
    
    child = json_object_new_int(signal_strength);
    json_object_object_add(rroot, "signal-strength", child);

    g_free(isp_name);
    g_free(isp_plmn);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_network_route_mode_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    PCatManagerRouteMode mode;
    const gchar *mode_str = "none";

    rroot = json_object_new_object();

    mode = pcat_main_network_route_mode_get();

    switch(mode)
    {
        case PCAT_MANAGER_ROUTE_MODE_WIRED:
        {
            mode_str = "wired";
            break;
        }
        case PCAT_MANAGER_ROUTE_MODE_MOBILE:
        {
            mode_str = "mobile";
            break;
        }
        case PCAT_MANAGER_ROUTE_MODE_UNKNOWN:
        {
            mode_str = "unknown";
            break;
        }
        default:
        {
            break;
        }
    }

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    child = json_object_new_string(mode_str);
    json_object_object_add(rroot, "mode", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_charger_on_auto_start_set_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    PCatManagerUserConfigData *uconfig_data;

    uconfig_data = pcat_main_user_config_data_get();

    if(json_object_object_get_ex(root, "state", &child))
    {
        uconfig_data->charger_on_auto_start = (json_object_get_int(child)!=0);
        uconfig_data->dirty = TRUE;
    }

    if(json_object_object_get_ex(root, "timeout", &child))
    {
        uconfig_data->charger_on_auto_start_timeout =
            json_object_get_int(child);
        uconfig_data->dirty = TRUE;
    }

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);

    pcat_pmu_manager_charger_on_auto_start(
        uconfig_data->charger_on_auto_start);
    pcat_main_user_config_data_sync();
}

static void pcat_controller_command_charger_on_auto_start_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    const PCatManagerUserConfigData *uconfig_data;
    gint64 countdown;

    uconfig_data = pcat_main_user_config_data_get();

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    child = json_object_new_int(uconfig_data->charger_on_auto_start ? 1 : 0);
    json_object_object_add(rroot, "state", child);

    child = json_object_new_int(uconfig_data->charger_on_auto_start_timeout);
    json_object_object_add(rroot, "timeout", child);

    countdown = (g_get_monotonic_time() -
        pcat_pmu_manager_charger_on_auto_start_last_timestamp_get()) /
        1000000L;
    countdown = uconfig_data->charger_on_auto_start_timeout - countdown;

    child = json_object_new_int(countdown);
    json_object_object_add(rroot, "countdown", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_pmu_fw_version_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    const gchar *version_str;

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    version_str = pcat_pmu_manager_pmu_fw_version_get();

    child = json_object_new_string(version_str!=NULL ? version_str : "");
    json_object_object_add(rroot, "version", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_pmu_hw_version_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    /* Board revision as reported by the MCU: "PCAT2-REV1" (A1~A3) /
     * "PCAT2-REV2" (A4) on firmware >= RA2E1260807000, "NT2421A4" on
     * older jumper-blind firmware, "" until the MCU has answered. */
    struct json_object *rroot, *child;
    const gchar *version_str;

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    version_str = pcat_pmu_manager_pmu_hw_version_get();

    child = json_object_new_string(version_str!=NULL ? version_str : "");
    json_object_object_add(rroot, "version", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_modem_rfkill_mode_set_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    gboolean state = FALSE;

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    if(json_object_object_get_ex(root, "state", &child))
    {
        state = (json_object_get_int(child)!=0);
    }

    pcat_modem_manager_device_rfkill_mode_set(state);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_modem_network_setup_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    const gchar *apn_str = NULL;
    const gchar *user_str = NULL;
    const gchar *password_str = NULL;
    const gchar *auth_str = NULL;
    PCatManagerUserConfigData *uconfig_data;

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    uconfig_data = pcat_main_user_config_data_get();

    if(json_object_object_get_ex(root, "apn", &child))
    {
        apn_str = json_object_get_string(child);
        if(apn_str!=NULL && *apn_str=='\0')
        {
            apn_str = NULL;
        }

        g_free(uconfig_data->modem_dial_apn);
        uconfig_data->modem_dial_apn = g_strdup(apn_str);

        uconfig_data->dirty = TRUE;
    }

    if(json_object_object_get_ex(root, "user", &child))
    {
        user_str = json_object_get_string(child);
        if(user_str!=NULL && *user_str=='\0')
        {
            user_str = NULL;
        }

        g_free(uconfig_data->modem_dial_user);
        uconfig_data->modem_dial_user = g_strdup(user_str);

        uconfig_data->dirty = TRUE;
    }
    if(json_object_object_get_ex(root, "password", &child))
    {
        password_str = json_object_get_string(child);
        if(password_str!=NULL && *password_str=='\0')
        {
            password_str = NULL;
        }

        g_free(uconfig_data->modem_dial_password);
        uconfig_data->modem_dial_password = g_strdup(password_str);

        uconfig_data->dirty = TRUE;
    }
    if(json_object_object_get_ex(root, "auth", &child))
    {
        auth_str = json_object_get_string(child);
        if(auth_str!=NULL && *auth_str=='\0')
        {
            auth_str = NULL;
        }

        g_free(uconfig_data->modem_dial_auth);
        uconfig_data->modem_dial_auth = g_strdup(auth_str);

        uconfig_data->dirty = TRUE;
    }

    if(json_object_object_get_ex(root, "disable-connection-5g-fail-auto-reset",
        &child))
    {
        uconfig_data->modem_disable_5g_fail_auto_reset =
            (json_object_get_int(child)!=0);

        uconfig_data->dirty = TRUE;
    }
    if(json_object_object_get_ex(root, "modem-iface-auto-stop-if-wired",
        &child))
    {
        uconfig_data->modem_iface_auto_stop = (json_object_get_int(child)!=0);
        pcat_main_network_modem_iface_auto_stop_set(
            uconfig_data->modem_iface_auto_stop);
        uconfig_data->dirty = TRUE;
    }

    pcat_main_user_config_data_sync();

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_modem_network_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    const PCatManagerUserConfigData *uconfig_data;
    PCatModemManagerDeviceType device_type;
    const gchar *device_type_str = "none";

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    uconfig_data = pcat_main_user_config_data_get();

    device_type = pcat_modem_manager_device_type_get();
    switch(device_type)
    {
        case PCAT_MODEM_MANAGER_DEVICE_5G:
        {
            device_type_str = "5g";
            break;
        }
        case PCAT_MODEM_MANAGER_DEVICE_GENERAL:
        {
            device_type_str = "lte";
            break;
        }
        default:
        {
            break;
        }
    }

    child = json_object_new_string(device_type_str);
    json_object_object_add(rroot, "device-type", child);

    child = json_object_new_string(uconfig_data->modem_dial_apn!=NULL ?
        uconfig_data->modem_dial_apn : "");
    json_object_object_add(rroot, "apn", child);

    child = json_object_new_string(uconfig_data->modem_dial_user!=NULL ?
        uconfig_data->modem_dial_user : "");
    json_object_object_add(rroot, "user", child);

    child = json_object_new_string(uconfig_data->modem_dial_password!=NULL ?
        uconfig_data->modem_dial_password : "");
    json_object_object_add(rroot, "password", child);

    child = json_object_new_string(uconfig_data->modem_dial_auth!=NULL ?
        uconfig_data->modem_dial_auth : "");
    json_object_object_add(rroot, "auth", child);

    child = json_object_new_int(uconfig_data->modem_disable_5g_fail_auto_reset
        ? 1 : 0);
    json_object_object_add(rroot, "disable-connection-5g-fail-auto-reset",
        child);

    child = json_object_new_int(uconfig_data->modem_iface_auto_stop ? 1 : 0);
    json_object_object_add(rroot, "modem-iface-auto-stop-if-wired", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_pmu_io_set_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    gint state;

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    if(json_object_object_get_ex(root, "status-led-v2-enabled", &child))
    {
        state = json_object_get_int(child);
        pcat_pmu_manager_status_led_v2_state_set(state!=0);
    }

    if(json_object_object_get_ex(root, "beeper-enabled", &child))
    {
        state = json_object_get_int(child);
        pcat_pmu_manager_beeper_state_set(state!=0);
    }

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_pmu_io_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    gboolean state;

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    state = pcat_pmu_manager_status_led_v2_state_get();
    child = json_object_new_int(state ? 1 : 0);
    json_object_object_add(rroot, "status-led-v2-enabled", child);

    state = pcat_pmu_manager_beeper_state_get();
    child = json_object_new_int(state ? 1 : 0);
    json_object_object_add(rroot, "beeper-enabled", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

/* ── MCU-owned LED/beeper schedule (fw >= RA2E1260808000) ──────────────────
 * The MCU evaluates the daily windows against its own RTC; this daemon is a
 * translator: JSON (docs/ctrl_cmd.md §5 in pcat-manager-web) to the 10-byte
 * SET / 13-byte GET wire shape, plus the UTC RTC sync the engine's
 * time_valid latch depends on. */

static gint pcat_controller_io_schedule_mode_parse(struct json_object *node)
{
    const gchar *s;
    gint v;

    if(node==NULL)
    {
        return 1; /* absent channel -> "on", the engine's own default */
    }

    if(json_object_is_type(node, json_type_string))
    {
        s = json_object_get_string(node);
        if(g_strcmp0(s, "off")==0)
        {
            return 0;
        }
        if(g_strcmp0(s, "on")==0)
        {
            return 1;
        }
        if(g_strcmp0(s, "timed")==0)
        {
            return 2;
        }

        return -1;
    }

    v = json_object_get_int(node);

    return (v >= 0 && v <= 2) ? v : -1;
}

static const gchar *pcat_controller_io_schedule_mode_name(guint8 mode)
{
    switch(mode)
    {
        case 0: return "off";
        case 2: return "timed";
        default: return "on";
    }
}

/* Parse one channel object into mode/start_h/start_m/end_h/end_m.
 * Returns FALSE on an invalid mode or an out-of-range time. */
static gboolean pcat_controller_io_schedule_channel_parse(
    struct json_object *channel, guint8 *out)
{
    struct json_object *child;
    gint mode, v;
    static const gchar *time_keys[4] =
        {"start_hour", "start_minute", "end_hour", "end_minute"};
    static const gint time_max[4] = {23, 59, 23, 59};
    gsize i;

    child = NULL;
    if(channel!=NULL)
    {
        json_object_object_get_ex(channel, "mode", &child);
    }
    mode = pcat_controller_io_schedule_mode_parse(child);
    if(mode < 0)
    {
        return FALSE;
    }
    out[0] = (guint8)mode;

    for(i=0;i<4;i++)
    {
        v = 0;
        if(channel!=NULL &&
            json_object_object_get_ex(channel, time_keys[i], &child))
        {
            v = json_object_get_int(child);
        }
        if(v < 0 || v > time_max[i])
        {
            return FALSE;
        }
        out[1 + i] = (guint8)v;
    }

    return TRUE;
}

static void pcat_controller_command_pmu_date_time_sync_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;

    pcat_pmu_manager_date_time_sync();

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_pmu_io_schedule_set_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    guint8 sched[PCAT_PMU_MANAGER_IO_SCHEDULE_SET_LEN];
    gboolean supported = FALSE;
    gint code = 0;

    child = NULL;
    json_object_object_get_ex(root, "led", &child);
    if(!pcat_controller_io_schedule_channel_parse(child, sched))
    {
        code = 1;
    }

    child = NULL;
    json_object_object_get_ex(root, "beeper", &child);
    if(!pcat_controller_io_schedule_channel_parse(child, sched + 5))
    {
        code = 1;
    }

    if(code==0)
    {
        if(!pcat_pmu_manager_io_schedule_set(sched))
        {
            code = 2;
        }
    }

    pcat_pmu_manager_io_schedule_snapshot_get(NULL, &supported);

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    /* code 0 means queued (the UART transaction is async); "supported"
     * reports whether this MCU has ever answered a schedule command, so a
     * client can tell "queued into an engine" from "queued into the void". */
    child = json_object_new_int(code);
    json_object_object_add(rroot, "code", child);

    child = json_object_new_int(supported ? 1 : 0);
    json_object_object_add(rroot, "supported", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static struct json_object *pcat_controller_io_schedule_channel_json(
    const guint8 *ch)
{
    struct json_object *node, *child;

    node = json_object_new_object();

    child = json_object_new_string(
        pcat_controller_io_schedule_mode_name(ch[0]));
    json_object_object_add(node, "mode", child);

    child = json_object_new_int(ch[1]);
    json_object_object_add(node, "start_hour", child);
    child = json_object_new_int(ch[2]);
    json_object_object_add(node, "start_minute", child);
    child = json_object_new_int(ch[3]);
    json_object_object_add(node, "end_hour", child);
    child = json_object_new_int(ch[4]);
    json_object_object_add(node, "end_minute", child);

    return node;
}

static void pcat_controller_command_pmu_io_schedule_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    guint8 snapshot[PCAT_PMU_MANAGER_IO_SCHEDULE_GET_LEN];
    gboolean supported = FALSE;
    gboolean valid;

    valid = pcat_pmu_manager_io_schedule_snapshot_get(snapshot, &supported);

    /* Answer from the cache, then refresh it: the UART round trip is async,
     * so this reply may be one poll stale, but the set-ack path already
     * re-reads after every accepted write and the next poll converges. */
    pcat_pmu_manager_io_schedule_refresh();

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    child = json_object_new_int(supported ? 1 : 0);
    json_object_object_add(rroot, "supported", child);

    child = json_object_new_int(valid ? 1 : 0);
    json_object_object_add(rroot, "valid", child);

    if(valid)
    {
        json_object_object_add(rroot, "led",
            pcat_controller_io_schedule_channel_json(snapshot));
        json_object_object_add(rroot, "beeper",
            pcat_controller_io_schedule_channel_json(snapshot + 5));

        child = json_object_new_int(snapshot[10]);
        json_object_object_add(rroot, "current_led", child);

        child = json_object_new_int(snapshot[11]);
        json_object_object_add(rroot, "current_beeper", child);

        child = json_object_new_int(snapshot[12] & 1);
        json_object_object_add(rroot, "time_valid", child);

        child = json_object_new_int(snapshot[12]);
        json_object_object_add(rroot, "flags", child);
    }

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_pmu_beep_play_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child, *array, *node;
    guint16 *tone_hz = NULL, *tone_ms = NULL;
    guint step_count = 0;
    gboolean loop = FALSE;
    gint code = 0;
    size_t array_len, i;

    /* Default tone if no sequence is given: a single 2700Hz beep for 300ms. */
    const guint16 default_hz[] = {2700};
    const guint16 default_ms[] = {300};

    if(json_object_object_get_ex(root, "loop", &child))
    {
        loop = (json_object_get_int(child)!=0);
    }

    if(json_object_object_get_ex(root, "tones", &array) &&
        json_object_get_type(array)==json_type_array)
    {
        array_len = json_object_array_length(array);

        if(array_len > 0)
        {
            tone_hz = g_new0(guint16, array_len);
            tone_ms = g_new0(guint16, array_len);

            for(i=0;i<array_len;i++)
            {
                node = json_object_array_get_idx(array, i);
                if(node==NULL)
                {
                    continue;
                }

                if(json_object_object_get_ex(node, "hz", &child))
                {
                    tone_hz[step_count] = (guint16)json_object_get_int(child);
                }
                if(json_object_object_get_ex(node, "ms", &child))
                {
                    tone_ms[step_count] = (guint16)json_object_get_int(child);
                }

                step_count++;
            }
        }
    }

    if(step_count > 0)
    {
        if(!pcat_pmu_manager_beeper_play(tone_hz, tone_ms, step_count, loop))
        {
            code = 1;
        }
    }
    else
    {
        if(!pcat_pmu_manager_beeper_play(default_hz, default_ms,
            G_N_ELEMENTS(default_hz), loop))
        {
            code = 1;
        }
    }

    g_free(tone_hz);
    g_free(tone_ms);

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(code);
    json_object_object_add(rroot, "code", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static gboolean pcat_controller_hex_nibble(gchar c, guint8 *v)
{
    if(c >= '0' && c <= '9')
    {
        *v = (guint8)(c - '0');
        return TRUE;
    }
    if(c >= 'a' && c <= 'f')
    {
        *v = (guint8)(c - 'a' + 10);
        return TRUE;
    }
    if(c >= 'A' && c <= 'F')
    {
        *v = (guint8)(c - 'A' + 10);
        return TRUE;
    }

    return FALSE;
}

/* Transparent passthrough to the MCU: caller names the command id and supplies
 * an opaque hex payload, this daemon just frames it and sends it.
 *
 *   {"command":"pmu-raw-command","mcu-command":3,"payload":"","need-ack":1}
 *
 * (the example above is PMU_HW_VERSION_GET, which has a named command of its
 * own already -- it is spelled out here only to show the argument shape.)
 *
 * "payload" is optional; when present it must be an even-length hex string.
 * "need-ack" defaults to 1.
 *
 * This is deliberately generic. It exists so that commands documented outside
 * this repository (factory / service commands) can be issued without this
 * daemon knowing anything about them, so please do not "helpfully" add named
 * wrappers or a whitelist of known ids here.
 *
 * code 0 means the frame was QUEUED, not that the MCU accepted it: replies are
 * matched positionally against the single in-flight command and are not routed
 * back to the socket client, so an unknown or rejected command is
 * indistinguishable from a successful one from here.
 */
static void pcat_controller_command_pmu_raw_command_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    const gchar *payload_hex = NULL;
    guint8 *payload = NULL;
    guint16 payload_len = 0;
    gint mcu_command = -1;
    gboolean need_ack = TRUE;
    gint code = 0;
    gsize hex_len, i;
    guint8 hi, lo;

    if(json_object_object_get_ex(root, "mcu-command", &child))
    {
        mcu_command = json_object_get_int(child);
    }
    if(json_object_object_get_ex(root, "need-ack", &child))
    {
        need_ack = (json_object_get_int(child)!=0);
    }
    if(json_object_object_get_ex(root, "payload", &child))
    {
        payload_hex = json_object_get_string(child);
    }

    if(mcu_command < 0 || mcu_command > 0xFFFF)
    {
        code = 1;
    }
    else if(payload_hex!=NULL && payload_hex[0]!='\0')
    {
        hex_len = strlen(payload_hex);
        if(hex_len % 2 != 0 || hex_len / 2 > G_MAXUINT16)
        {
            code = 2;
        }
        else
        {
            payload = g_new0(guint8, hex_len / 2);
            for(i=0;i<hex_len;i+=2)
            {
                if(!pcat_controller_hex_nibble(payload_hex[i], &hi) ||
                    !pcat_controller_hex_nibble(payload_hex[i+1], &lo))
                {
                    code = 2;
                    break;
                }
                payload[i/2] = (guint8)((hi << 4) | lo);
            }
            if(code==0)
            {
                payload_len = (guint16)(hex_len / 2);
            }
        }
    }

    if(code==0)
    {
        if(!pcat_pmu_manager_raw_command_send((guint16)mcu_command, payload,
            payload_len, need_ack))
        {
            code = 3;
        }
    }

    g_free(payload);

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(code);
    json_object_object_add(rroot, "code", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_power_on_mode_set_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    gboolean mode = FALSE;

    if(json_object_object_get_ex(root, "mode", &child))
    {
        mode = (json_object_get_int(child)!=0);
    }

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);

    pcat_pmu_manager_power_on_mode_v2_state_set(mode);
}

static void pcat_controller_command_power_on_mode_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    gboolean mode;

    mode = pcat_pmu_manager_power_on_mode_v2_state_get();

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    child = json_object_new_int(mode ? 1 : 0);
    json_object_object_add(rroot, "mode", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_charge_threshold_set_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    guint value = 100;

    if(json_object_object_get_ex(root, "value", &child))
    {
        value = json_object_get_int(child);
    }

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);

    pcat_pmu_manager_charge_threshold_set(value);
}

static void pcat_controller_command_charge_threshold_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    guint value;

    value = pcat_pmu_manager_charge_threshold_get();

    /* Reply with the cached value, but also fire an async re-query at the
     * MCU (the source of truth) so a follow-up get returns the MCU's actual
     * limit. Clients poll this command to stay in sync. */
    pcat_pmu_manager_charge_threshold_refresh();

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    child = json_object_new_int(value);
    json_object_object_add(rroot, "value", child);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_battery_info_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    guint full_capacity = 0, cycle_count = 0, nominal_capacity = 0, flags = 0;
    guint internal_resistance_mohm = 0, runtime_seconds = 0;
    guint rint_parasitic_mohm = 0;
    gboolean rint_parasitic_valid = FALSE;
    guint mid_voltage_mv = 0;
    guint soc_raw_x10 = 0, soc_empty_pct = 0, disp_a_x1000 = 0;
    gint disp_b_x100 = 0;
    guint chg_gain_x1000 = 0, cur_trim_a_x1000 = 0;
    gint cur_trim_b_ma = 0;
    guint remain_mah = 0, consumed_mwh = 0, charged_mwh = 0;
    guint proto_ver = 0, health_pct = 0xFF;
    guint minutes_to_empty = 0xFFFF, minutes_to_full = 0xFFFF;
    gint gauge_temp_c = 25;
    guint temp_empty_extra_x10 = 0, r_temp_factor_x1000 = 1000;
    guint mcu_uptime_seconds = 0, mcu_since_sleep_seconds = 0;
    guint mcu_sleep_count = 0;
    gboolean valid, ext_valid, mid_valid, factor_valid, energy_valid;
    gboolean proto_valid, temp_comp_valid, mcu_uptime_valid;

    valid = pcat_pmu_manager_battery_info_get(&full_capacity, &cycle_count,
        &nominal_capacity, &flags);
    ext_valid = pcat_pmu_manager_battery_info_ext_get(
        &internal_resistance_mohm, &runtime_seconds,
        &rint_parasitic_mohm, &rint_parasitic_valid);
    mid_valid = pcat_pmu_manager_battery_mid_voltage_get(&mid_voltage_mv);
    factor_valid = pcat_pmu_manager_battery_soc_factor_get(&soc_raw_x10,
        &soc_empty_pct, &disp_a_x1000, &disp_b_x100, &chg_gain_x1000,
        &cur_trim_a_x1000, &cur_trim_b_ma);
    energy_valid = pcat_pmu_manager_battery_energy_get(&remain_mah,
        &consumed_mwh, &charged_mwh);
    proto_valid = pcat_pmu_manager_battery_proto_get(&proto_ver, &health_pct,
        &minutes_to_empty, &minutes_to_full);
    temp_comp_valid = pcat_pmu_manager_battery_temp_comp_get(&gauge_temp_c,
        &temp_empty_extra_x10, &r_temp_factor_x1000);
    mcu_uptime_valid = pcat_pmu_manager_mcu_uptime_get(&mcu_uptime_seconds,
        &mcu_since_sleep_seconds, &mcu_sleep_count);

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    /* code 0 = data available. Non-zero means the MCU did not report battery
     * info, which is expected on firmware older than RA2E1260715004. */
    child = json_object_new_int(valid ? 0 : -1);
    json_object_object_add(rroot, "code", child);

    child = json_object_new_boolean(valid);
    json_object_object_add(rroot, "supported", child);

    if(valid)
    {
        child = json_object_new_int((gint)full_capacity);
        json_object_object_add(rroot, "full-capacity", child);

        child = json_object_new_int((gint)cycle_count);
        json_object_object_add(rroot, "cycle-count", child);

        child = json_object_new_int((gint)nominal_capacity);
        json_object_object_add(rroot, "nominal-capacity", child);

        /* TRUE once the MCU has completed a full discharge and measured the
         * real capacity; until then full-capacity is just the nominal value. */
        child = json_object_new_boolean((flags & 0x1)!=0);
        json_object_object_add(rroot, "capacity-learned", child);

        child = json_object_new_boolean((flags & 0x2)!=0);
        json_object_object_add(rroot, "learning-active", child);
    }

    /* Extended fields (MCU fw >= RA2E1260717006): learned pack internal
     * resistance and cumulative machine-on time. Absent on older firmware. */
    if(ext_valid)
    {
        /* Whole-loop measured resistance (cells + wiring/connector + MOSFET).
         * Kept under the original key for backward compatibility. */
        child = json_object_new_int((gint)internal_resistance_mohm);
        json_object_object_add(rroot, "internal-resistance-mohm", child);

        /* Split the measured resistance into its parts when the firmware
         * reports the parasitic constant (fw >= RA2E1260721001): the fixed
         * wiring/connector + protection-board MOSFET, and the cell-only
         * resistance (measured total minus parasitic, floored at 0). */
        if(rint_parasitic_valid)
        {
            guint battery_only_mohm =
                (internal_resistance_mohm > rint_parasitic_mohm) ?
                (internal_resistance_mohm - rint_parasitic_mohm) : 0;

            child = json_object_new_int((gint)rint_parasitic_mohm);
            json_object_object_add(rroot,
                "internal-resistance-parasitic-mohm", child);

            child = json_object_new_int((gint)battery_only_mohm);
            json_object_object_add(rroot,
                "internal-resistance-battery-mohm", child);
        }

        child = json_object_new_int64((gint64)runtime_seconds);
        json_object_object_add(rroot, "runtime-seconds", child);
    }

    /* Middle-point tap voltage (MCU fw >= RA2E1260718001): the 2P2S pack
     * center-tap in millivolts (P015, 180K/100K divider). Absent on older
     * firmware. */
    if(mid_valid)
    {
        child = json_object_new_int((gint)mid_voltage_mv);
        json_object_object_add(rroot, "mid-voltage-mv", child);
    }

    /* SOC display-factor diagnostics (MCU fw >= RA2E1260719001): raw SoC,
     * auto-learned display empty point, the resulting ax+b display transform,
     * charge-gain autolearn and per-unit current trim. Absent on older
     * firmware. See pmu-manager.h for field semantics. */
    if(factor_valid)
    {
        child = json_object_new_int((gint)soc_raw_x10);
        json_object_object_add(rroot, "soc-raw-x10", child);

        child = json_object_new_int((gint)soc_empty_pct);
        json_object_object_add(rroot, "soc-empty-learned-pct", child);

        child = json_object_new_int((gint)disp_a_x1000);
        json_object_object_add(rroot, "soc-disp-a-x1000", child);

        child = json_object_new_int(disp_b_x100);
        json_object_object_add(rroot, "soc-disp-b-x100", child);

        child = json_object_new_int((gint)chg_gain_x1000);
        json_object_object_add(rroot, "chg-gain-x1000", child);

        child = json_object_new_int((gint)cur_trim_a_x1000);
        json_object_object_add(rroot, "cur-trim-a-x1000", child);

        child = json_object_new_int(cur_trim_b_ma);
        json_object_object_add(rroot, "cur-trim-b-ma", child);
    }

    /* Remaining capacity / energy counters (MCU fw >= RA2E1260719002): raw
     * coulomb-counter values; energy accumulators reset at RK boot re-anchor
     * and at the full-charge anchor. Absent on older firmware. */
    if(energy_valid)
    {
        child = json_object_new_int((gint)remain_mah);
        json_object_object_add(rroot, "remain-mah", child);

        child = json_object_new_int64((gint64)consumed_mwh);
        json_object_object_add(rroot, "consumed-mwh", child);

        child = json_object_new_int64((gint64)charged_mwh);
        json_object_object_add(rroot, "charged-mwh", child);
    }

    /* Explicit protocol version, MCU-computed health and time estimates
     * (MCU fw >= RA2E1260719003). Sentinels (health 0xFF, minutes 0xFFFF)
     * are translated to absent keys so consumers just null-check. */
    if(proto_valid)
    {
        child = json_object_new_int((gint)proto_ver);
        json_object_object_add(rroot, "protocol-ver", child);

        if(health_pct <= 100)
        {
            child = json_object_new_int((gint)health_pct);
            json_object_object_add(rroot, "health-pct", child);
        }

        /* flags bit2 (battery-info proto >= 10, MCU fw >= RA2E1261016000):
         * the pack has reached a real 100% full-charge anchor at least once
         * since the MCU NV was last wiped. A charge limit below 100% never
         * reaches it, so the full->empty capacity learning never runs and the
         * MCU withholds health-pct. Older firmware leaves bit2 at 0 without
         * meaning "never charged", hence the version gate; absent = unknown. */
        if(valid && proto_ver >= 10)
        {
            child = json_object_new_boolean((flags & 0x4)!=0);
            json_object_object_add(rroot, "full-charge-seen", child);
        }
        if(minutes_to_empty < 0xFFFF)
        {
            child = json_object_new_int((gint)minutes_to_empty);
            json_object_object_add(rroot, "minutes-to-empty", child);
        }
        if(minutes_to_full < 0xFFFF)
        {
            child = json_object_new_int((gint)minutes_to_full);
            json_object_object_add(rroot, "minutes-to-full", child);
        }
    }

    /* Temperature-compensation diagnostics (MCU fw >= RA2E1260719009,
     * proto ver >= 7): the temperature the gauge is using, the cold-weather
     * display-empty uplift (x10 %) and the R_int temperature factor (x1000,
     * 1000 = 25C). Absent on older firmware. */
    if(temp_comp_valid)
    {
        child = json_object_new_int(gauge_temp_c);
        json_object_object_add(rroot, "gauge-temp-c", child);

        child = json_object_new_int((gint)temp_empty_extra_x10);
        json_object_object_add(rroot, "temp-empty-extra-x10", child);

        child = json_object_new_int((gint)r_temp_factor_x1000);
        json_object_object_add(rroot, "r-temp-factor-x1000", child);
    }

    /* MCU uptime diagnostics (MCU fw >= RA2E1260721006, proto ver >= 9):
     * seconds since the MCU last reset (awake + standby time; survives RK
     * reboots, zeroed by watchdog/fault resets), seconds since it last woke
     * from standby, and the standby-entry count. Aged since the last poll,
     * so the values are current. Absent on older firmware. */
    if(mcu_uptime_valid)
    {
        child = json_object_new_int64((gint64)mcu_uptime_seconds);
        json_object_object_add(rroot, "mcu-uptime-seconds", child);

        child = json_object_new_int64((gint64)mcu_since_sleep_seconds);
        json_object_object_add(rroot, "mcu-since-sleep-seconds", child);

        child = json_object_new_int((gint)mcu_sleep_count);
        json_object_object_add(rroot, "mcu-sleep-count", child);
    }

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static void pcat_controller_command_modem_log_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child;
    gint64 offset_in = -1;
    gint64 max_size_in = 65536;
    gchar *data = NULL, *exec_name = NULL, *valid;
    gsize data_size = 0, i;
    guint64 chunk_offset = 0, total_offset = 0, tail_offset = 0;
    guint id_vendor = 0, id_product = 0;
    gchar usb_id[16] = {0};

    if(json_object_object_get_ex(root, "offset", &child))
    {
        offset_in = json_object_get_int64(child);
    }
    if(json_object_object_get_ex(root, "max-size", &child))
    {
        max_size_in = json_object_get_int64(child);
    }
    if(max_size_in < 4096)
    {
        max_size_in = 4096;
    }
    if(max_size_in > 262144)
    {
        max_size_in = 262144;
    }

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    if(pcat_modem_manager_log_read(
        offset_in < 0 ? G_MAXUINT64 : (guint64)offset_in,
        (gsize)max_size_in, &data, &data_size, &chunk_offset,
        &total_offset, &tail_offset, &exec_name, &id_vendor, &id_product))
    {
        /* JSON strings cannot carry NUL or invalid UTF-8; modem output is
         * plain ASCII text, this is just belt and braces. */
        for(i=0;i<data_size;i++)
        {
            if(data[i]=='\0')
            {
                data[i] = '?';
            }
        }
        valid = g_utf8_make_valid(data, data_size);

        child = json_object_new_int(0);
        json_object_object_add(rroot, "code", child);

        child = json_object_new_string(valid);
        json_object_object_add(rroot, "log", child);

        child = json_object_new_int64((gint64)chunk_offset);
        json_object_object_add(rroot, "offset", child);

        child = json_object_new_int64((gint64)(chunk_offset + data_size));
        json_object_object_add(rroot, "next-offset", child);

        child = json_object_new_int64((gint64)total_offset);
        json_object_object_add(rroot, "total-offset", child);

        child = json_object_new_int64((gint64)tail_offset);
        json_object_object_add(rroot, "tail-offset", child);

        child = json_object_new_string(exec_name!=NULL ? exec_name : "");
        json_object_object_add(rroot, "exec", child);

        g_snprintf(usb_id, sizeof(usb_id), "%04x:%04x",
            id_vendor, id_product);
        child = json_object_new_string(usb_id);
        json_object_object_add(rroot, "usb-id", child);

        g_free(valid);
    }
    else
    {
        child = json_object_new_int(1);
        json_object_object_add(rroot, "code", child);
    }

    g_free(data);
    g_free(exec_name);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

/* SOC gauge diagnostic records drained from the MCU's RAM ring.
 *
 *   {"command":"soc-log-get","from-seq":120,"max-records":256}
 *
 * The MCU writes a record on every event that moves SoC plus a heartbeat, and
 * critically it keeps doing so while the host is powered down -- that window is
 * invisible to everything else, which is what makes this log worth having. Its
 * ring is only 32 slots, so pcat-manager drains it continuously and answers
 * from a much longer stitched history.
 *
 * "from-seq" is optional; without it the newest "max-records" are returned.
 * With it, records from that seq onwards are, oldest first, so a client polls
 * with the previous reply's last seq + 1.
 *
 * "supported" is false on MCU firmware older than RA2E1260727000, which never
 * answers the request. Note that code 0 with supported false is the honest
 * answer for "this daemon works, that firmware does not have the feature" --
 * an old daemon is instead distinguishable by not knowing this command at all.
 *
 * t is MCU uptime seconds (awake + standby), not wall clock: the MCU has no
 * calendar the host can trust across its own power cycles. Anchors come as a
 * pre/post pair sharing an event code, flagged by "pre"; the soc-raw-x10
 * difference across the pair is how far the anchor moved the estimate.
 */
static void pcat_controller_command_soc_log_get_func(
    PCatControllerData *ctrl_data,
    PCatControllerConnectionData *connection_data,
    const gchar *command, struct json_object *root)
{
    struct json_object *rroot, *child, *rec_array, *rec_obj;
    GArray *records = NULL;
    const PCatPMUManagerSOCLogRecord *rec;
    gboolean have_from_seq = FALSE;
    gint64 from_seq_in = 0, max_records_in = 256;
    guint32 from_seq = 0, seq_oldest = 0, seq_next = 0;
    guint log_version = 0, i;

    if(json_object_object_get_ex(root, "from-seq", &child))
    {
        from_seq_in = json_object_get_int64(child);
        if(from_seq_in >= 0)
        {
            have_from_seq = TRUE;
            from_seq = (guint32)from_seq_in;
        }
    }
    if(json_object_object_get_ex(root, "max-records", &child))
    {
        max_records_in = json_object_get_int64(child);
    }
    if(max_records_in < 1)
    {
        max_records_in = 1;
    }
    if(max_records_in > 1024)
    {
        max_records_in = 1024;
    }

    /* Nudge a drain so a client polling this command keeps the history current
     * even between the periodic 60s refreshes. It is asynchronous: this reply
     * carries what has already been collected. */
    pcat_pmu_manager_soc_log_refresh();

    rroot = json_object_new_object();

    child = json_object_new_string(command);
    json_object_object_add(rroot, "command", child);

    child = json_object_new_int(0);
    json_object_object_add(rroot, "code", child);

    if(!pcat_pmu_manager_soc_log_read(have_from_seq, from_seq,
        (guint)max_records_in, &records, &seq_oldest, &seq_next,
        &log_version))
    {
        child = json_object_new_boolean(FALSE);
        json_object_object_add(rroot, "supported", child);

        pcat_controller_unix_socket_output_json_push(ctrl_data,
            connection_data, rroot);
        json_object_put(rroot);

        return;
    }

    child = json_object_new_boolean(TRUE);
    json_object_object_add(rroot, "supported", child);

    child = json_object_new_int64((gint64)seq_oldest);
    json_object_object_add(rroot, "seq-oldest", child);

    child = json_object_new_int64((gint64)seq_next);
    json_object_object_add(rroot, "seq-next", child);

    child = json_object_new_int((gint)log_version);
    json_object_object_add(rroot, "log-version", child);

    rec_array = json_object_new_array();

    for(i=0;i<records->len;i++)
    {
        rec = &g_array_index(records, PCatPMUManagerSOCLogRecord, i);

        rec_obj = json_object_new_object();

        child = json_object_new_int64((gint64)rec->seq);
        json_object_object_add(rec_obj, "seq", child);

        child = json_object_new_int64((gint64)rec->t_sec);
        json_object_object_add(rec_obj, "t", child);

        child = json_object_new_int((gint)rec->v_mv);
        json_object_object_add(rec_obj, "v", child);

        child = json_object_new_int((gint)rec->i_ma);
        json_object_object_add(rec_obj, "i", child);

        child = json_object_new_int((gint)rec->vbus_mv);
        json_object_object_add(rec_obj, "vbus", child);

        child = json_object_new_int((gint)rec->soc_raw_x10);
        json_object_object_add(rec_obj, "soc-raw-x10", child);

        child = json_object_new_int((gint)rec->soc_disp_pct);
        json_object_object_add(rec_obj, "soc-disp", child);

        child = json_object_new_int((gint)rec->temp_c);
        json_object_object_add(rec_obj, "temp", child);

        child = json_object_new_int((gint)rec->event);
        json_object_object_add(rec_obj, "event", child);

        child = json_object_new_boolean(rec->pre);
        json_object_object_add(rec_obj, "pre", child);

        child = json_object_new_int((gint)rec->flags);
        json_object_object_add(rec_obj, "flags", child);

        json_object_array_add(rec_array, rec_obj);
    }

    json_object_object_add(rroot, "records", rec_array);

    g_array_unref(records);

    pcat_controller_unix_socket_output_json_push(ctrl_data, connection_data,
        rroot);
    json_object_put(rroot);
}

static PCatControllerCommandData g_pcat_controller_command_list[] =
{
    {
        .command = "pmu-status",
        .callback = pcat_controller_command_pmu_status_func
    },
    {
        .command = "schedule-power-event-set",
        .callback = pcat_controller_command_schedule_power_event_set_func
    },
    {
        .command = "schedule-power-event-get",
        .callback = pcat_controller_command_schedule_power_event_get_func
    },
    {
        .command = "modem-status-get",
        .callback = pcat_controller_command_modem_status_get_func,
    },
    {
        .command = "network-route-mode-get",
        .callback = pcat_controller_command_network_route_mode_get_func,
    },
    {
        .command = "charger-on-auto-start-set",
        .callback = pcat_controller_command_charger_on_auto_start_set_func,
    },
    {
        .command = "charger-on-auto-start-get",
        .callback = pcat_controller_command_charger_on_auto_start_get_func,
    },
    {
        .command = "pmu-fw-version-get",
        .callback = pcat_controller_command_pmu_fw_version_get_func,
    },
    {
        .command = "pmu-hw-version-get",
        .callback = pcat_controller_command_pmu_hw_version_get_func,
    },
    {
        .command = "modem-rfkill-mode-set",
        .callback = pcat_controller_command_modem_rfkill_mode_set_func,
    },
    {
        .command = "modem-network-setup",
        .callback = pcat_controller_command_modem_network_setup_func,
    },
    {
        .command = "modem-network-get",
        .callback = pcat_controller_command_modem_network_get_func,
    },
    {
        .command = "pmu-io-set",
        .callback = pcat_controller_command_pmu_io_set_func,
    },
    {
        .command = "pmu-io-get",
        .callback = pcat_controller_command_pmu_io_get_func,
    },
    {
        .command = "pmu-date-time-sync",
        .callback = pcat_controller_command_pmu_date_time_sync_func,
    },
    {
        .command = "pmu-io-schedule-set",
        .callback = pcat_controller_command_pmu_io_schedule_set_func,
    },
    {
        .command = "pmu-io-schedule-get",
        .callback = pcat_controller_command_pmu_io_schedule_get_func,
    },
    {
        .command = "pmu-beep-play",
        .callback = pcat_controller_command_pmu_beep_play_func,
    },
    {
        .command = "power-on-mode-set",
        .callback = pcat_controller_command_power_on_mode_set_func,
    },
    {
        .command = "power-on-mode-get",
        .callback = pcat_controller_command_power_on_mode_get_func,
    },
    {
        .command = "charge-threshold-set",
        .callback = pcat_controller_command_charge_threshold_set_func,
    },
    {
        .command = "charge-threshold-get",
        .callback = pcat_controller_command_charge_threshold_get_func,
    },
    {
        .command = "battery-info-get",
        .callback = pcat_controller_command_battery_info_get_func,
    },
    {
        .command = "pmu-raw-command",
        .callback = pcat_controller_command_pmu_raw_command_func,
    },
    {
        .command = "modem-log-get",
        .callback = pcat_controller_command_modem_log_get_func,
    },
    {
        .command = "soc-log-get",
        .callback = pcat_controller_command_soc_log_get_func,
    },
    { NULL, NULL }
};

static gboolean pcat_controller_unix_socket_open(
    PCatControllerData *ctrl_data)
{
    GSocketAddress *address;
    GSocketService *service;
    GError *error = NULL;

    if(ctrl_data->control_socket_service!=NULL)
    {
        return TRUE;
    }

    g_remove(PCAT_CONTROLLER_SOCKET_FILE);

    address = g_unix_socket_address_new(PCAT_CONTROLLER_SOCKET_FILE);
    if(address==NULL)
    {
        g_warning("Failed to create socket address for unix socket %s!",
            PCAT_CONTROLLER_SOCKET_FILE);

        return FALSE;
    }

    service = g_socket_service_new();
    if(service==NULL)
    {
        g_warning("Failed to create socket service for unix socket %s!",
            PCAT_CONTROLLER_SOCKET_FILE);
        g_object_unref(address);

        return FALSE;
    }

    if(!g_socket_listener_add_address(G_SOCKET_LISTENER(service),
        address, G_SOCKET_TYPE_STREAM, G_SOCKET_PROTOCOL_DEFAULT,
        NULL, NULL, &error))
    {
        g_warning("Failed to listen to unix socket %s: %s",
            PCAT_CONTROLLER_SOCKET_FILE, error!=NULL ?
            error->message : "Unknown");

        g_clear_error(&error);
        g_object_unref(service);
        g_object_unref(address);

        return FALSE;
    }

    g_object_unref(address);

    ctrl_data->control_socket_service = service;
    ctrl_data->control_connection_table = g_hash_table_new_full(
        g_direct_hash, g_direct_equal, NULL, (GDestroyNotify)
        pcat_controller_connection_data_free);
    g_socket_service_start(ctrl_data->control_socket_service);
    g_signal_connect(service, "incoming",
        G_CALLBACK(pcat_controller_unix_socket_incoming_func), ctrl_data);

    ctrl_data->connection_check_timeout_id = g_timeout_add_seconds(
        1, pcat_controller_unix_socket_connection_check_timeout_func,
        ctrl_data);

    return TRUE;
}

static void pcat_controller_unix_socket_close(
    PCatControllerData *ctrl_data)
{
    if(ctrl_data->connection_check_timeout_id > 0)
    {
        g_source_remove(ctrl_data->connection_check_timeout_id);
        ctrl_data->connection_check_timeout_id = 0;
    }

    if(ctrl_data->control_connection_table!=NULL)
    {
        g_hash_table_unref(ctrl_data->control_connection_table);
        ctrl_data->control_connection_table = NULL;
    }

    if(ctrl_data->control_socket_service!=NULL)
    {
        g_object_unref(ctrl_data->control_socket_service);
        ctrl_data->control_socket_service = NULL;
    }

    g_remove(PCAT_CONTROLLER_SOCKET_FILE);
}

gboolean pcat_controller_init()
{
    guint i;

    if(g_pcat_controller_data.initialized)
    {
        return TRUE;
    }

    if(!pcat_controller_unix_socket_open(&g_pcat_controller_data))
    {
        g_warning("Failed to open controller socket!");

        return FALSE;
    }

    g_pcat_controller_data.command_table = g_hash_table_new_full(
        g_str_hash, g_str_equal, g_free, NULL);
    for(i=0;g_pcat_controller_command_list[i].command!=NULL;i++)
    {
        g_hash_table_replace(g_pcat_controller_data.command_table,
            g_strdup(g_pcat_controller_command_list[i].command),
            g_pcat_controller_command_list[i].callback);
    }

    g_pcat_controller_data.initialized = TRUE;

    return TRUE;
}

void pcat_controller_uninit()
{
    if(!g_pcat_controller_data.initialized)
    {
        return;
    }

    pcat_controller_unix_socket_close(&g_pcat_controller_data);

    if(g_pcat_controller_data.command_table!=NULL)
    {
        g_hash_table_unref(g_pcat_controller_data.command_table);
        g_pcat_controller_data.command_table = NULL;
    }

    g_pcat_controller_data.initialized = FALSE;
}

