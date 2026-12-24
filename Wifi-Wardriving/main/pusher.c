/*
 * pusher — cliente HTTP hacia el listener en el gateway (ROADMAP §3.7).
 */

#include "pusher.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_netif_ip_addr.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_timer.h"
#include "jsonl_writer.h"
#include "pcap_store.h"
#include "scan_store.h"
#include "session.h"
#include "wifi_mgr.h"

#if CONFIG_WARDRIVE_WPS_ENROLLEE_ENABLE
#include "wps_enrollee.h"
#endif

static const char *TAG = "PUSHER";

#define MAX_BATCH_SCANS   1
#define HTTP_TIMEOUT_MS   20000
#define HTTP_TX_BUF_SIZE  4096
#define RESP_BUF_SIZE     256

static const uint32_t s_retry_delays_ms[] = {1000, 4000, 8000};

typedef struct {
    char buf[RESP_BUF_SIZE];
    size_t len;
} resp_acc_t;

static esp_err_t http_event_cb(esp_http_client_event_t *evt)
{
    if (evt->event_id == HTTP_EVENT_ON_DATA && evt->user_data != NULL && evt->data_len > 0) {
        resp_acc_t *acc = (resp_acc_t *)evt->user_data;
        size_t avail = (sizeof(acc->buf) - 1) - acc->len;
        size_t copy = ((size_t)evt->data_len < avail) ? (size_t)evt->data_len : avail;
        if (copy > 0) {
            memcpy(acc->buf + acc->len, evt->data, copy);
            acc->len += copy;
            acc->buf[acc->len] = '\0';
        }
    }
    return ESP_OK;
}

/**
 * @brief Construye el body JSONL (con '\n' por línea) para un lote de escaneos.
 */
static char *build_batch_body(const scan_result_t **items, size_t count, size_t *out_len)
{
    /* Buffer ESTÁTICO: sin malloc, para no fragmentar el heap del C5.
     *
     * Antes se reservaba memoria por escaneo y en cada ciclo. Con 50+ redes el
     * heap quedaba fragmentado y malloc fallaba aunque hubiera 37 KB libres,
     * dejando el push en "Sin memoria para serializar lote" permanentemente.
     *
     * La restricción es que solo cabe UN escaneo por cuerpo (MAX_BATCH_SCANS ya
     * es 1), porque el buffer es único y no reentrante. Si algún día se quiere
     * un lote mayor, habrá que concatenar con un segundo buffer o enviar de uno
     * en uno. */
    if (count != 1) {
        ESP_LOGE(TAG, "Lote de %u no soportado con buffer estático",
                 (unsigned)count);
        return NULL;
    }

    size_t len = 0;
    const char *line = build_scan_json_v1_static(items[0], session_get_id(), &len);
    if (line == NULL) {
        ESP_LOGE(TAG, "JSONL no cabe en el buffer estático (%d B): baja "
                 "CONFIG_WARDRIVE_MAX_APS o sube CONFIG_WARDRIVE_JSON_BUF_BYTES",
                 CONFIG_WARDRIVE_JSON_BUF_BYTES);
        return NULL;
    }
    *out_len = len;
    /* El buffer es estático: el llamador NO debe liberarlo. */
    return (char *)line;
}

typedef enum {
    BATCH_SENT_ALL = 0,
    BATCH_PARTIAL_BAD_LINE,
    BATCH_RETRYABLE_ERROR,
} batch_outcome_t;

/**
 * @brief Envía un único lote por HTTP POST y procesa el acuse del listener.
 */
static batch_outcome_t post_one_batch(const scan_result_t **items, size_t count,
                                      size_t *out_bytes_sent)
{
    *out_bytes_sent = 0;

    esp_ip4_addr_t gw;
    if (!wifi_mgr_is_connected() || !wifi_mgr_get_gateway_ip(&gw)) {
        return BATCH_RETRYABLE_ERROR;
    }

    size_t body_len = 0;
    char *body = build_batch_body(items, count, &body_len);
    if (body == NULL) {
        ESP_LOGE(TAG, "Sin memoria para serializar lote de %u escaneos", (unsigned)count);
        return BATCH_RETRYABLE_ERROR;
    }

    char url[80];
    snprintf(url, sizeof(url), "http://" IPSTR ":%d/scans",
             IP2STR(&gw), CONFIG_WARDRIVE_LISTENER_PORT);

    char hdr_first[16];
    char hdr_last[16];
    snprintf(hdr_first, sizeof(hdr_first), "%" PRIu32, items[0]->scan_id);
    snprintf(hdr_last, sizeof(hdr_last), "%" PRIu32, items[count - 1]->scan_id);

    resp_acc_t resp = {0};

#if CONFIG_WARDRIVE_WPS_ENROLLEE_ENABLE
    /* NO enviar mientras el enrollee WPS tiene la radio.
     *
     * Durante una sesión WPS el sensor se asocia a otro AP y cambia de canal.
     * Si en ese momento hay un POST en vuelo, el socket TCP queda colgado: el
     * cliente HTTP espera HTTP_TIMEOUT_MS y falla con
     * "transport_base: Poll timeout or error, errno=Connection already in
     * progress". Peor aún, deja lwIP en un estado del que no vuelve y el
     * sensor pierde el canal de control UDP.
     *
     * Devolver RETRYABLE aquí hace que el lote quede pendiente y se reenvíe en
     * el siguiente ciclo, cuando la radio ya está libre. El push no se pierde:
     * el ring buffer lo retiene. */
    if (wps_enrollee_busy()) {
        return BATCH_RETRYABLE_ERROR;
    }
#endif

    esp_http_client_config_t cfg = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .timeout_ms = HTTP_TIMEOUT_MS,
        /* Buffer de TX grande: con el default (512 B) el body se troceaba en
         * ~30 escrituras de 512 B, y si una sola expiraba el POST entero
         * fallaba con ESP_ERR_HTTP_WRITE_DATA. Con 4 KB son ~4 escrituras.
         * El PCAP (que ya funcionaba) usa buffer propio y bloques grandes. */
        .buffer_size_tx = HTTP_TX_BUF_SIZE,
        .event_handler = http_event_cb,
        .user_data = &resp,
    };

    esp_http_client_handle_t client = esp_http_client_init(&cfg);
    if (client == NULL) {
        return BATCH_RETRYABLE_ERROR;
    }

    esp_http_client_set_header(client, "Content-Type", "application/x-ndjson");
    /* OJO: NO enviar "Connection: close". Se probó para evitar el
     * "transport_base: errno=Connection already in progress", pero provocaba
     * que el cliente cerrase el socket ANTES de leer la respuesta, y el
     * servidor (listener.py) reventaba con BrokenPipeError al escribirla,
     * perdiendo la petición ya procesada. El error de transport_base se
     * resolvió por otra vía (timeout y buffer); ver historial. */
    esp_http_client_set_header(client, "X-Session-Id", session_get_id());
    esp_http_client_set_header(client, "X-First-Scan-Id", hdr_first);
    esp_http_client_set_header(client, "X-Last-Scan-Id", hdr_last);
    esp_http_client_set_post_field(client, body, (int)body_len);

    esp_err_t err = esp_http_client_perform(client);
    int status = (err == ESP_OK) ? esp_http_client_get_status_code(client) : -1;
    esp_http_client_cleanup(client);

    if (err != ESP_OK) {
        ESP_LOGW(TAG, "POST %s falló: %s", url, esp_err_to_name(err));
        return BATCH_RETRYABLE_ERROR;
    }

    cJSON *json = (resp.len > 0) ? cJSON_Parse(resp.buf) : NULL;
    if (json == NULL) {
        ESP_LOGW(TAG, "Respuesta HTTP %d no es JSON válido: '%s'", status, resp.buf);
        return BATCH_RETRYABLE_ERROR;
    }

    if (status == 200) {
        const cJSON *accepted = cJSON_GetObjectItemCaseSensitive(json, "accepted");
        const cJSON *first_bad = cJSON_GetObjectItemCaseSensitive(json, "first_bad_scan_id");

        if (cJSON_IsNumber(accepted) && (size_t)accepted->valueint == count) {
            scan_store_drop_n(count);
            *out_bytes_sent = body_len;
            cJSON_Delete(json);
            return BATCH_SENT_ALL;
        }
        if (cJSON_IsNumber(first_bad) && first_bad->valuedouble > 0) {
            uint32_t bad_id = (uint32_t)first_bad->valuedouble;
            size_t drained = scan_store_drop_before_id(bad_id);
            ESP_LOGW(TAG, "Aceptación parcial: first_bad_scan_id=%" PRIu32 " (drenados=%u)",
                     bad_id, (unsigned)drained);
            *out_bytes_sent = body_len;
            cJSON_Delete(json);
            return BATCH_PARTIAL_BAD_LINE;
        }
        cJSON_Delete(json);
        return BATCH_RETRYABLE_ERROR;
    }

    if (status == 400) {
        const cJSON *first_bad = cJSON_GetObjectItemCaseSensitive(json, "first_bad_scan_id");
        if (cJSON_IsNumber(first_bad) && first_bad->valuedouble > 0) {
            uint32_t bad_id = (uint32_t)first_bad->valuedouble;
            size_t drained = scan_store_drop_before_id(bad_id);
            ESP_LOGW(TAG, "HTTP 400: first_bad_scan_id=%" PRIu32 " (drenados=%u)",
                     bad_id, (unsigned)drained);
            cJSON_Delete(json);
            return BATCH_PARTIAL_BAD_LINE;
        }
    }

    ESP_LOGW(TAG, "HTTP %d inesperado: '%s'", status, resp.buf);
    cJSON_Delete(json);
    return BATCH_RETRYABLE_ERROR;
}

push_report_t pusher_flush_pending(void)
{
    push_report_t report = {
        .status = PUSH_STATUS_FAIL,
        .bytes_sent = 0,
        .pending_after = scan_store_count(),
    };

    if (report.pending_after == 0) {
        report.status = PUSH_STATUS_OK;
        return report;
    }

    /* §3.7: Si no hay conexión WiFi, no gastar timeouts — saltar directamente. */
    if (!wifi_mgr_is_connected()) {
        scan_store_mark_buffered(scan_store_count());
        report.pending_after = scan_store_count();
        return report;
    }

    bool used_retry = false;
    bool any_sent = false;

    while (scan_store_count() > 0) {
        const scan_result_t *batch[MAX_BATCH_SCANS];
        size_t count = scan_store_peek_batch(batch, MAX_BATCH_SCANS);
        if (count == 0) {
            break;
        }

        bool batch_done = false;
        const size_t max_attempts = 1 + (sizeof(s_retry_delays_ms) / sizeof(s_retry_delays_ms[0]));

        for (size_t attempt = 0; attempt < max_attempts; attempt++) {
            if (attempt > 0) {
                used_retry = true;
                if (!wifi_mgr_is_connected()) {
                    break;
                }
                vTaskDelay(pdMS_TO_TICKS(s_retry_delays_ms[attempt - 1]));
                if (!wifi_mgr_is_connected()) {
                    break;
                }
            }

            size_t sent_now = 0;
            batch_outcome_t out = post_one_batch(batch, count, &sent_now);
            /* Fallback: si un lote grande no cabe en heap contiguo de cJSON, reducir a 1 escaneo por POST. */
            if (out == BATCH_RETRYABLE_ERROR && sent_now == 0 && count > 1 && wifi_mgr_is_connected()) {
                out = post_one_batch(batch, 1, &sent_now);
            }
            report.bytes_sent += sent_now;

            if (out == BATCH_SENT_ALL) {
                any_sent = true;
                batch_done = true;
                break;
            }
            if (out == BATCH_PARTIAL_BAD_LINE) {
                /* Se drenó solo el prefijo válido; no ciclar infinitamente sobre la línea mala. */
                break;
            }
        }

        if (!batch_done) {
            /* Falló este lote tras los reintentos: marcar pendientes como buffered (§3.8). */
            scan_store_mark_buffered(scan_store_count());
            break;
        }
    }

    report.pending_after = scan_store_count();
    if (report.pending_after == 0 && any_sent) {
        report.status = used_retry ? PUSH_STATUS_RETRY : PUSH_STATUS_OK;
    } else if (any_sent) {
        report.status = PUSH_STATUS_RETRY;
    } else {
        report.status = PUSH_STATUS_FAIL;
    }
    return report;
}

bool pusher_flush_pcap(uint32_t scan_id, size_t *out_bytes_sent, uint32_t *out_pkts_sent)
{
    if (out_bytes_sent != NULL) {
        *out_bytes_sent = 0;
    }
    if (out_pkts_sent != NULL) {
        *out_pkts_sent = 0;
    }

    if (pcap_store_pending_bytes() == 0 || !wifi_mgr_is_connected()) {
        return false;
    }

    esp_ip4_addr_t gw;
    if (!wifi_mgr_get_gateway_ip(&gw)) {
        return false;
    }

    uint8_t *buf = NULL;
    size_t len = 0;
    uint32_t pkts = 0;
    if (!pcap_store_snapshot(&buf, &len, &pkts) || buf == NULL || len == 0) {
        free(buf);
        return false;
    }

    char url[80];
    snprintf(url, sizeof(url), "http://" IPSTR ":%d/pcap",
             IP2STR(&gw), CONFIG_WARDRIVE_LISTENER_PORT);

    char hdr_scan[16];
    char hdr_pkts[16];
    char hdr_ts[24];
    snprintf(hdr_scan, sizeof(hdr_scan), "%" PRIu32, scan_id);
    snprintf(hdr_pkts, sizeof(hdr_pkts), "%" PRIu32, pkts);
    snprintf(hdr_ts, sizeof(hdr_ts), "%" PRId64, esp_timer_get_time());

    resp_acc_t resp = {0};
    esp_http_client_config_t cfg = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .timeout_ms = HTTP_TIMEOUT_MS,
        .buffer_size_tx = HTTP_TX_BUF_SIZE,
        .event_handler = http_event_cb,
        .user_data = &resp,
    };

    esp_http_client_handle_t client = esp_http_client_init(&cfg);
    if (client == NULL) {
        free(buf);
        return false;
    }

    esp_http_client_set_header(client, "Content-Type", "application/octet-stream");
    esp_http_client_set_header(client, "Connection", "close");
    esp_http_client_set_header(client, "X-Session-Id", session_get_id());
    esp_http_client_set_header(client, "X-Scan-Id", hdr_scan);
    esp_http_client_set_header(client, "X-Pcap-Count", hdr_pkts);
    esp_http_client_set_header(client, "X-Device-Ts-Us", hdr_ts);
    esp_http_client_set_post_field(client, (const char *)buf, (int)len);

    esp_err_t err = esp_http_client_perform(client);
    int status = (err == ESP_OK) ? esp_http_client_get_status_code(client) : -1;
    esp_http_client_cleanup(client);
    free(buf);

    if (err == ESP_OK && status == 200) {
        pcap_store_consume(len, pkts);
        if (out_bytes_sent != NULL) {
            *out_bytes_sent = len;
        }
        if (out_pkts_sent != NULL) {
            *out_pkts_sent = pkts;
        }
        return true;
    }

    ESP_LOGW(TAG, "POST /pcap falló (status=%d, err=%s)", status, esp_err_to_name(err));
    return false;
}

const char *pusher_status_str(push_status_t status)
{
    switch (status) {
        case PUSH_STATUS_OK:
            return "OK";
        case PUSH_STATUS_RETRY:
            return "RETRY";
        case PUSH_STATUS_FAIL:
        default:
            return "FALLA";
    }
}
