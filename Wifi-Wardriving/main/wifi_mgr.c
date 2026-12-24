/*
 * wifi_mgr — gestión del STA «sigiloso» (ROADMAP §3.2).
 *
 * Multi-target: ESP32-S3 (2.4 GHz) y ESP32-C5 (2.4 + 5 GHz, Wi-Fi 6). En el C5
 * se fija el país regulatorio y el band mode AUTO para poder barrer y escuchar
 * también en 5 GHz.
 */

#include "wifi_mgr.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "esp_check.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_ip_addr.h"
#include "esp_random.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/timers.h"

static const char *TAG = "WIFI_MGR";

/* Rate-limit de reconexión (§3.2): 1 reintento cada 5 s, nunca en el handler. */
#define REINTENTO_CONEXION_MS 5000

static volatile bool s_conectado = false;
static volatile bool s_asociado = false;
static volatile bool s_conectando = false;
static volatile bool s_escaneando = false;
static volatile bool s_primer_intento_resuelto = false;
static volatile bool s_hay_bssid_propio = false;
static uint8_t s_bssid_propio[6] = {0};
static esp_ip4_addr_t s_ip_propia;
static esp_ip4_addr_t s_gateway;
static TimerHandle_t s_timer_reintento = NULL;

/* Reintento diferido: lo dispara el timer, no el handler de eventos. */
static void cb_reintento(TimerHandle_t timer)
{
    if (s_escaneando || s_conectado || s_conectando || s_asociado) {
        return;
    }
    ESP_LOGI(TAG, "Reintentando asociación al hotspot...");
    s_conectando = true;
    /* El resultado (éxito o nuevo fallo) llega por eventos. */
    esp_wifi_connect();
}

static void manejador_eventos(void *arg, esp_event_base_t base, int32_t id, void *datos)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        ESP_LOGI(TAG, "Interfaz STA iniciada, asociando al hotspot oculto...");
        s_conectando = true;
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_CONNECTED) {
        const wifi_event_sta_connected_t *evt = (const wifi_event_sta_connected_t *)datos;
        s_conectando = false;
        s_asociado = true;
        if (evt != NULL) {
            memcpy(s_bssid_propio, evt->bssid, 6);
            s_hay_bssid_propio = true;
            ESP_LOGI(TAG, "Asociado 802.11 (canal %u), esperando DHCP...", evt->channel);
        }
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        const wifi_event_sta_disconnected_t *evt = (const wifi_event_sta_disconnected_t *)datos;
        s_conectado = false;
        s_asociado = false;
        s_conectando = false;
        s_primer_intento_resuelto = true;
        if (!s_escaneando) {
            ESP_LOGW(TAG, "Desconectado (razón %d); reintento en %d ms",
                     evt ? evt->reason : -1, REINTENTO_CONEXION_MS);
            if (s_timer_reintento != NULL) {
                /* One-shot de 5 s: no bloquea el handler (§3.2). */
                xTimerStart(s_timer_reintento, 0);
            }
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *evt = (const ip_event_got_ip_t *)datos;
        s_ip_propia = evt->ip_info.ip;
        s_gateway = evt->ip_info.gw;
        s_conectado = true;
        s_conectando = false;
        s_primer_intento_resuelto = true;
        if (s_timer_reintento != NULL) {
            xTimerStop(s_timer_reintento, 0);
        }
        ESP_LOGI(TAG, "Asociado: IP=" IPSTR ", gateway=" IPSTR,
                 IP2STR(&s_ip_propia), IP2STR(&s_gateway));
    }
}

esp_err_t wifi_mgr_init(void)
{
    const char *ssid = CONFIG_WARDRIVE_WIFI_SSID;
    const char *clave = CONFIG_WARDRIVE_WIFI_PASS;

    /* Credenciales solo vía Kconfig: validación temprana con mensaje claro. */
    if (ssid[0] == '\0' || clave[0] == '\0') {
        ESP_LOGE(TAG, "Credenciales sin configurar: `idf.py menuconfig` → "
                      "Wardrive (sensor sigiloso)");
        return ESP_ERR_INVALID_STATE;
    }
    if (strlen(clave) < 8) {
        ESP_LOGE(TAG, "La clave WPA2 debe tener al menos 8 caracteres");
        return ESP_ERR_INVALID_STATE;
    }

    esp_netif_t *sta_netif = esp_netif_create_default_wifi_sta();

#if CONFIG_WARDRIVE_STATIC_IP
    /* IP ESTÁTICA: el sensor deja de bailar entre direcciones en cada reinicio.
     * Sin esto, cualquier comando en dos pasos (localizar y luego actuar) puede
     * fallar porque la IP cambió entre medias. */
    if (sta_netif != NULL) {
        esp_netif_dhcpc_stop(sta_netif);
        esp_netif_ip_info_t ip_info = {0};
        ip_info.ip.addr = esp_ip4addr_aton(CONFIG_WARDRIVE_STATIC_IP_ADDR);
        ip_info.netmask.addr = esp_ip4addr_aton(CONFIG_WARDRIVE_STATIC_NETMASK);
        ip_info.gw.addr = esp_ip4addr_aton(CONFIG_WARDRIVE_STATIC_GATEWAY);
        esp_err_t err_ip = esp_netif_set_ip_info(sta_netif, &ip_info);
        if (err_ip == ESP_OK) {
            ESP_LOGW(TAG, "IP FIJA: %s/%s gw %s",
                     CONFIG_WARDRIVE_STATIC_IP_ADDR,
                     CONFIG_WARDRIVE_STATIC_NETMASK,
                     CONFIG_WARDRIVE_STATIC_GATEWAY);
        } else {
            ESP_LOGE(TAG, "No se pudo fijar la IP (%s)", esp_err_to_name(err_ip));
        }
    }
#endif

    wifi_init_config_t cfg_init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_RETURN_ON_ERROR(esp_wifi_init(&cfg_init), TAG, "Fallo en esp_wifi_init");

    /* País regulatorio (C5): MANUAL para que el hotspot móvil no nos recorte
     * los canales 5 GHz con su IE de país. "01" = world safe mode (36-60). */
    if (CONFIG_WARDRIVE_COUNTRY_CODE[0] != '\0') {
        esp_err_t err_pais = esp_wifi_set_country_code(CONFIG_WARDRIVE_COUNTRY_CODE, false);
        if (err_pais == ESP_OK) {
            ESP_LOGI(TAG, "País regulatorio: %s (política manual)",
                     CONFIG_WARDRIVE_COUNTRY_CODE);
        } else {
            ESP_LOGW(TAG, "País '%s' rechazado (%s): se mantiene '01'",
                     CONFIG_WARDRIVE_COUNTRY_CODE, esp_err_to_name(err_pais));
        }
    }

    /* MAC aleatoria por sesión, ANTES de esp_wifi_start() (§3.2):
     * bit0 = 0 (unicast) y bit1 = 1 (locally administered); resto aleatorio. */
    uint8_t mac[6];
    esp_fill_random(mac, sizeof(mac));
    mac[0] = (uint8_t)((esp_random() & 0xFC) | 0x02);
    ESP_RETURN_ON_ERROR(esp_wifi_set_mac(WIFI_IF_STA, mac), TAG,
                        "No se pudo fijar la MAC aleatoria");
    ESP_LOGI(TAG, "MAC aleatoria de sesión: %02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    wifi_config_t wifi_cfg = { 0 };
    strlcpy((char *)wifi_cfg.sta.ssid, ssid, sizeof(wifi_cfg.sta.ssid));
    strlcpy((char *)wifi_cfg.sta.password, clave, sizeof(wifi_cfg.sta.password));
    /* Escaneo activo de todos los canales al asociar para encontrar SSID oculto a la primera. */
    wifi_cfg.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    wifi_cfg.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    /* Umbral abierto a WPA/WPA2/WPA3: el filtro por authmode es lo que producía
     * "Haven't to connect to a suitable AP now!" con hotspots WPA3 (por defecto
     * en Android recientes). La seguridad real la da la clave, no este umbral. */
    wifi_cfg.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    /* PMF capable (no required): necesario para SAE y aceptado por APs WPA2. */
    wifi_cfg.sta.pmf_cfg.capable = true;
    wifi_cfg.sta.pmf_cfg.required = false;

    ESP_RETURN_ON_ERROR(esp_wifi_set_mode(WIFI_MODE_STA), TAG,
                        "No se pudo fijar WIFI_MODE_STA (único modo permitido)");
    ESP_RETURN_ON_ERROR(esp_wifi_set_config(WIFI_IF_STA, &wifi_cfg), TAG,
                        "No se pudo aplicar la configuración STA");

    /* Reintento rate-limited: timer one-shot, disparado desde el evento
     * de desconexión pero ejecutado fuera del handler (§3.2). */
    s_timer_reintento = xTimerCreate("wdr_reintento",
                                     pdMS_TO_TICKS(REINTENTO_CONEXION_MS),
                                     pdFALSE, NULL, cb_reintento);
    ESP_RETURN_ON_FALSE(s_timer_reintento != NULL, ESP_ERR_NO_MEM, TAG,
                        "No se pudo crear el timer de reintento");

    ESP_RETURN_ON_ERROR(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                                   manejador_eventos, NULL),
                        TAG, "No se pudo registrar el handler de WIFI_EVENT");
    ESP_RETURN_ON_ERROR(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                                   manejador_eventos, NULL),
                        TAG, "No se pudo registrar el handler de IP_EVENT");

    ESP_RETURN_ON_ERROR(esp_wifi_start(), TAG, "Fallo en esp_wifi_start");

    /* Band mode tras esp_wifi_start() (API requirement del driver).
     *
     * OJO: WIFI_BAND_MODE_AUTO (2.4 + 5 GHz) rompe la ASOCIACIÓN en el C5.
     * Verificado en hardware: con AUTO el driver responde "Haven't to connect
     * to a suitable AP now!" aunque el barrido SÍ ve el AP objetivo a -50 dBm
     * en el canal 11 (authmode WPA2_PSK). Con 2G_ONLY asocia a la primera.
     * Es una limitación del blob del C5, no del código de barrido: el escaneo
     * funciona en AUTO, la conexión no. */
#if CONFIG_SOC_WIFI_SUPPORT_5G && CONFIG_WARDRIVE_5GHZ
    esp_err_t err_banda = esp_wifi_set_band_mode(WIFI_BAND_MODE_2G_ONLY);
    if (err_banda == ESP_OK) {
        ESP_LOGW(TAG, "Band mode: 2.4 GHz ONLY (AUTO rompe la asociacion en C5)");
    } else {
        ESP_LOGW(TAG, "Band mode 2G_ONLY no aplicado (%s)",
                 esp_err_to_name(err_banda));
    }
#endif

    /* Potencia TX mínima DESPUÉS de esp_wifi_start() (§3.2). */
    ESP_RETURN_ON_ERROR(esp_wifi_set_max_tx_power((int8_t)CONFIG_WARDRIVE_TX_POWER),
                        TAG, "No se pudo fijar la potencia TX mínima");
    int8_t tx = 0;
    if (esp_wifi_get_max_tx_power(&tx) == ESP_OK) {
        ESP_LOGI(TAG, "Potencia TX máx: %d (x0.25 dBm = %d.%02d dBm)",
                 tx, tx / 4, (tx % 4) * 25);
    }

    return ESP_OK;
}

bool wifi_mgr_is_connected(void)
{
    return s_conectado;
}

bool wifi_mgr_wait_initial_connect(uint32_t timeout_ms)
{
    uint32_t elapsed = 0;
    const uint32_t step_ms = 50;
    while (!s_conectado && !s_primer_intento_resuelto && elapsed < timeout_ms) {
        vTaskDelay(pdMS_TO_TICKS(step_ms));
        elapsed += step_ms;
    }
    return s_conectado;
}

void wifi_mgr_pause_connect_for_scan(void)
{
    /* Si hay una asociación o DHCP en curso, darle margen para terminar antes de abortar. */
    uint32_t wait_ms = 0;
    while ((s_conectando || (s_asociado && !s_conectado)) && wait_ms < 4500) {
        vTaskDelay(pdMS_TO_TICKS(50));
        wait_ms += 50;
    }

    s_escaneando = true;
    if (s_timer_reintento != NULL) {
        xTimerStop(s_timer_reintento, 0);
    }
    if (!s_conectado && s_conectando) {
        esp_wifi_disconnect();
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

void wifi_mgr_resume_connect_after_scan(void)
{
    s_escaneando = false;
    if (!s_conectado && !s_conectando && !s_asociado) {
        /* Reintentar inmediatamente tras el barrido para aprovechar la ventana entre escaneos. */
        ESP_LOGI(TAG, "Reintentando asociación al hotspot tras escaneo...");
        s_conectando = true;
        esp_wifi_connect();
    }
}

esp_err_t wifi_mgr_restore_sta_config(void)
{
    /* Reaplica SOLO la config (sin tocar el estado ni reconectar). Se usa
     * cuando el enrollee WPS ha dejado la STA apuntando al AP objetivo con
     * bssid_set=1 y clave vacía: sin esto, wifi_mgr intentaría conectar al AP
     * equivocado y sin credenciales. */
    wifi_config_t wifi_cfg = {0};
    strlcpy((char *)wifi_cfg.sta.ssid, CONFIG_WARDRIVE_WIFI_SSID,
            sizeof(wifi_cfg.sta.ssid));
    strlcpy((char *)wifi_cfg.sta.password, CONFIG_WARDRIVE_WIFI_PASS,
            sizeof(wifi_cfg.sta.password));
    wifi_cfg.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    wifi_cfg.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    wifi_cfg.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    wifi_cfg.sta.pmf_cfg.capable = true;
    wifi_cfg.sta.pmf_cfg.required = false;
    return esp_wifi_set_config(WIFI_IF_STA, &wifi_cfg);
}

/*
 * Modo "canal fijado": durante una ráfaga deauth + linger necesitamos que la
 * radio NO se mueva. Dos cosas romperían la captura:
 *   1. El reintento de wifi_mgr (cambia al canal del hotspot).
 *   2. Un barrido del scanner (recorre todos los canales).
 * Por eso se expone este bloqueo explícito en lugar de reutilizar
 * pause_connect_for_scan(), que sí permite el barrido.
 */
static volatile bool s_canal_fijado = false;

void wifi_mgr_lock_channel(uint8_t channel)
{
    s_canal_fijado = true;
    s_escaneando = true;            /* el scanner también respeta este flag */
    if (s_timer_reintento != NULL) {
        xTimerStop(s_timer_reintento, 0);
    }
    if (channel >= 1 && channel <= 177) {
        esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
        ESP_LOGI(TAG, "Canal fijado en %u (captura de handshake)", channel);
    }
}

void wifi_mgr_unlock_channel(void)
{
    s_canal_fijado = false;
    s_escaneando = false;
}

bool wifi_mgr_is_channel_locked(void)
{
    return s_canal_fijado;
}

bool wifi_mgr_get_gateway_ip(esp_ip4_addr_t *out_gateway)
{
    if (!s_conectado || out_gateway == NULL) {
        return false;
    }
    *out_gateway = s_gateway;
    return true;
}

bool wifi_mgr_get_own_ip(esp_ip4_addr_t *out_ip)
{
    if (!s_conectado || out_ip == NULL) {
        return false;
    }
    *out_ip = s_ip_propia;
    return true;
}

bool wifi_mgr_get_hotspot_bssid(uint8_t out_bssid[6])
{
    if (!s_hay_bssid_propio || out_bssid == NULL) {
        return false;
    }
    memcpy(out_bssid, s_bssid_propio, 6);
    return true;
}

bool wifi_mgr_channel_is_5ghz(uint8_t channel)
{
    /* Rangos reales del 5 GHz (UNII-1..4): 36-64, 100-144 y 149-177, paso 4. */
    if (channel < 36) {
        return false;
    }
    if (channel <= 64) {
        return ((channel - 36) % 4) == 0;
    }
    if (channel >= 100 && channel <= 144) {
        return ((channel - 100) % 4) == 0;
    }
    if (channel >= 149 && channel <= 177) {
        return ((channel - 149) % 4) == 0;
    }
    return false;
}

uint16_t wifi_mgr_channel_to_freq_mhz(uint8_t channel)
{
    /* 2.4 GHz: ch 1-13 = 2407 + 5·ch; ch 14 = 2484 MHz. */
    if (channel >= 1 && channel <= 13) {
        return (uint16_t)(2407 + channel * 5);
    }
    if (channel == 14) {
        return 2484;
    }
    /* 5 GHz: ch 36-177 = 5000 + 5·ch. */
    if (wifi_mgr_channel_is_5ghz(channel)) {
        return (uint16_t)(5000 + channel * 5);
    }
    return 2412;
}
