#pragma once

/*
 * evil_twin — SoftAP señuelo con el SSID/BSSID de un AP objetivo (opt-in).
 *
 * ⚠️ SOLO para evaluaciones AUTORIZADAS con ROE firmada sobre el AP objetivo.
 *
 * Por qué existe
 * --------------
 * En el ESP32-C5 el blob `libnet80211.a` bloquea la inyección de deauth, assoc y
 * auth (ESP_ERR_INVALID_ARG), y BTM/CSA se ignoran si el cliente exige PMF.
 * Pero nada impide ser un AP legítimo: `WIFI_MODE_APSTA` es una función del
 * driver, no una inyección. El C5 levanta un SoftAP con el SSID y el BSSID del
 * AP objetivo, el cliente se asocia contra él, y el 4-way handshake ocurre
 * ENTERO contra nosotros — así que se captura completo y no hay nada que
 * firmar ni suplantar.
 *
 * Cómo consigue capturar el handshake
 * -----------------------------------
 * `promisc.c` descarta las tramas donde aparezca la MAC de WIFI_IF_STA (para no
 * ensuciar el JSONL con tráfico propio). El SoftAP usa WIFI_IF_AP, con una MAC
 * distinta (el driver OBLIGA a que sean distintas), fijada al BSSID del objetivo.
 * Por tanto el EAPOL del handshake lleva addr1/addr2 = BSSID objetivo, que no es
 * nuestra MAC de STA, y el sniffer lo guarda en el `.pcap`.
 *
 * Limitaciones (importantes, leer antes de usarlo)
 * ------------------------------------------------
 *  - Al pasar a APSTA el STA se desconecta del hotspot real: el sensor pierde
 *    su IP y con ella el canal de control UDP. Por eso la sesión SIEMPRE se
 *    revierte sola tras `CONFIG_WARDRIVE_TWIN_TIMEOUT_S`. No es opcional.
 *  - Solo captura handshakes de clientes que se asocien CONMIGO. Un cliente que
 *    ya está asociado al AP real no migra salvo que suelte la conexión.
 *  - La clave del señuelo es NUESTRA (`CONFIG_WARDRIVE_TWIN_PSK`), no la del
 *    objetivo: el handshake se captura igual, y luego se crackea offline contra
 *    la captura para obtener la PSK real del AP.
 *  - El SSID/BSSID deben estar autorizados por escrito. Suplantar un AP ajeno
 *    es intrusión.
 */

#include <stdbool.h>
#include <stdint.h>

/** Petición de señuelo. La sesión se revierte sola al terminar. */
typedef struct {
    uint8_t  bssid[6];   /**< BSSID del AP objetivo (MAC del SoftAP). */
    char     ssid[33];   /**< SSID del AP objetivo. */
    uint8_t  channel;    /**< Canal del AP objetivo. */
    uint16_t duration_s; /**< Segundos activo (limitado por Kconfig). */
} twin_request_t;

/** Estado de la sesión de señuelo. */
typedef struct {
    bool     active;
    uint32_t clients;    /**< Clientes asociados al señuelo en el último ciclo. */
    uint16_t remaining_s;/**< Segundos hasta la reversión automática. */
    int32_t  last_err;   /**< Último esp_err_t al levantar el AP (0 = ok). */
} twin_status_t;

/** @brief Inicializa el módulo (cola de peticiones). Llamar desde app_main. */
void evil_twin_init(void);

/** @brief Encola el arranque del señuelo (lo ejecuta el task de escaneo). */
bool twin_enqueue(const twin_request_t *req);

/** @brief Copia el estado actual del señuelo. */
void twin_get_status(twin_status_t *out);

/**
 * @brief ¿Hay un señuelo activo?
 *
 * El task de escaneo lo consulta para NO llamar a esp_wifi_scan_start(): en
 * WIFI_MODE_APSTA esa llamada no retorna y colgaría el scanner (y con él todos
 * los servicios Red Team, que se invocan desde ese mismo task).
 */
bool twin_is_active(void);

/**
 * @brief Avanza la sesión: decrementa el temporizador y revierte al expirar.
 *
 * Llamar desde el task de escaneo, una vez por ciclo. La reversión NO es
 * opcional: es lo único que devuelve el STA al hotspot y recupera la IP.
 */
void twin_service(void);
