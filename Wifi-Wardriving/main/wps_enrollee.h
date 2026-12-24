#pragma once

/*
 * wps_enrollee — Enrollee WPS crudo en el sensor (P2, EXPERIMENTAL).
 *
 * ⚠️ SOLO evaluaciones AUTORIZADAS. Módulo opt-in (default n): el sensor
 * público sigue siendo receive-only.
 *
 * Objetivo: ser el ENROLLEE de un intercambio WPS M1→M2 contra un AP objetivo
 * y exportar el material para pixiewps offline (E-Hash1/2, PKR, nonces y
 * NUESTRA clave privada DH). Flujo:
 *   1. Auth (open) + Association crudas al AP objetivo (802.11 TX crudo).
 *   2. EAPOL-Start → EAP-Response/Identity("WFA-SimpleConfig-Enrollee-1-0").
 *   3. M1 con PKE = 2^d mod p (grupo DH 5, RFC 3526; verificado contra
 *      pixiewps/hostap) y nonces aleatorios.
 *   4. RX del M2 del AP → extraer Registrar Nonce, PKR, E-Hash1/2.
 *   5. Deauth propio, volver al canal del hotspot y reconectar.
 *
 * La sesión se ejecuta ENTRE ciclos de escaneo (wps_enrollee_service() desde
 * el task de escaneo) y el resultado se recupera por el canal UDP
 * ("wps_result"). EXPERIMENTAL: validado en compilación; el comportamiento
 * con APs reales puede requerir ajustes de campo.
 */

#include <stdbool.h>
#include <stdint.h>

#define WPS_PKEY_LEN 192
#define WPS_NONCE_LEN 16
#define WPS_HASH_LEN 32
#define WPS_UUID_LEN 16
#define WPS_SSID_MAX 32

/**
 * Petición de captura M1→M2 (encolada desde el canal UDP).
 */
typedef struct {
    uint8_t bssid[6];
    uint8_t ssid[WPS_SSID_MAX + 1]; /**< NUL-terminado */
    uint8_t ssid_len;
    uint8_t channel; /**< Canal del AP objetivo (2.4 GHz 1-14 o 5 GHz 36-177). */
} wps_capture_req_t;

/**
 * @brief Credenciales WPS obtenidas de un AP (registrar).
 *
 * Con el PIN (offline, pixiewps) se puede completar M3→M8 y extraer la PSK.
 * `valid` indica que el contenido procede de un M8 completo y verificado.
 */
typedef struct {
    uint8_t ssid[WPS_SSID_MAX + 1];
    uint8_t ssid_len;
    char psk[64];            /**< Contraseña de red (PSK) en claro. */
    char pin[9];             /**< PIN WPS usado (informativo). */
    uint16_t auth_type;
    uint16_t encr_type;
} wps_creds_t;

/** Resultado de la última sesión (leído por el canal UDP). */
typedef struct {
    volatile bool valid;      /**< Hay resultado no consumido. */
    volatile bool ok;         /**< M2 capturado. */
    char status[24];          /**< "m2_ok" | "m3_ok" | "timeout_assoc" | ... */
    uint8_t bssid[6];
    uint8_t sta_mac[6];       /**< MAC del enrollee (necesaria para la AuthKey). */
    uint8_t ssid[WPS_SSID_MAX + 1];
    uint8_t pke[WPS_PKEY_LEN];       /**< Nuestra clave pública DH. */
    uint8_t pk_priv[WPS_PKEY_LEN];   /**< Nuestra clave PRIVADA d (para pixiewps -s). */
    uint8_t pkr[WPS_PKEY_LEN];       /**< Clave pública del registrar (M2). */
    uint8_t nonce_e[WPS_NONCE_LEN];
    uint8_t nonce_r[WPS_NONCE_LEN];
    uint8_t ehash1[WPS_HASH_LEN];
    uint8_t ehash2[WPS_HASH_LEN];
    uint8_t uuid_e[WPS_UUID_LEN];
    wps_creds_t creds;       /**< PSK/SSID si se completó el intercambio. */
} wps_capture_res_t;

/** @brief Inicializa colas/estado (llamar una vez desde app_main si activo). */
void wps_enrollee_init(void);

/** @brief Encola una petición de captura (desde el canal UDP). */
bool wps_enrollee_request(const wps_capture_req_t *req);

/** @brief Ejecuta peticiones pendientes (SOLO desde el task de escaneo). */
void wps_enrollee_service(void);

/** @brief Resultado de la última sesión (NULL si nunca hubo). */
const wps_capture_res_t *wps_enrollee_result(void);

/** @brief Marca el resultado como consumido. */
void wps_enrollee_result_consume(void);

/**
 * @brief Tap de tramas RX (lo llama promisc.c en cada trama recibida).
 *
 * Durante una sesión recoge los EAP-Request del AP objetivo y parsea el M2.
 * Fuera de sesión retorna de inmediato; nunca altera el JSONL del escaneo.
 *
 * @param frame    Inicio de la cabecera MAC 802.11 (sin FCS).
 * @param len      Longitud del frame sin FCS.
 * @param channel  Canal donde se recibió.
 */
void wps_enrollee_rx_tap(const uint8_t *frame, uint16_t len, uint8_t channel);

/**
 * @brief Continúa el intercambio WPS con un PIN ya conocido (M3→M8).
 *
 * Requiere que la última sesión haya capturado el M2 (pkr, nonces, e-hash).
 * Tras completarlo, `wps_enrollee_result()->creds` contiene SSID y PSK.
 * Se ejecuta desde el task de escaneo (bloqueante, ~5-15 s).
 *
 * @param pin PIN WPS de 8 dígitos (el que haya recuperado pixiewps).
 * @return true si la petición se encoló (el resultado llega por wps_enrollee_result).
 */
bool wps_enrollee_finish(const char *pin);

/**
 * @brief ¿Hay una sesión WPS en curso?
 *
 * El task de escaneo lo consulta para NO barrer mientras el enrollee está
 * asociando y esperando el M2: el escaneo cambiaría de canal y abortaría la
 * sesión (y con ella la captura del material).
 */
bool wps_enrollee_busy(void);
