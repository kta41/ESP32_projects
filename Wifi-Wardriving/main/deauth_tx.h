#pragma once

/*
 * deauth_tx — Envío de tramas Deauth/Disassoc CONTROLADAS (módulo opt-in Red Team).
 *
 * ⚠️ SOLO para evaluaciones de seguridad AUTORIZADAS (ROE firmadas). El módulo
 * está DESACTIVADO por defecto (CONFIG_WARDRIVE_DEAUTH_ENABLE=n): el sensor
 * público permanece receive-only salvo decisión explícita del operador.
 *
 * Salvaguardas integradas:
 *  - Token compartido (CONFIG_WARDRIVE_DEAUTH_TOKEN): sin token válido el
 *    canal de control UDP rechaza TODO (incluido el ping de descubrimiento).
 *  - Rate limiting: ráfaga máxima, período mínimo entre ráfagas y total
 *    máximo de tramas por arranque (Kconfig).
 *  - Ejecución diferida: las peticiones UDP se encolan y se ejecutan desde el
 *    task de escaneo ENTRE ciclos (sin conflicto con esp_wifi_scan_start).
 *  - Auditoría: cada trama enviada incrementa contadores que viajan en el
 *    payload JSONL (bloque "deauth_tx") -> trazabilidad en SIGINT-Console.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef CONFIG_WARDRIVE_DEAUTH_MAX_BURST
#define CONFIG_WARDRIVE_DEAUTH_MAX_BURST 16
#endif

#ifndef CONFIG_WARDRIVE_DEAUTH_MIN_PERIOD_S
#define CONFIG_WARDRIVE_DEAUTH_MIN_PERIOD_S 10
#endif

#ifndef CONFIG_WARDRIVE_DEAUTH_MAX_TOTAL
#define CONFIG_WARDRIVE_DEAUTH_MAX_TOTAL 256
#endif

#define DEAUTH_QUEUE_DEPTH 4
#define DEAUTH_MAX_COUNT   64

/** Petición de ráfaga deauth validada (en cola para el task de escaneo). */
typedef struct {
    uint8_t bssid[6];
    uint8_t sta[6];    /**< Destino (FF:FF:FF:FF:FF:FF = broadcast a todos los clientes). */
    uint8_t channel;   /**< Canal primario del objetivo (1..14). */
    uint16_t reason;   /**< Código de razón IEEE 802.11 (1 = no especificado). */
    uint8_t count;     /**< Tramas de la ráfaga (ya limitado a MAX_BURST). */
} deauth_request_t;

/** Contadores auditables de la sesión (exportados al JSONL). */
typedef struct {
    uint32_t frames;   /**< Tramas deauth/disassoc transmitidas en el ciclo. */
    uint32_t bursts;   /**< Ráfagas ejecutadas en el ciclo. */
    uint32_t rejected; /**< Peticiones rechazadas por rate-limit/cuota en el ciclo. */
} deauth_cycle_stats_t;

/** Resultado de la ÚLTIMA ráfaga ejecutada (para el comando UDP "deauth_result").
 *
 * Necesario porque la ráfaga se ejecuta de forma diferida desde el task de
 * escaneo: cuando el canal de control responde al comando "deauth" aún no se ha
 * intentado ninguna transmisión. Sin esto, el operador no puede saber si el
 * driver aceptó las tramas (enviadas == count) o las rechazó (enviadas == 0),
 * y había que abrir el puerto serie para leerlo —lo que reinicia la placa y
 * arruina la prueba—. */
typedef struct {
    uint32_t seq;      /**< Nº de ráfaga (monótono). 0 = sin resultados aún. */
    uint32_t frames;   /**< Tramas que el driver aceptó (ESP_OK). */
    uint32_t requested;/**< Tramas pedidas en la ráfaga. */
    int32_t  last_err; /**< Último esp_err_t de esp_wifi_80211_tx (0 = OK). */
    uint8_t  bssid[6];
    uint8_t  channel;
    uint16_t reason;
} deauth_result_t;

/** @brief Inicializa el subsistema (cola + contadores). Llamar desde app_main. */
void deauth_tx_init(void);

/**
 * @brief Encola una ráfaga (llamado por el canal de control UDP tras validar
 *        token y rate-limit). Devuelve false si la cola está llena.
 */
bool deauth_tx_enqueue(const deauth_request_t *req);

/**
 * @brief Ejecuta las ráfagas encoladas y devuelve los contadores del ciclo.
 *
 * Llamar SOLO desde el task de escaneo, después del push HTTP y antes del
 * vTaskDelayUntil del siguiente ciclo (la radio está libre entre ciclos).
 */
void deauth_tx_service(deauth_cycle_stats_t *out);

/** @brief ¿Queda cuota disponible (total por arranque no agotado)? */
bool deauth_tx_quota_available(void);

/**
 * @brief Copia el resultado de la última ráfaga ejecutada.
 *
 * La ráfaga se ejecuta de forma diferida en el task de escaneo, así que el
 * canal de control debe consultar esto UNOS SEGUNDOS después del comando
 * "deauth" (cmd "deauth_result"). Devuelve false si aún no hay resultados.
 */
bool deauth_tx_last_result(deauth_result_t *out);

/** @brief Sonda de tipos de trama: qué acepta realmente el driver.
 *
 * Rellena `accepted_mask` con un bit por tipo (ver DEAUTH_PROBE_*). Sirve para
 * averiguar si el filtro del blob 802.11 es por TIPO de trama (entonces toda la
 * gestión está vetada) o selectivo (y podría usarse una action frame). */
#define DEAUTH_PROBE_DEAUTH   0
#define DEAUTH_PROBE_ASSOCREQ 1
#define DEAUTH_PROBE_AUTH     2
#define DEAUTH_PROBE_ACTION   3
#define DEAUTH_PROBE_BEACON   4
#define DEAUTH_PROBE_DATA     5
#define DEAUTH_PROBE_COUNT    6

typedef struct {
    uint32_t accepted_mask;  /**< Bit n = 1 si DEAUTH_PROBE_n fue aceptado. */
    int32_t  errs[DEAUTH_PROBE_COUNT];
} deauth_probe_t;

/** @brief Ejecuta la sonda (bloqueante, ~50 ms). Llamar desde el task de escaneo. */
void deauth_tx_probe(deauth_probe_t *out);

/** @brief Copia el resultado de la última sonda. false si nunca se ejecutó. */
bool deauth_tx_last_probe(deauth_probe_t *out);

/* ---------------- BTM: BSS Transition Management (802.11v) ----------------
 *
 * Sustituto de la deauth en chips con el blob endurecido. Para evitar el
 * filtro por tipo de trama, BTM es una ACTION frame: el C5 la acepta (verificado
 * con deauth_probe: "action":0 mientras "deauth":258).
 *
 * No echa al cliente a la fuerza: le envía una "recomendación" (WNM BSS
 * Transition Management Request, categoría 7, action 7) indicando un BSSID
 * candidato al que moverse. Un cliente que acepta se desasocia y reasocia
 * contra ese candidato, y ese tránsito es lo que el sniffer captura.
 *
 * Requiere que el cliente tenga 802.11v habilitado; si no, se ignora (o
 * responde declinando). Es menos agresivo y menos detectable que una deauth,
 * pero también menos fiable.
 */
typedef struct {
    uint8_t sta[6];      /**< Cliente objetivo. */
    uint8_t bssid[6];    /**< BSSID actual del cliente (addr2/addr3). */
    uint8_t cand[6];     /**< BSSID candidato al que le "sugerimos" ir. */
    uint8_t channel;     /**< Canal del AP actual. */
    uint8_t cand_chan;   /**< Canal del candidato. */
    uint8_t cand_opclass;/**< Operating class del candidato (81 = 2.4 GHz). */
    uint8_t count;       /**< Repeticiones (1-8). */
} btm_request_t;

/** Resultado de la última ráfaga BTM. */
typedef struct {
    uint32_t seq;
    uint32_t frames;    /**< Action frames aceptadas por el driver. */
    uint32_t requested;
    int32_t  last_err;
    uint8_t  sta[6];
} btm_result_t;

/** @brief Encola una recomendación BTM (ejecutada por el task de escaneo). */
bool btm_tx_enqueue(const btm_request_t *req);

/** @brief Copia el resultado de la última ráfaga BTM. */
bool btm_tx_last_result(btm_result_t *out);

/** @brief Ejecuta las peticiones BTM encoladas. Llamar desde el task de escaneo. */
void btm_tx_service(void);

/* ---------------- CSA: Channel Switch Announcement (802.11h) ----------------
 *
 * Segunda alternativa a la deauth, y probablemente la más eficaz en el C5.
 *
 * CSA no es una action frame: es un IE (elemento de información) dentro del
 * BEACON. Y el beacon es uno de los tres tipos que el driver SÍ deja emitir
 * (verificado con deauth_probe: "beacon":0). Además no requiere PMF, porque los
 * beacons van en claro por diseño: no hay nada que firmar.
 *
 * El mensaje es simple: "esta red se muda al canal X". Un cliente que obedece se
 * desasocia y reasocia en el nuevo canal, y ese tránsito es lo que el sniffer
 * captura. Es el mismo mecanismo que usan las redes reales al detectar radar en
 * canales DFS, así que los clientes lo tienen implementado y lo obedecen.
 */
typedef struct {
    uint8_t bssid[6];    /**< BSSID del AP a suplantar (addr2/addr3). */
    uint8_t ssid[33];    /**< SSID del AP (para que el beacon sea creíble). */
    uint8_t ssid_len;
    uint8_t channel;     /**< Canal ACTUAL del AP. */
    uint8_t new_channel; /**< Canal al que "se muda" la red. */
    uint8_t count;       /**< Beacons CSA a emitir (1-16). */
} csa_request_t;

/** Resultado de la última ráfaga CSA. */
typedef struct {
    uint32_t seq;
    uint32_t frames;     /**< Beacons aceptados por el driver. */
    uint32_t requested;
    int32_t  last_err;
    uint8_t  new_channel;
} csa_result_t;

/** @brief Encola una ráfaga de beacons CSA (ejecutada por el task de escaneo). */
bool csa_tx_enqueue(const csa_request_t *req);

/** @brief Copia el resultado de la última ráfaga CSA. */
bool csa_tx_last_result(csa_result_t *out);

/** @brief Ejecuta las peticiones CSA encoladas. Llamar desde el task de escaneo. */
void csa_tx_service(void);
