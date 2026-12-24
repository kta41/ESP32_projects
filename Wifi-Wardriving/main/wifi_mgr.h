#pragma once

/*
 * wifi_mgr — gestión del STA «sigiloso» (ROADMAP §3.2).
 *
 * Fase 1: STA puro con credenciales de Kconfig, MAC aleatoria por sesión,
 * potencia TX mínima, eventos de conexión y reintento rate-limited fuera
 * del handler. El gateway del hotspot es el objetivo del push (Fase 3).
 *
 * Multi-target: ESP32-S3 (2.4 GHz) y ESP32-C5 (2.4 + 5 GHz). Las funciones de
 * banda de abajo permiten a scanner/promisc/pcap/deauth ser agnósticos al SoC.
 */

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"
#include "esp_netif_ip_addr.h"

/**
 * @brief Inicializa el STA: netif STA, MAC aleatoria de sesión (logueada),
 *        config con credenciales de Kconfig, eventos y TX mínimo.
 *
 * @note  Requiere esp_netif_init() y esp_event_loop_create_default() previos.
 * @return ESP_OK, ESP_ERR_INVALID_STATE (credenciales sin configurar) u otro
 *         error del driver WiFi.
 */
esp_err_t wifi_mgr_init(void);

/** @brief ¿Está el STA asociado y con IP? (flag limpiado al desconectar). */
bool wifi_mgr_is_connected(void);

/** @brief Espera hasta timeout_ms a que el STA obtenga IP (o termine el primer intento). */
bool wifi_mgr_wait_initial_connect(uint32_t timeout_ms);

/** @brief Pausa reintentos y aborta cualquier asociación en curso antes de escanear. */
void wifi_mgr_pause_connect_for_scan(void);

/** @brief Reanuda la reconexión si el STA sigue desconectado tras el escaneo. */
void wifi_mgr_resume_connect_after_scan(void);

/**
 * @brief Reaplica la configuración STA del hotspot (SSID/clave del Kconfig).
 *
 * Necesario cuando otro módulo (el enrollee WPS) ha reescrito la config STA
 * para apuntar a un AP objetivo. NO reconecta: solo deja la config correcta;
 * la reconexión la sigue llevando wifi_mgr con su rate-limit.
 */
esp_err_t wifi_mgr_restore_sta_config(void);

/**
 * @brief Fija la radio en un canal concreto y bloquea la reconexión al hotspot.
 *
 * Se usa antes de una ráfaga deauth: el sniffer solo captura el handshake si la
 * radio PERMANECE en el canal del objetivo mientras el cliente víctima
 * reasocia. Cambiar de canal (por reconexión o por barrido) aborta la captura.
 *
 * @param channel Canal primario (1-14 en 2.4 GHz, 36-177 en 5 GHz).
 */
void wifi_mgr_lock_channel(uint8_t channel);

/**
 * @brief Libera el canal fijado y permite de nuevo la reconexión al hotspot.
 */
void wifi_mgr_unlock_channel(void);

/** @brief ¿Hay un canal fijado por una operación de captura en curso? */
bool wifi_mgr_is_channel_locked(void);

/** @brief Copia la IP del gateway (el móvil) a out. false si no conectado. */
bool wifi_mgr_get_gateway_ip(esp_ip4_addr_t *out_gateway);

/** @brief Copia la IP propia del STA a out. false si no conectado. */
bool wifi_mgr_get_own_ip(esp_ip4_addr_t *out_ip);

/**
 * @brief Copia el último BSSID conocido del hotspot propio (persiste tras desconexiones).
 * @return true si ya nos hemos asociado al menos una vez al hotspot en esta sesión.
 */
bool wifi_mgr_get_hotspot_bssid(uint8_t out_bssid[6]);

/**
 * @brief ¿El número de canal pertenece a la banda de 5 GHz?
 *
 * Los canales 5 GHz solapan numéricamente con los 2.4 GHz (1-14), por lo que
 * esta clasificación usa los rangos reales del estándar: 36-177 en pasos de 4.
 */
bool wifi_mgr_channel_is_5ghz(uint8_t channel);

/**
 * @brief Frecuencia central en MHz de un canal (2.4 o 5 GHz).
 * @return 2412 como fallback si el canal no es válido en ninguna banda.
 */
uint16_t wifi_mgr_channel_to_freq_mhz(uint8_t channel);
