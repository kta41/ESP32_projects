# 📡 Wi-Fi & BLE Wardriving Sensor (ESP32-S3 / ESP32-C5)

Multi-protocol stealth **802.11 + Bluetooth Low Energy (BLE)** reconnaissance sensor built on **ESP-IDF v6.1** for the **ESP32-S3** (2.4 GHz) and the **ESP32-C5** (**2.4 + 5 GHz dual-band Wi-Fi 6**). It operates as a low-power STA client connected to a mobile hotspot (visible or hidden), executes passive sweeps (2.4 GHz, plus 5 GHz on the C5) alongside 802.11 promiscuous sniffing, selective **PCAP + Radiotap** handshake capture, and concurrent **NimBLE passive observation**, buffers telemetry in a compact RAM ring buffer, and streams **JSONL v1 (`POST /scans`)** + **PCAP (`POST /pcap`)** batches to the unified `warwifi` collector running on **Termux / Kali NetHunter**.

> 🛰️ **Central Intelligence & Analysis Hub (Docker Web Console):**
> Visual correlation, multi-session device/network tracking, cross-protocol Wi-Fi ↔ BLE timelines, the 40,355-entry IEEE OUI database, and persistent entity tagging live in the dedicated [**kta41/SIGINT-Console**](https://github.com/kta41/SIGINT-Console) repository — the central intelligence hub for all sensor projects in `ESP32_projects`.

---

## 🔍 Architecture

1. **Stealth STA Client (`main/wifi_mgr.c`)**:
   - Generates a **per-session randomized MAC** (unicast + locally administered) prior to `esp_wifi_start()`.
   - Enforces reduced TX power (`CONFIG_WARDRIVE_TX_POWER`, default `40` = 10 dBm).
   - Uses full-channel scan on association (`WIFI_ALL_CHANNEL_SCAN`) so **hidden SSID** hotspots associate reliably out of the box.
   - Coordinates initial boot association, in-progress 802.11/DHCP handshakes, and immediate post-scan reconnection so channel sweeps never starve STA association under Wi-Fi + BLE coexistence.
   - **Dual-band (ESP32-C5 only)**: sets the regulatory country (`CONFIG_WARDRIVE_COUNTRY_CODE`, `WIFI_COUNTRY_POLICY_MANUAL` so the mobile hotspot cannot downgrade it) right after `esp_wifi_init()`, and enables `WIFI_BAND_MODE_AUTO` after `esp_wifi_start()`. The C5 is not simultaneous dual-band: it hops between 2.4 and 5 GHz, so the sniffer/PCAP always reflect the band the radio is tuned to at that moment.
2. **Passive 802.11 Scanner + Promiscuous Sniffer & Selective PCAP/Radiotap (`main/scanner.c`, `main/promisc.c`, `main/pcap_store.c`)**:
   - Strict 15 s start-to-start cadence (`vTaskDelayUntil`) using `WIFI_SCAN_TYPE_PASSIVE` (zero probe requests transmitted during channel sweeps) with automatic coexistence dwell adaptation when NimBLE is active.
   - **Dual-band channel sweep (ESP32-C5)**: `CONFIG_WARDRIVE_5GHZ` fills `wifi_scan_config_t.channel_bitmap` with the chosen 5 GHz subset — `ETSI/EU` (36-64 + 100-144, default, **Spain**), `UNII-1 + UNII-3` (36-48 + 149-165, US-style), `UNII-1 only`, or `all` (includes DFS); 2.4 GHz is always scanned in full. Dwell per channel is `CONFIG_WARDRIVE_DWELL_PASSIVE_MS` (default 300; 200 on the C5).
   - **Simultaneous promiscuous capture (`WIFI_PKT_MGMT | WIFI_PKT_DATA`)**: extracts associated client stations (`ToDS`/`FromDS` data frames + `Assoc`/`Reassoc`/`Auth` management frames), client `Probe Request` PNLs (searched SSIDs), `Deauth`/`Disassoc` counters, and per-entity PCAP trace flags (`EAPOL`, `DEAUTH`, `ASSOC`, `AUTH`, `PROBE_REQ`, `PROBE_RESP`, `ACTION`, `BEACON`).
   - **Selective PCAP + Radiotap (`DLT_IEEE802_11_RADIO = 127`)**: buffers raw 802.11 management frames (deduplicated Beacons per BSSID/cycle, Probe Req/Resp, Assoc/Reassoc, Auth, Deauth/Disassoc, Action) and **WPA/WPA2/WPA3 EAPOL handshakes** (`0x888E`) in RAM (`CONFIG_WARDRIVE_PCAP_BUF_KB`, default 24 KB) and streams them via `POST /pcap` to the phone, which writes standard `.pcap` files with UTC-rebased timestamps ready for Wireshark / `hcxpcapngtool` / `hashcat` / `aircrack-ng`. Radiotap frequency and spectrum flags are band-aware, so 5 GHz captures decode correctly.
   - **Triple identity exclusion**: automatically strips the ESP32's own MAC, the active hotspot BSSID, the last remembered hotspot BSSID, and `CONFIG_WARDRIVE_WIFI_SSID` from AP lists, promiscuous tables, and `.pcap` captures.
3. **BLE Fusion (`main/ble_fusion.c`, `main/ble_parser.c`, default `y`)**:
   - A 100 % **passive** NimBLE observer (`passive = 1`, 50 % coexistence duty cycle `30 ms / 60 ms` — never transmits `SCAN_REQ`) runs concurrently with the Wi-Fi stack via `CONFIG_ESP_COEX_SW_COEXIST_ENABLE`.
   - Every scan cycle embeds a `"ble"` summary block into the JSONL v1 payload: unique BLE addresses (cycle cache of 96 MACs), classification counters (`iBeacon`, `Eddystone UID/URL/TLM`, `FindMy/AirTag` candidates, `other`), total `adv_frames`, and the top-N strongest BLE devices (`CONFIG_WARDRIVE_MAX_BLE_DEVICES`, default 24).
4. **Opt-In Red Team Deauth TX & Authenticated UDP Control (`main/deauth_tx.c`, `main/deauth_udp.c`, default `n`)**:
   - **Disabled by default (`CONFIG_WARDRIVE_DEAUTH_ENABLE=n`)**: standard builds compile 100 % receive-only with inert stubs.
   - When explicitly enabled for authorized assessments, exposes a silent UDP control socket on `:47472` gated by a shared secret (`CONFIG_WARDRIVE_DEAUTH_TOKEN` — unauthenticated packets receive zero response).
   - Enforces hard Kconfig guardrails: max frames per burst (`CONFIG_WARDRIVE_DEAUTH_MAX_BURST`, default 16), minimum cooldown between bursts (`CONFIG_WARDRIVE_DEAUTH_MIN_PERIOD_S`, default 10 s), and hard session quota per boot (`CONFIG_WARDRIVE_DEAUTH_MAX_TOTAL`, default 256).
   - Queued bursts execute synchronously between scan cycles and log auditable telemetry (`frames`, `bursts`, `rejected`) in the JSONL `"deauth_tx"` block.
5. **Opt-In WPS Enrollee (`main/wps_enrollee.c`, default `n`, EXPERIMENTAL)**:
   - With `CONFIG_WARDRIVE_WPS_ENROLLEE_ENABLE=y`, the sensor becomes the WPS **enrollee** for a single target AP: it associates (via the driver, unsupported to inject raw auth/assoc), runs `EAPOL-Start` → EAP-Response/Identity → M1 (`PKE = 2^d mod p`, DH group 5) and parses the AP's **M2** (Registrar Nonce, PKR, E-Hash1/2).
   - The captured material is the direct input for offline `pixiewps` (no PIN brute force). Ordered over the same authenticated UDP `:47472` socket (`cmd: "wps"`, then `cmd: "wps_result"`).
   - Guardrails: single session at a time, hard timeout (`CONFIG_WARDRIVE_WPS_ENROLLEE_TIMEOUT_S`, default 15 s), and automatic restore of the hotspot SSID/key/channel afterwards. `n` compiles inert stubs (100 % receive-only).
   - ⚠️ Not stealth: it transmits auth/assoc/EAPOL, so WIPS can detect it. Only with explicit ROE.
6. **Compact RAM Ring Buffer & Zero-DOM Streaming Serializer (`main/scan_store.c`, `main/jsonl_writer.c`, `main/pusher.c`)**:
   - Pre-allocates `CONFIG_WARDRIVE_RING_SLOTS` (8 slots × 128 compact `wardrive_ap_record_t` entries in BSS) with zero flash wear, leaving **~73 KB of free internal DRAM heap** alongside Wi-Fi + NimBLE.
   - Two-pass `vsnprintf` streaming serializer (`build_scan_json_v1()`) formats complete JSONL v1 lines in a single contiguous allocation without intermediate `cJSON` DOM trees, preventing heap fragmentation.
   - Pushes NDJSON (`POST /scans`) and PCAP (`POST /pcap`) with `X-Session-Id`, `X-First-Scan-Id`, `X-Last-Scan-Id` headers and stepped retries (`+1 s`, `+4 s`, `+8 s`).
7. **Companion Repositories (3-Tier Architecture)**:
   - [**`kta41/SIGINT-Client`**](https://github.com/kta41/SIGINT-Client) *(Private)*: Unified `warwifi` CLI for Android / Termux / Kali NetHunter and PC (live radar, per-scan GPS, PCAP triage, orchestrated offline cracking, session management, tactical dossiers, and delta sync).
   - [**`kta41/SIGINT-Console`**](https://github.com/kta41/SIGINT-Console) *(Private)*: Central Docker intelligence & correlation web console listening on port `47891` (HTTP) / `47892` (HTTPS) with deduplicated JSONL/PCAP storage and session management APIs.

---

## 📦 JSONL v1 Payload Schema

Each scan line emitted by the ESP32-S3 and wrapped by `listener.py` follows:

```json
{
  "recv_at": "2026-10-22T23:59:12.410+02:00",
  "session_name": "Ruta_Noche",
  "gps": {
    "lat": 40.416775,
    "lon": -3.70379,
    "acc": 4.5
  },
  "payload": {
    "v": 1,
    "mode": "scan",
    "scan_type": "passive",
    "session_id": "9f3a21c4",
    "scan_id": 1,
    "device_ts_us": 17312000,
    "scan_duration_ms": 10200,
    "total_detected": 32,
    "stored": 32,
    "dropped": 0,
    "lost_before": 0,
    "buffered": false,
    "devices": [
      {
        "ssid": "ExampleNet",
        "bssid": "AA:BB:CC:DD:EE:FF",
        "rssi": -58,
        "primary_channel": 6,
        "secondary_channel": 0,
        "auth_mode": "WPA2_WPA3_PSK",
        "pairwise_cipher": "CCMP",
        "group_cipher": "CCMP",
        "proto": "bgn",
        "band_mhz": 20,
        "freq_mhz": 2437,
        "band": "2.4G",
        "wps": false,
        "hidden": false
      }
    ],
    "promisc": {
      "mgmt_frames": 84,
      "data_frames": 31,
      "probe_req_frames": 6,
      "deauth_frames": 0,
      "eapol_frames": 4,
      "pcap_frames": 64,
      "pcap_dropped": 0,
      "pcap_bytes": 16374,
      "probes": [
        {
          "sta_mac": "12:34:56:78:9A:BC",
          "ssid": "CorpWiFi",
          "rssi": -64,
          "channel": 6,
          "count": 3,
          "pcap_traces": ["PROBE_REQ"]
        }
      ],
      "clients": [
        {
          "sta_mac": "DE:AD:BE:EF:00:01",
          "bssid": "AA:BB:CC:DD:EE:FF",
          "rssi": -52,
          "channel": 6,
          "frames": 9,
          "pcap_traces": ["EAPOL", "ASSOC"]
        }
      ],
      "ap_pcap": [
        {
          "bssid": "AA:BB:CC:DD:EE:FF",
          "pcap_frames": 5,
          "pcap_traces": ["EAPOL", "BEACON"]
        }
      ]
    },
    "ble": {
      "unique_devices": 22,
      "ibeacon": 1,
      "eddystone": 0,
      "findmy_candidates": 3,
      "other": 18,
      "adv_frames": 145,
      "devices": [
        {
          "mac": "F4:31:C3:11:22:33",
          "addr_type": "RANDOM",
          "type": "FINDMY_CANDIDATE",
          "rssi": -49,
          "count": 12
        }
      ]
    }
  }
}
```
*(If an SSID contains bytes outside printable ASCII 32–126, they are replaced with `'?'` and `"ssid_hex"` is automatically added with the raw hex bytes. When `CONFIG_WARDRIVE_DEAUTH_ENABLE=y` and bursts occur, an optional `"deauth_tx": {"frames": N, "bursts": M, "rejected": K}` block is appended).*

**Device fields for 5 GHz (ESP32-C5).** `primary_channel` carries the real channel number (e.g. `36`, `149`). `proto` gains the `a`/`ac`/`ax` tokens (`"an"`, `"anacax"`…), `band_mhz` remains the channel **width** (20/40), and two additional keys are always present:

| Key | Meaning |
| --- | --- |
| `freq_mhz` | Centre frequency in MHz (`2437` for 2.4 GHz ch 6, `5180` for 5 GHz ch 36) |
| `band` | `"2.4G"` or `"5G"`, derived from the channel number |

---

## 📱 Mobile Collector ([`kta41/SIGINT-Client`](https://github.com/kta41/SIGINT-Client)) & Central Hub ([`kta41/SIGINT-Console`](https://github.com/kta41/SIGINT-Console))

The Android / Termux / Kali NetHunter collector and synchronization tools live in the private [**`kta41/SIGINT-Client`**](https://github.com/kta41/SIGINT-Client) repository, unified under the single `warwifi` CLI:

```bash
cd ../SIGINT-Client
./android/deploy_phone.sh      # Installs unified 'warwifi' CLI on the phone and PC
```

On the phone (Termux / Kali NetHunter) or PC:

```bash
warwifi                                  # Starts live JSONL + PCAP radar collector on 0.0.0.0:47471
warwifi --radar --name "Ruta" --gps      # Session name + per-scan GPS tagging
warwifi --sync                           # Auto-discovers SIGINT-Console (:47891) and pushes delta JSONL + PCAP
warwifi --watch                          # Waits in background for home Wi-Fi and auto-syncs to SIGINT-Console
warwifi --status                         # Shows local capture stats & SIGINT-Console connectivity
warwifi --sessions                       # Lists session inventory across local node and SIGINT-Console hub
warwifi --rm --keep-last 3 --orphans     # Safe session/orphan PCAP cleanup (--yes to execute, supports --hub/--local)
warwifi --graph <session_id>             # Renders AP ↔ Client relationship & PNL correlation graph
warwifi --target <BSSID|SSID>            # Tactical dossier + ready-to-run Aircrack-ng / Hashcat commands
warwifi --map                            # Full SIGINT audit report (APs, Clients, PNL, OUI, --airodump, --wigle, --html)
warwifi --audit                          # Deep PCAP Red Team triage (EAPOL M1-M4, PMKID, WPS, .hc22000 export)
warwifi --crack [--wordlist W] [--bssid B] [--show]  # Orchestrated offline cracking (hashcat/aircrack-ng)
warwifi --vault                          # Inspect or store cracked PSKs and audit evidence in the vault
warwifi --report                         # Generates a structured Markdown Security Audit Report (.md)
warwifi --check                          # Validates schema integrity and continuity of all .jsonl files
warwifi --pull                           # (PC) Pulls captures from phone via SSH/ADB and syncs to SIGINT-Console
warwifi --deploy                         # (PC) Updates warwifi on the phone over SSH/ADB
```

To launch the central Docker hub ([**`kta41/SIGINT-Console`**](https://github.com/kta41/SIGINT-Console)):

```bash
cd ../SIGINT-Console
docker compose up -d --build
# Open http://127.0.0.1:47891
```

---

## 🚀 Configuration, Build, and Flash (ESP-IDF v6.1)

Hotspot credentials are configured via `Kconfig` and stored exclusively in your local `sdkconfig` (git-ignored). The target, flash size and partition table live in per-target defaults files that ESP-IDF applies automatically:

| Target | Defaults file | Flash | Partition CSV | Band |
| --- | --- | --- | --- | --- |
| `esp32s3` | `sdkconfig.defaults.esp32s3` | 2 MB | `partitions.csv` (2 MB app) | 2.4 GHz |
| `esp32c5` | `sdkconfig.defaults.esp32c5` | 4 MB | `partitions_c5.csv` (3 MB app) | 2.4 + 5 GHz |

```bash
source "$HOME/.espressif/v6.1/esp-idf/export.sh"
cd Wifi-Wardriving

# --- ESP32-S3 (2.4 GHz) ---
idf.py set-target esp32s3
idf.py menuconfig     # Wardrive -> hotspot SSID / WPA2 password
idf.py build
idf.py -p /dev/ttyACM0 flash monitor

# --- ESP32-C5 (2.4 + 5 GHz) ---
idf.py set-target esp32c5
idf.py menuconfig     # Wardrive -> SSID/password (país ya fijado: ES)
idf.py build
idf.py -p /dev/ttyACM0 flash monitor
```

> **⚠️ Country code and 5 GHz:** the project ships configured for **Spain** (`CONFIG_WARDRIVE_COUNTRY_CODE="ES"`, ETSI): 2.4 GHz channels 1-13 and 5 GHz channels **36-64 + 100-144**. In the EU, channels 149-165 are 25 mW short-range band, not Wi-Fi, so the `ETSI` set excludes them. Set the ISO code (e.g. `US`, `JP`) if you audit elsewhere, and stay within local regulations (DFS, EIRP). To keep the scan cycle short you can use `CONFIG_WARDRIVE_5G_CH_UNII1` (36-48 only).

> **Note (S3, 2 MB modules):** BLE Fusion raises the binary above the default 1 MB `factory` app partition. The project ships a custom `partitions.csv` that allocates the whole 2 MB flash to the app. `idf.py flash` writes the new partition table automatically.

> **Note (C5, 4 MB modules):** the C5 has 384 KB of HP SRAM (vs 512 KB on the S3) and a single RISC-V core, so `sdkconfig.defaults.esp32c5` trims Wi-Fi RX buffers, the PCAP buffer, ring slots and max APs. The C5 image currently uses ~1.34 MB of the 3 MB app partition (55 % free).


