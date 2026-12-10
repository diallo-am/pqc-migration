// OTA état 0 : manifeste signé RSA-3072 (PKCS#1 v1.5 + SHA-256), Arduino-ESP32 3.x / mbedTLS 3.x
// Ordre : TLS (CA épinglée) -> manifeste -> signature -> politique anti-retour -> téléchargement en flux
//         -> contrôle SHA-256 -> activation de la partition. Rien n'est activé avant le contrôle final.
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <Update.h>
#include <Preferences.h>
#include <ArduinoJson.h>
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"
#include "mbedtls/base64.h"
#include "esp_timer.h"
#include "secrets.h"   // WIFI_SSID, WIFI_PASS, OTA_HOST, OTA_PORT
#include "certs.h"     // CA_CERT, FW_RSA_PUB

#define FW_VERSION 1               // à passer à 2 pour fabriquer le firmware de mise à jour
#define RESET_ROLLBACK_COUNTER 0   // 1 : remet à zéro le compteur anti-retour (tests uniquement)

SET_LOOP_TASK_STACK_SIZE(16 * 1024);

static void print_mem(const char *tag) {
  Serial.printf("[mem:%s] heap libre %u | min %u | plus gros bloc %u | pile libre mini %u o\n", tag,
                (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMinFreeHeap(),
                (unsigned)ESP.getMaxAllocHeap(), (unsigned)uxTaskGetStackHighWaterMark(NULL));
}

static void to_hex(const uint8_t *in, size_t n, char *out) {
  static const char *h = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) { out[2 * i] = h[in[i] >> 4]; out[2 * i + 1] = h[in[i] & 15]; }
  out[2 * n] = 0;
}

static bool sync_time() {   // indispensable : sans heure valide, la validité du certificat échoue
  configTime(0, 0, "pool.ntp.org", "time.google.com");
  for (int i = 0; i < 40; i++) {
    if (time(nullptr) > 1700000000) { Serial.printf("[time] epoch %ld\n", (long)time(nullptr)); return true; }
    delay(500);
  }
  return false;
}

static uint8_t *b64_decode(const char *s, size_t *out_len) {
  size_t slen = strlen(s), cap = slen * 3 / 4 + 4;
  uint8_t *buf = (uint8_t *)malloc(cap);
  if (!buf) return nullptr;
  if (mbedtls_base64_decode(buf, cap, out_len, (const unsigned char *)s, slen) != 0) { free(buf); return nullptr; }
  return buf;
}

static bool verify_rsa_sha256(const uint8_t *tbs, size_t tbs_len, const uint8_t *sig, size_t sig_len, int64_t *us) {
  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);
  int rc = mbedtls_pk_parse_public_key(&pk, (const unsigned char *)FW_RSA_PUB, sizeof(FW_RSA_PUB));
  if (rc != 0) { Serial.printf("[rsa] lecture de la clé publique : -0x%04x\n", -rc); mbedtls_pk_free(&pk); return false; }
  uint8_t hash[32];
  mbedtls_sha256(tbs, tbs_len, hash, 0);
  int64_t t0 = esp_timer_get_time();
  rc = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig, sig_len);
  *us = esp_timer_get_time() - t0;
  mbedtls_pk_free(&pk);
  if (rc != 0) { Serial.printf("[rsa] signature invalide : -0x%04x\n", -rc); return false; }
  return true;
}

static bool http_get_string(const String &url, String &body) {
  WiFiClientSecure client;
  client.setCACert(CA_CERT);
  HTTPClient http;
  http.setTimeout(15000);
  if (!http.begin(client, url)) return false;
  int code = http.GET();
  if (code != HTTP_CODE_OK) {
    char err[100] = {0};
    client.lastError(err, sizeof(err));
    Serial.printf("[http] GET -> %d (%s) | TLS : %s\n", code, http.errorToString(code).c_str(), err);
    http.end();
    return false;
  }
  body = http.getString();
  http.end();
  return true;
}

static bool do_ota() {
  String base = String("https://") + OTA_HOST + ":" + OTA_PORT + "/";
  String body;
  if (!http_get_string(base + "manifest.json", body) || body.length() > 16384) return false;
  Serial.printf("[manifest] %u octets reçus\n", (unsigned)body.length());

  JsonDocument doc;
  if (deserializeJson(doc, body)) { Serial.println("[REJET] manifeste : JSON invalide"); return false; }
  int version = doc["version"] | 0;
  uint32_t size = doc["size"] | 0;
  const char *sha_hex = doc["sha256"] | "";
  String url = doc["url"] | "";
  if (version <= 0 || size == 0 || strlen(sha_hex) != 64) { Serial.println("[REJET] manifeste : champs invalides"); return false; }

  // 1) signature RSA-3072 sur "pqc-ota-v1|version|taille|sha256" (les champs sont donc authentifiés)
  char tbs[160];
  int tbs_len = snprintf(tbs, sizeof(tbs), "pqc-ota-v1|%d|%u|%s", version, (unsigned)size, sha_hex);
  bool rsa_ok = false;
  int64_t rsa_us = 0;
  for (JsonObject s : doc["sigs"].as<JsonArray>()) {
    if (strcmp(s["alg"] | "", "RSA-3072") != 0) continue;
    size_t sl = 0;
    uint8_t *sig = b64_decode(s["sig"] | "", &sl);
    if (!sig) continue;
    rsa_ok = verify_rsa_sha256((const uint8_t *)tbs, tbs_len, sig, sl, &rsa_us);
    free(sig);
  }
  Serial.printf("[metrics] RSA-3072 vérification : %lld us\n", (long long)rsa_us);
  print_mem("après-signature");
  if (!rsa_ok) { Serial.println("[REJET] signature du manifeste invalide ou absente"); return false; }
  Serial.printf("[ok] signature RSA-3072 valide (version %d)\n", version);

  // 2) politique anti-retour arrière (compteur en NVS)
  Preferences prefs;
  prefs.begin("ota", false);
#if RESET_ROLLBACK_COUNTER
  prefs.clear();
#endif
  int min_ver = prefs.getInt("minver", FW_VERSION);
  if (version <= min_ver) {
    Serial.printf("[REJET] version %d <= version minimale %d : pas de mise à jour (anti-retour)\n", version, min_ver);
    prefs.end();
    return false;
  }

  // 3) l'URL du firmware doit rester sur notre serveur
  if (!url.startsWith(base)) { Serial.println("[REJET] URL du firmware hors du serveur autorisé"); prefs.end(); return false; }

  // 4) téléchargement en flux, SHA-256 calculé pendant l'écriture dans la partition inactive
  WiFiClientSecure client;
  client.setCACert(CA_CERT);
  HTTPClient http;
  http.setTimeout(20000);
  if (!http.begin(client, url) || http.GET() != HTTP_CODE_OK || http.getSize() != (int)size) {
    Serial.println("[REJET] téléchargement du firmware impossible ou taille différente du manifeste");
    http.end(); prefs.end();
    return false;
  }
  if (!Update.begin(size)) { Serial.printf("[REJET] Update.begin : %s\n", Update.errorString()); http.end(); prefs.end(); return false; }

  mbedtls_sha256_context sha;
  mbedtls_sha256_init(&sha);
  mbedtls_sha256_starts(&sha, 0);
  WiFiClient *stream = http.getStreamPtr();
  uint8_t buf[1024];
  size_t got = 0;
  uint32_t last = millis();
  bool fail = false;
  while (got < size) {
    size_t av = stream->available();
    if (!av) { if (millis() - last > 20000) { fail = true; break; } delay(2); continue; }
    size_t want = size - got;
    if (av < want) want = av;
    if (want > sizeof(buf)) want = sizeof(buf);
    size_t n = stream->readBytes(buf, want);
    last = millis();
    mbedtls_sha256_update(&sha, buf, n);
    if (Update.write(buf, n) != n) { fail = true; break; }
    got += n;
  }
  http.end();
  uint8_t h[32];
  mbedtls_sha256_finish(&sha, h);
  mbedtls_sha256_free(&sha);
  char hex[65];
  to_hex(h, 32, hex);

  // 5) contrôle final AVANT activation
  if (fail || got != size || strcmp(hex, sha_hex) != 0) {
    Serial.printf("[REJET] firmware : reçu %u/%u octets, SHA-256 %s\n", (unsigned)got, (unsigned)size,
                  strcmp(hex, sha_hex) == 0 ? "conforme" : "NON conforme au manifeste");
    Update.abort();
    prefs.end();
    return false;
  }
  if (!Update.end(true)) { Serial.printf("[REJET] Update.end : %s\n", Update.errorString()); prefs.end(); return false; }
  prefs.putInt("minver", version);
  prefs.end();
  Serial.printf("[OK] firmware v%d installé (SHA-256 %s). Redémarrage...\n", version, hex);
  print_mem("fin");
  delay(500);
  ESP.restart();
  return true;
}

void setup() {
  Serial.begin(115200);
  delay(1500);
  Serial.printf("\n=== OTA état 0 (RSA-3072) | firmware v%d ===\n", FW_VERSION);
  print_mem("démarrage");
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED) {
    if (millis() - t0 > 30000) { Serial.println("[wifi] échec de connexion"); return; }
    delay(250);
  }
  Serial.printf("[wifi] connecté, IP %s\n", WiFi.localIP().toString().c_str());
  if (!sync_time()) { Serial.println("[time] pas de synchronisation NTP"); return; }
  bool ok = do_ota();
  Serial.printf("[résultat] %s\n", ok ? "mise à jour appliquée" : "aucune mise à jour appliquée");
}

void loop() { delay(60000); }
