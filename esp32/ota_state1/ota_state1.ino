// OTA migration : manifeste signé RSA-3072, hybride RSA-3072 + ML-DSA-65, ou ML-DSA-65 seul (selon SIG_POLICY)
// Ordre : TLS (CA épinglée) -> manifeste -> signature(s) -> politique anti-retour -> téléchargement en flux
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

#define FW_VERSION 2               // 2 : saut 1 | 3 : saut 2 | 4 : saut 3 (une version par firmware servi)
#define SIG_POLICY 1               // 0 : RSA-3072 seul | 1 : hybride, RSA ET ML-DSA-65 | 2 : ML-DSA-65 seul
#define RESET_ROLLBACK_COUNTER 0   // 1 : remet à zéro le compteur anti-retour (tests uniquement)

#if SIG_POLICY < 0 || SIG_POLICY > 2
#error "SIG_POLICY doit valoir 0, 1 ou 2"
#endif

#if SIG_POLICY >= 1
#include <mldsa_api.h>
#include "mldsa_pub.h"   // MLDSA_FW_PK (clé publique brute de 1952 octets)
#endif

// La vérification ML-DSA-65 consomme environ 11 Ko de pile (mesuré avec le KAT) : 32 Ko au lieu de 16 Ko.
// La pile est prise sur le heap : le heap libre affiché diminue d'autant.
SET_LOOP_TASK_STACK_SIZE(32 * 1024);

static const char *POLICY_NAME[] = {"RSA-3072 seul", "hybride RSA-3072 + ML-DSA-65", "ML-DSA-65 seul"};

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

#if SIG_POLICY >= 1
static bool verify_mldsa(const uint8_t *tbs, size_t tbs_len, const uint8_t *sig, size_t sig_len, int64_t *us) {
  // mldsa_verify ne reçoit pas la taille de la signature : on la contrôle avant l'appel
  if (sig_len != MLDSA_BYTES(MLD_CONFIG_PARAMETER_SET)) {
    Serial.printf("[mldsa] taille de signature inattendue : %u octets\n", (unsigned)sig_len);
    return false;
  }
  const uint8_t *ctx = (const uint8_t *)"";   // contexte vide, comme OpenSSL par défaut
  int64_t t0 = esp_timer_get_time();
  int rc = mldsa_verify(sig, tbs, tbs_len, ctx, 0, MLDSA_FW_PK);
  *us = esp_timer_get_time() - t0;
  if (rc != 0) { Serial.printf("[mldsa] signature invalide : rc=%d\n", rc); return false; }
  return true;
}
#endif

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

  // 1) signature(s) sur "pqc-ota-v1|version|taille|sha256" (les champs sont donc authentifiés)
  char tbs[160];
  int tbs_len = snprintf(tbs, sizeof(tbs), "pqc-ota-v1|%d|%u|%s", version, (unsigned)size, sha_hex);
  bool rsa_ok = false, pq_ok = false;
  int64_t rsa_us = 0, pq_us = 0;
  for (JsonObject s : doc["sigs"].as<JsonArray>()) {
    const char *alg = s["alg"] | "";
    bool is_rsa = strcmp(alg, "RSA-3072") == 0;
    bool is_pq = strcmp(alg, "ML-DSA-65") == 0;
    if (is_rsa && SIG_POLICY == 2) continue;   // la politique ne demande pas de RSA
    if (is_pq && SIG_POLICY == 0) continue;    // la politique ne connaît pas ML-DSA
    if (!is_rsa && !is_pq) continue;
    size_t sl = 0;
    uint8_t *sig = b64_decode(s["sig"] | "", &sl);
    if (!sig) continue;
    if (is_rsa) {
      rsa_ok = verify_rsa_sha256((const uint8_t *)tbs, tbs_len, sig, sl, &rsa_us);
    }
#if SIG_POLICY >= 1
    else {
      pq_ok = verify_mldsa((const uint8_t *)tbs, tbs_len, sig, sl, &pq_us);
    }
#endif
    free(sig);
  }
  if (SIG_POLICY <= 1) Serial.printf("[metrics] RSA-3072 vérification : %lld us (%s)\n", (long long)rsa_us, rsa_ok ? "valide" : "invalide ou absente");
  if (SIG_POLICY >= 1) Serial.printf("[metrics] ML-DSA-65 vérification : %lld us (%s)\n", (long long)pq_us, pq_ok ? "valide" : "invalide ou absente");
  print_mem("après-signatures");
  bool accepted = (SIG_POLICY == 0) ? rsa_ok : (SIG_POLICY == 1) ? (rsa_ok && pq_ok) : pq_ok;
  if (!accepted) {
    Serial.printf("[REJET] manifeste non conforme à la politique %d (%s)\n", SIG_POLICY, POLICY_NAME[SIG_POLICY]);
    return false;
  }
  Serial.printf("[ok] politique %d (%s) satisfaite, version %d\n", SIG_POLICY, POLICY_NAME[SIG_POLICY], version);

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
  delay(5000);   // temps d'ouvrir le moniteur série avant le premier message
  Serial.printf("\n=== OTA politique %d (%s) | firmware v%d ===\n", SIG_POLICY, POLICY_NAME[SIG_POLICY], FW_VERSION);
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
