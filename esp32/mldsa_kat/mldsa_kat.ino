// Test de vérité : vérification ML-DSA-65 d'une signature produite par OpenSSL 3.5, avec mesures
#include <Arduino.h>
#include "esp_timer.h"
// à ajuster : reprendre ici les #define éventuels placés avant l'include dans examples/basic/main.c
#include "src/mldsa_native/mldsa_native.h"
#include "mldsa_pub.h"
#include "mldsa_kat.h"

SET_LOOP_TASK_STACK_SIZE(32 * 1024);

static void print_mem(const char *tag) {
  Serial.printf("[mem:%s] heap libre %u | plus gros bloc %u | pile libre mini %u o\n", tag,
                (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap(),
                (unsigned)uxTaskGetStackHighWaterMark(NULL));
}

void setup() {
  Serial.begin(115200);
  delay(1500);
  Serial.println("\n=== KAT ML-DSA-65 (vecteur signé par OpenSSL 3.5) ===");
  print_mem("démarrage");
  static const uint8_t ctx[1] = {0};   // contexte vide

  int64_t t0 = esp_timer_get_time();
  // à ajuster : nom de la fonction d'après le préfixe choisi dans la config (mldsa_verify dans l'exemple basic)
  int rc = mldsa_verify(KAT_SIG, sizeof(KAT_SIG), KAT_MSG, sizeof(KAT_MSG), ctx, 0, MLDSA_FW_PK);
  int64_t us = esp_timer_get_time() - t0;
  Serial.printf("[ML-DSA-65] vérification : rc=%d (%s) en %lld us\n", rc, rc == 0 ? "VALIDE" : "INVALIDE", (long long)us);
  print_mem("après vérification");

  static uint8_t bad[sizeof(KAT_SIG)];
  memcpy(bad, KAT_SIG, sizeof(bad));
  bad[100] ^= 1;                        // un bit modifié
  rc = mldsa_verify(bad, sizeof(bad), KAT_MSG, sizeof(KAT_MSG), ctx, 0, MLDSA_FW_PK);
  Serial.printf("[ML-DSA-65] signature altérée : rc=%d (%s)\n", rc, rc != 0 ? "REJETÉE" : "ACCEPTÉE (anormal)");
}

void loop() { delay(60000); }
