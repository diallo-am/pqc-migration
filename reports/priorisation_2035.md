# Priorisation (Mosca) : horizon Z = 2035 (9 ans)

CBOM : `reports/cbom_libcrypto_v04.json`

| Actif | Fonction | X (ans) | Y (ans) | X+Y−Z | Primitives vulnérables | Priorité | Notes |
|---|---|---|---|---|---|---|---|
| Signature du firmware (OTA) | authentication | 15 | 2 | +8 | RSA | P1 critique | - |
| Session TLS télémétrie (MQTT) | confidentiality | 8 | 1 | +0 | RSA, ECDH, X25519 | P2 à planifier | contrainte RT : mesurer l'impact avant migration |
| Authentification SSH d'administration | authentication | 3 | 1 | -5 | Ed25519, RSA | P3 surveiller | - |
