# Priorisation (Mosca) : horizon Z = 2040 (14 ans)

CBOM : `reports/cbom_libcrypto_v04.json`

| Actif | Fonction | X (ans) | Y (ans) | X+Y−Z | Primitives vulnérables | Priorité | Notes |
|---|---|---|---|---|---|---|---|
| Signature du firmware (OTA) | authentication | 15 | 2 | +3 | RSA | P2 à planifier | - |
| Session TLS télémétrie (MQTT) | confidentiality | 8 | 1 | -5 | RSA, ECDH, X25519 | P2 à planifier | contrainte RT : mesurer l'impact avant migration |
| Authentification SSH d'administration | authentication | 3 | 1 | -10 | Ed25519, RSA | P3 surveiller | - |
