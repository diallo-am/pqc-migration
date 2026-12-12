# Priorisation (Mosca) : horizon Z = 2040 (14 ans)

CBOM : `reports/cbom_apres.json`

| Actif | Fonction | X (ans) | Y (ans) | X+Y−Z | Primitives vulnérables | Priorité | Notes |
|---|---|---|---|---|---|---|---|
| Session TLS télémétrie (MQTT) | confidentiality | 8 | 1 | -5 | RSA, ECDH, X25519 | P3 surveiller | contrainte RT : mesurer l'impact avant migration; exposé à la collecte (harvest now, decrypt later) |
| Authentification SSH d'administration | authentication | 3 | 1 | -10 | RSA | P3 surveiller | non détecté dans le CBOM : Ed25519 |
| Signature du firmware (OTA) | authentication | 15 | 2 | +3 | - | migré : aucune primitive vulnérable | - |
