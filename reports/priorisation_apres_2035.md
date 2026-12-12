# Priorisation (Mosca) : horizon Z = 2035 (9 ans)

CBOM : `reports/cbom_apres.json`

| Actif | Fonction | X (ans) | Y (ans) | X+Y−Z | Primitives vulnérables | Priorité | Notes |
|---|---|---|---|---|---|---|---|
| Session TLS télémétrie (MQTT) | confidentiality | 8 | 1 | +0 | RSA, ECDH, X25519 | P2 à planifier | contrainte RT : mesurer l'impact avant migration; exposé à la collecte (harvest now, decrypt later) |
| Authentification SSH d'administration | authentication | 3 | 1 | -5 | RSA | P3 surveiller | non détecté dans le CBOM : Ed25519 |
| Signature du firmware (OTA) | authentication | 15 | 2 | +8 | - | migré : aucune primitive vulnérable | - |
