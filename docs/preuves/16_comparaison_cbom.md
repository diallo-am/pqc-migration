| Algorithme | avant | apres |
|---|---|---|
| ECDH | vulnérable · niv. 0 · keygen · capability (high) | vulnérable · niv. 0 · keygen · capability (high) |
| ECDSA | vulnérable · niv. 0 · sign/verify · capability (high) | vulnérable · niv. 0 · sign/verify · capability (high) |
| RSA | vulnérable · niv. 0 · decrypt/encrypt/sign/verify · capability,usage (high) | vulnérable · niv. 0 · decrypt/encrypt/sign/verify · capability,usage (high) |
| X25519 | vulnérable · niv. 0 · keygen · capability,usage (high) | vulnérable · niv. 0 · keygen · capability,usage (high) |
| ML-DSA-65 | — | résistant · niv. 3 · verify · capability (high, paramètre chaînes du binaire (indicatif, non structuré)) |
| **Actifs détectés** | **4** | **5** |
| dont vulnérables au quantique | 4 | 4 |
| dont résistants | 0 | 1 |

Changements entre états consécutifs :
- avant → apres : ajoutés ['ML-DSA-65'] ; retirés aucun ; modifiés aucun

Scanner : cbom_merge 0.1 (identique pour tous les états).
