# pqc-migration : migration vers la cryptographie post-quantique pour systèmes embarqués IT-OT

Projet réalisé du 7 au 12 décembre 2026 à l'ENSA Tétouan (Cybersécurité et Systèmes Embarqués). Il propose et valide sur matériel une démarche complète de migration vers la cryptographie post-quantique (PQC) : **inventorier** la cryptographie avec un outil développé pour l'occasion (CBOM), **prioriser** la migration avec l'inégalité de Mosca, puis **migrer** une chaîne de mise à jour OTA par états successifs (RSA-3072, hybride RSA-3072 + ML-DSA-65, ML-DSA-65 seul), avec des essais sur un ESP32 réel.

Vidéo de présentation (5 min) : [lien à ajouter]

## Sommaire

1. [Résultats clés](#résultats-clés)
2. [Banc de test](#banc-de-test)
3. [Volet 1 : inventaire cryptographique (CBOM)](#volet-1--inventaire-cryptographique-cbom)
4. [Volet 2 : priorisation](#volet-2--priorisation)
5. [Volet 3 : migration de l'OTA par états](#volet-3--migration-de-lota-par-états)
6. [Ce que le projet démontre, et ce qu'il ne démontre pas](#ce-que-le-projet-démontre-et-ce-quil-ne-démontre-pas)
7. [Arborescence et versions](#arborescence-et-versions)
8. [Commandes essentielles](#commandes-essentielles)
9. [Preuves](#preuves)
10. [Avertissement de sécurité](#avertissement-de-sécurité)
11. [Licence](#licence)

## Résultats clés

| Mesure | Valeur |
| --- | --- |
| Signature RSA-3072 / ML-DSA-65 | 384 o / 3 309 o (×8,6) |
| Clé publique DER RSA-3072 / ML-DSA-65 | 422 o / 1 974 o (×4,7) |
| Vérification sur ESP32 (240 MHz) | RSA-3072 ≈ 42 ms ; ML-DSA-65 ≈ 23,1 ms |
| Temps de vérification par état | 41,9 ms (RSA) ; 65,5 ms (hybride, +56 %) ; 23,1 ms (ML-DSA seul, -45 %) |
| Pile de la tâche principale | pic de 5,2 Ko (RSA seul) ; 14,7 Ko (avec ML-DSA-65) |
| Binaire du firmware | 1 051 296 o (état 0) ; 1 062 512 o (hybride, +1,1 %) ; 1 061 504 o (ML-DSA seul, +1,0 %) ; au plus 81 % d'une partition OTA de 1 310 720 o |
| Manifeste signé | 796 o (RSA) ; 5 290 o (hybride) ; 4 697 o (ML-DSA seul) |

**Conclusions principales**

1. **La signature OTA migre sans rupture.** Un client RSA seul accepte un manifeste hybride (compatibilité descendante), la politique hybride exige les deux signatures, et la politique ML-DSA seul refuse un manifeste signé uniquement en RSA.
2. **Sur cet ESP32, avec ces deux implémentations (mbedTLS pour RSA, `mldsa-native` en C portable pour ML-DSA), vérifier ML-DSA-65 est plus rapide que vérifier RSA-3072** (≈ 23 ms contre ≈ 42 ms). Résultat mesuré, à ne pas généraliser à d'autres plateformes ou implémentations. Le coût est ailleurs : signature ×8,6, clé publique ×4,7, environ 11 Ko de pile pour la vérification, environ 10 Ko de flash.
3. **La migration de la signature retire RSA de l'authentification du firmware, mais RSA reste lié au firmware** (pile TLS de mbedTLS). Le risque résiduel est l'échange de clés et les certificats TLS classiques.
4. **Un inventaire automatisé doit distinguer capacité et usage, et qualifier la preuve.** Les angles morts (providers OpenSSL 3, crypto statique et strippée) ont été mesurés et documentés.

## Banc de test

| Machine | Rôle | Détails |
| --- | --- | --- |
| A1 (Oracle Cloud, Ampere ARM64, 2 OCPU, 8 Go, Ubuntu 22.04) | Build, outils, dépôt | Buildroot, QEMU, scanner, scoring, Git |
| Micro 1 (E2.1.Micro) | Services de l'état 0 | nginx HTTPS 8443 (OTA), mosquitto MQTT en mTLS 8883, PKI RSA-3072 |
| Micro 2 (E2.1.Micro) | Client, signature, PQC | OpenSSL 3.5.10 (ML-KEM, ML-DSA), clés de signature RSA-3072 et ML-DSA-65, manifestes, sondes TLS |
| ESP32 | Nœud contraint | NodeMCU-32S, ESP32-D0WD-V3 rév. 3.01, 2 cœurs 240 MHz, 4 Mo de flash, Arduino-ESP32 3.3.8 (ESP-IDF 5.5.4, mbedTLS 3.x), partitions OTA de 1,25 Mo |
| Image Linux embarquée | Cible Linux | Buildroot ARM64, noyau 6.18.7, GCC 15.3.0, démarrée sous QEMU (112 Mo de RAM) |

<p align="center">
  <img src="docs/images/identification carte esp32.png" alt="Identification de l'ESP32 : puce, flash, heap, SDK et partitions OTA" width="760">
  <br><em>Identification de la carte : ESP32-D0WD-V3, 240 MHz, flash de 4 Mo, partitions OTA app0 et app1 de 1,25 Mo.</em>
</p>

<p align="center">
  <img src="docs/images/ouverture buildroot - affichage spec.png" alt="Système Buildroot démarré sous QEMU" width="560">
  <br><em>Image Linux Buildroot ARM64 (noyau 6.18.7) en fonctionnement sous QEMU.</em>
</p>

Choix de cadrage : pas de carte Linux physique. Les mesures de temps réel sur Linux (PREEMPT_RT, gigue) n'ont pas été réalisées et QEMU ne valide que le fonctionnement, jamais les performances. Le volet temps réel repose sur des mesures reproductibles de l'ESP32 (durées de vérification, pile, heap).

## Volet 1 : inventaire cryptographique (CBOM)

`cbom/cbom_scan.py` produit un CBOM au format CycloneDX 1.6, validé contre le schéma officiel. Méthodes de détection : tables de symboles ELF (symbole défini = capacité, symbole importé = usage), chaînes et noms d'algorithmes, OID DER, clés privées PEM embarquées, introspection `openssl list` et sonde TLS active (clé du certificat, version, suite, groupe d'échange, y compris en mTLS). Chaque détection reçoit un niveau de confiance (*high*, *medium*, *low*).

### Résultats par cible

| Cible | Résultat | Lecture |
| --- | --- | --- |
| libcrypto (OpenSSL 3.0.2) | RSA, ECDSA, ECDH, Ed25519, X25519, aucun algorithme PQC | Référence de départ |
| Rootfs Buildroot | 196 fichiers, 8 actifs | Dropbear embarque sa propre crypto, liée statiquement et strippée (angle mort des symboles) |
| Services en état 0 (HTTPS 8443, MQTT 8883) | RSA-3072, TLS 1.3, TLS_AES_256_GCM_SHA384, X25519 | Mesure d'**usage**, pas seulement de capacité |
| Refus du post-quantique | Groupe hybride X25519MLKEM768 forcé : alert handshake failure | Le serveur n'est pas migré |
| Firmware ESP32, état 0 | ECDH, ECDSA, RSA, X25519 (mbedTLS) | Tous vulnérables |
| Firmware ESP32, état 1 | Les mêmes, plus ML-DSA-65 (vérification seule, niveau NIST 3, FIPS 204) | Seul changement visible dans l'inventaire |

<p align="center">
  <img src="docs/images/scan builldroot.png" alt="Scan CBOM du rootfs Buildroot : 196 fichiers, 8 actifs crypto, rapport validé" width="640">
  <br><em>Scan du rootfs Buildroot : 196 fichiers analysés, 8 actifs cryptographiques, rapport CycloneDX validé, niveaux de confiance par actif.</em>
</p>

<p align="center">
  <img src="docs/images/scan mqtt.png" alt="Sonde TLS active du broker MQTT en état 0" width="640">
  <br><em>Sonde TLS active du broker MQTT (mTLS, port 8883) : RSA 3072 bits, TLS 1.3, AES-256-GCM, X25519, niveau de sécurité quantique 0.</em>
</p>

### Enseignements

- **Capacité n'est pas usage** : un scan de bibliothèque dit ce qui est disponible, pas ce qui est exercé. Les sondes réseau et les symboles importés donnent l'usage.
- **La confiance qualifie le type de preuve, pas la véracité.**
- **Angle mort OpenSSL 3** : les algorithmes modernes sont enregistrés dans des providers et ne sont pas des symboles exportés ; l'introspection à l'exécution comble ce trou.
- **Crypto statique et strippée** : l'analyse de symboles ne voit pas dropbear ; seules des chaînes le trahissent.
- **La sonde TLS enregistre ce que le serveur annonce, valide ou non** : elle ne vérifie ni le nom d'hôte ni la chaîne de certificats.

### Limites du scanner

Aucun actif symétrique ni hachage dans le périmètre, pas de taille de clé dans l'inventaire (RSA-3072 ne vient que des sondes), et le rôle *capability* n'indique pas l'usage réel. Le jeu de paramètres ML-DSA-65 provient des chaînes du binaire (source indicative), confirmé hors scanner par la configuration de compilation (`MLD_CONFIG_PARAMETER_SET 65`).

## Volet 2 : priorisation

Un actif est urgent si **X + Y > Z** (inégalité de Mosca) : X est la durée de protection requise, Y le temps de migration, Z l'horizon de la menace quantique. Ces paramètres sont déclarés par actif dans `risk/context.yaml` (hypothèses de scénario, non mesurées). Seuils : P1 si la marge dépasse 5 ans, P2 si elle est positive ou nulle, P3 sinon.

| Actif | X (ans) | Y (ans) | Z = 2035 | Z = 2040 | Après migration |
| --- | --- | --- | --- | --- | --- |
| Signature du firmware (OTA), RSA | 15 | 2 | +8, P1 critique | +3, P2 à planifier | migré |
| Session TLS de télémétrie (MQTT) | 8 | 1 | 0, P2 à planifier | -5, P3 surveiller | inchangé |
| Authentification SSH d'administration | 3 | 1 | -5, P3 surveiller | -10, P3 surveiller | inchangé |

Le statut « migré » vient du contexte déclaré, pas du CBOM : la preuve de la migration, ce sont les essais sur matériel. La session TLS reste en place après migration : c'est le risque résiduel du projet.

## Volet 3 : migration de l'OTA par états

### Conception

Le manifeste JSON contient la version, la taille, le SHA-256 du firmware, l'URL et un tableau de signatures. Les octets signés forment la chaîne ASCII `pqc-ota-v1|version|taille|sha256`. Signatures : RSA-3072 (PKCS#1 v1.5, SHA-256) et ML-DSA-65 pur (FIPS 204, contexte vide), produit par OpenSSL 3.5.

| Politique | Exige | Rôle |
| --- | --- | --- |
| 0 | RSA-3072 | État initial |
| 1 | RSA-3072 **et** ML-DSA-65 | Transition |
| 2 | ML-DSA-65 | État final |

Garde-fous du client : signature du manifeste vérifiée avant tout téléchargement, URL limitée au serveur autorisé, SHA-256 calculé en flux avant activation, compteur de version anti-retour en mémoire non volatile, politique 2 refusant un manifeste sans signature ML-DSA, TLS avec autorité de certification épinglée.

Limites de conception : l'URL n'est pas couverte par la signature (la restriction au serveur autorisé et le contrôle du SHA-256 compensent), et le compteur anti-retour n'est pas protégé contre un accès physique. La macro de test `RESET_ROLLBACK_COUNTER` doit rester à 0 hors essais.

### Mise en œuvre sur l'ESP32

Arduino-ESP32 3.3.8, mbedTLS pour RSA et SHA-256, ArduinoJson 7, `mldsa-native` (C portable, ML-DSA-65, `MLD_CONFIG_REDUCE_RAM`, vérification seule). Un seul croquis, trois politiques choisies à la compilation (`SIG_POLICY` 0, 1 ou 2) et une version par build (`FW_VERSION`). Interopérabilité validée : un vecteur signé par OpenSSL 3.5 est vérifié par `mldsa-native` sur l'ESP32, et la même signature avec un bit modifié est rejetée.

### Essais sur matériel

Chaîne complète v1 → A → B → C par OTA, sans retour au câble USB. La vidéo regroupe ces essais en étapes 0 à 7.

| N° | Étape vidéo | Appareil (politique) | Manifeste servi | Résultat observé |
| --- | --- | --- | --- | --- |
| E1 | 0 | v1 (0) | version 1, RSA | RSA valide (41,9 ms), rejet anti-retour (1 <= 1) |
| E2 | 1 | v1 (0) | hybride v2 | RSA valide, signature ML-DSA ignorée, v2 installée (SHA-256 1d9a8133…) |
| E3 | 2 | A (1) | hybride v2 | RSA 42,5 ms et ML-DSA 23,1 ms valides, rejet anti-retour (2 <= 2) |
| E4 | - | A (1) | RSA seul | RSA valide, ML-DSA absente, rejet par la politique 1 |
| E5 | - | A (1) | ML-DSA seul | ML-DSA valide, RSA absente, rejet par la politique 1 |
| E6 | 3 | A (1) | hybride altéré (version modifiée) | erreur RSA -0x4380, ML-DSA rc=-6, rejet |
| E7 | 4 | A (1) | hybride v3, URL vers un firmware altéré d'un bit | signatures valides, SHA-256 non conforme, rien d'activé |
| E8 | 5 | A (1) | hybride v3 | v3 installée (SHA-256 028ec844…) ; au redémarrage (politique 2), rejet anti-retour (3 <= 3) |
| E9 | 6 | B (2) | RSA seul v4 | ML-DSA absente, rejet par la politique 2 : pas de retour au RSA seul |
| E10 | 7 | B (2) | ML-DSA seul v4 | v4 installée (SHA-256 c4471825…) ; au redémarrage, rejet anti-retour (4 <= 4) |

<p align="center">
  <img src="docs/images/etat0 verif et application.png" alt="OTA état 0 : vérification RSA-3072, installation de la v2, rejet anti-retour" width="820">
  <br><em>État 0 (RSA-3072 seul) : le v1 vérifie la signature (≈ 42 ms), installe le firmware v2, puis rejette la version 2 au démarrage suivant (anti-retour).</em>
</p>

<p align="center">
  <img src="docs/images/etat1_politique1_rejet_rsa3072Only.png" alt="État 1 : manifeste RSA seul refusé par la politique hybride" width="820">
  <br><em>État 1 (politique hybride) : un manifeste signé uniquement en RSA est refusé, la signature ML-DSA-65 étant absente.</em>
</p>

### Mesures

| Build | Pile de la tâche | Pile libre minimale | Pile utilisée au pic | Heap libre au démarrage |
| --- | --- | --- | --- | --- |
| État 0 (RSA seul) | 16 384 o | 11 152 o | ≈ 5,2 Ko | 271 920 o |
| Politique 1 (build A) | 32 768 o | 18 048 o | ≈ 14,7 Ko | 254 512 o |
| Politique 2 (builds B, C) | 32 768 o | 18 064 o | ≈ 14,7 Ko | 254 512 o |

- Coût de pile de ML-DSA-65 : environ 11,2 Ko en test isolé et 13,2 Ko dans le contexte de l'OTA.
- La pile de 32 Ko réservée en permanence retire environ 17 Ko de heap : une tâche de vérification dédiée réduirait ce coût (projection, non testée).
- Temps de vérification : RSA-3072 de 41 893 à 42 473 µs selon le build ; ML-DSA-65 de 23 052 à 23 075 µs sur six mesures. L'échantillon (3 à 6 mesures par build) est faible : les dispersions sont indicatives.
- Flash : +11 216 o pour le build A (+1,1 %), +10 208 o pour B et C (+1,0 %).

## Ce que le projet démontre, et ce qu'il ne démontre pas

**Démontre**

- Une migration de signature OTA par états est faisable sur un microcontrôleur de 240 MHz, 4 Mo de flash et environ 330 Ko de heap libre, avec compatibilité descendante et sans pile post-quantique TLS.
- Les protections suivent la migration : anti-retour, refus de rétrogradation, rejet d'un firmware ou d'un manifeste altéré.
- Un inventaire automatisé et validé donne un état avant/après exploitable, avec des limites explicites.

**Ne démontre pas**

- RSA n'a pas disparu de l'inventaire : il reste lié au firmware pour TLS. La sortie de RSA de la chaîne d'authentification se prouve par le comportement (E9) et par la priorisation, pas par le CBOM.
- Aucune migration de l'échange de clés ni des certificats TLS (nginx, mosquitto et mbedTLS sont classiques).
- Le Secure Boot matériel de l'ESP32 (RSA) reste hors périmètre (eFuses irréversibles, volontairement non activé).
- Aucune mesure de temps réel sur Linux, aucune analyse de gigue ou de pire cas sur l'ESP32.
- Un seul exemplaire d'ESP32, quelques mesures par configuration, clés de signature sur disque sans module matériel de sécurité.

## Arborescence et versions

```
pqc-migration/
├── cbom/    cbom_scan.py (v0.6), validate.py, merge.py, compare_cbom.py
├── risk/    mosca.py, context.yaml, context_apres.yaml
├── ota/     make_manifest.py, verify_manifest.py, gen_mldsa_headers.py, manifests/
├── esp32/   ota_state0/, ota_state1/ (croquis à politiques, bibliothèque mldsa_native), mldsa_kat/
├── lab/     pqc_qemu_defconfig, notes du banc
├── reports/ CBOM (JSON), priorisations (Markdown)
├── docs/    journal.md, preuves/, images/
└── tests/   test_scanner.py, test_confidence.py
```

| Composant | Version |
| --- | --- |
| Buildroot | git 2026.11-276-gdfd57d4502 (instantané de développement) |
| Noyau Linux, compilateur de l'image | 6.18.7, GCC 15.3.0 |
| OpenSSL (A1, micro 1) / (micro 2) | 3.0.2 / 3.5.10 |
| Python | 3.10 |
| Arduino-ESP32 | 3.3.8 (ESP-IDF 5.5.4, mbedTLS 3.x) |
| mldsa-native | 3442ec86 |
| ArduinoJson | 7.x |
| Schéma CBOM | CycloneDX 1.6 |

## Commandes essentielles

Les options exactes de chaque outil sont décrites par `--help`.

```bash
# Inventaire d'un firmware ELF ou d'un rootfs, puis validation CycloneDX 1.6
python cbom/cbom_scan.py esp32/ota_state0/firmware_ota_state0.elf -o reports/cbom_esp32_etat0.json
python cbom/validate.py reports/cbom_esp32_etat0.json
python cbom/cbom_scan.py buildroot/output/target -o reports/cbom_buildroot_v1.json

# Sonde TLS active d'un service (mTLS), avec l'OpenSSL 3.5 du banc
python cbom/cbom_scan.py --probe <hôte>:8883 \
    --probe-ca <ca.crt> --probe-cert <client.crt> --probe-key <client.key> \
    --openssl-bin $HOME/openssl35/bin/openssl -o reports/cbom_probe_mqtt_etat0.json

# Fusion et comparaison de CBOM, priorisation
python cbom/merge.py --help
python cbom/compare_cbom.py --help
python risk/mosca.py --help

# Manifestes OTA : génération multi-signatures, vérification de référence, en-têtes C pour l'ESP32
python ota/make_manifest.py --help
python ota/verify_manifest.py --help
python ota/gen_mldsa_headers.py <fw_mldsa65.pub> --openssl $HOME/openssl35/bin/openssl \
    --manifest <manifest.json> -o <dossier_sortie>

# Tests
pytest
```

## Preuves

Chaque chiffre renvoie à un fichier de `docs/preuves` (usage TLS et refus du groupe hybride, tailles de signatures, identification de l'ESP32, manifestes des trois états, image Buildroot et scan du rootfs, OTA de l'état 0, scans CBOM de l'ESP32, interopérabilité ML-DSA, comparaison avant/après, chaîne OTA E1 à E10, empreintes des binaires, priorisations). Les captures d'écran de ce README sont dans `docs/images`.


## Licence

À définir (fichier `LICENSE`). La bibliothèque `mldsa-native` est utilisée sous sa propre licence (voir son fichier `LICENSE`, commit 3442ec86).

## Auteur

Diallo Abdoul-Moumouni, Cybersécurité et Systèmes Embarqués, ENSA Tétouan. Portfolio : [portfolio.diallo-sec.org](https://portfolio.diallo-sec.org/)
