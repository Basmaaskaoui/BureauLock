# 🔐 BureauLock — un fichier qui ne s'ouvre qu'au bureau

**Projet de cryptographie — GSTR3, ENSA Tétouan**

Présenté par **Basma Askaoui** · Encadré par **Pr. Samir Adib**

---

## 📌 Le problème

29 % des fuites de données en Europe, au Moyen-Orient et en Afrique viennent de l'intérieur de l'entreprise (Verizon, 2025) : une clé USB perdue, un fichier envoyé à un concurrent, une copie gardée par un employé qui part.
Une fois copié, un fichier confidentiel peut s'ouvrir n'importe où, par n'importe qui.

## 💡 L'idée

BureauLock est une **application client-serveur sécurisée**. Un document protégé est chiffré, et il ne s'ouvre que si **3 conditions** sont réunies :

| Condition | Vérification |
|---|---|
| 📶 **Réseau** | l'employé est sur le réseau du bureau |
| 🕗 **Horaires** | pendant les heures de travail (ex. 8h – 18h) |
| 👤 **Employé** | l'employé est autorisé par l'administrateur |

Même volé, le fichier reste illisible en dehors du bureau.

---

## 🧱 Architecture

| Partie | Fichier | Rôle |
|---|---|---|
| **Serveur de l'entreprise** | `serveur.py` | Serveur HTTPS (Flask) + interface web d'administration. Garde la clé K2 de chaque document. |
| **Application de l'employé** | `employe.py` | Client en ligne de commande : inscription, téléchargement, ouverture des documents. |
| **Format .lock** | `bureaulock.py` | Protection d'un fichier : K = K1 ⊕ K2, chiffrement AES-GCM, signature GMAC des demandes. |
| **Cryptographie** | `aes.py` | AES (FIPS-197), modes CBC et GCM, RSA-2048 — **codés à la main en Python**, sans bibliothèque. |
| **Certificat** | `certificat.py` | Crée le certificat HTTPS auto-signé du serveur. |

Pour la démo, le serveur tournait sur un téléphone Android (Pydroid 3) et l'employé sur un iPhone (a-Shell). Le projet fonctionne aussi sur un PC.

---

## 🔑 Algorithmes utilisés

| Algorithme | Rôle dans BureauLock |
|---|---|
| **AES-256-GCM** | Chiffre le document et calcule un **tag** : si un seul bit est modifié, l'ouverture est refusée. |
| **K = K1 ⊕ K2** | La clé est coupée en deux : **K1** voyage dans le fichier, **K2** reste sur le serveur. |
| **RSA-2048** | Le serveur envoie K2 chiffrée avec la clé publique de l'employé. |
| **GMAC + compteur** | Chaque demande de l'employé est signée ; le compteur (utilisé comme nonce) empêche de rejouer une ancienne demande. |
| **HTTPS / TLS 1.3** | Protège toute la communication (bibliothèque standard Python `ssl`). |

### Protection d'un document
![Protection](docs/images/schema_code.png)

### Ouverture d'un document
![Ouverture](docs/images/ouverture.png)

1. L'application de l'employé envoie une demande signée (tag GMAC + compteur).
2. Le serveur vérifie : réseau du bureau, heures de travail, droits de l'employé, signature et anti-rejeu.
3. Si tout est bon, il renvoie K2 chiffrée avec RSA-2048, par HTTPS.
4. L'application calcule K = K1 ⊕ K2, vérifie le tag GCM et déchiffre le document.

### Dans l'entreprise
![Entreprise](docs/images/entreprise_etapes.png)

---

## ✅ Validation

- **AES** : vecteurs de test officiels FIPS-197 (AES-128, 192, 256).
- **AES-GCM** : vecteurs de test officiels de GCM (McGrew–Viega, cas 2, 3, 4, 14, 15), et résultats identiques à la bibliothèque `cryptography` sur des cas aléatoires.
- **BureauLock** : tests de bout en bout (ouverture réussie, hors horaires, fichier modifié, rejeu, employé révoqué, serveur injoignable, signature falsifiée).

---

## 🚀 Lancer le projet (sur un PC)

```bash
pip install -r requirements.txt

# 1. Serveur (fenêtre 1)
python certificat.py
python serveur.py
#    Administration : https://127.0.0.1:5000/admin

# 2. Employé (fenêtre 2, ou sur un téléphone avec le kit téléchargé depuis le serveur)
python employe.py
#    Adresse du serveur : https://127.0.0.1:5000
```

Le navigateur affiche un avertissement, car le certificat est auto-signé : « Paramètres avancés → Continuer ».

---

## 🎬 Démo : 4 scénarios

| Scénario | Résultat |
|---|---|
| Au bureau, à l'heure, employé autorisé | ✅ le document s'ouvre |
| Hors des heures de travail | ❌ refusé |
| Fichier modifié | ❌ refusé (le tag GCM ne correspond pas) |
| Employé révoqué | ❌ refusé |

Le serveur enregistre toutes les tentatives dans un **journal**.
Vidéo de la démo : [`docs/demo_BureauLock.mp4`](docs/demo_BureauLock.mp4) · Présentation : [`docs/Presentation_BureauLock.pdf`](docs/Presentation_BureauLock.pdf)

---

## ⚠️ Limites et améliorations

- RSA est utilisé sans remplissage OAEP → à ajouter.
- Le certificat HTTPS est auto-signé → utiliser un certificat d'une autorité.
- Le client est en ligne de commande → une vraie application mobile.
- BureauLock protège le fichier, pas ce que l'employé voit à l'écran (une photo de l'écran reste possible).

---

## 📁 Structure

```
BureauLock/
├── aes.py               # AES, CBC, GCM, RSA (codés à la main)
├── bureaulock.py        # format .lock, K1 ⊕ K2, GMAC
├── serveur.py           # serveur HTTPS + administration
├── employe.py           # application de l'employé
├── certificat.py        # certificat HTTPS
├── requirements.txt
├── demo/
│   └── Contrat_confidentiel.txt   # document fictif pour la démo
├── tp_aes/
│   └── aes_tp.ipynb     # notebook du TP AES (tests et démonstrations)
└── docs/
    ├── Presentation_BureauLock.pdf
    ├── demo_BureauLock.mp4
    └── images/
```
