# =====================================================================
# BureauLock — employe.py   (tourne sur l'iPhone, dans a-Shell)
# =====================================================================
# Le programme de l'employé :
#   1. S'inscrire          : crée ses clés RSA (la clé privée reste ici)
#   2. Télécharger         : récupère un document protégé (.lock)
#   3. Ouvrir              : demande K2 au serveur, puis K = K1 XOR K2, AES-GCM
#
# Uniquement la bibliothèque standard de Python + MON code (aes.py).
# Lancement dans a-Shell :  python3 employe.py

import os
import json
import ssl
import urllib.request
import urllib.error

from aes import generer_cles_rsa, rsa_dechiffrer
from bureaulock import lire_entete, ouvrir, tag_demande, ErreurBureauLock

# Couleurs du terminal (codes ANSI, compris par a-Shell)
VERT, ROUGE, BLEU, GRIS, GRAS, FIN = "\033[32m", "\033[31m", "\033[36m", "\033[90m", "\033[1m", "\033[0m"


def ok(texte):
    print(f"{VERT}✔ {texte}{FIN}")


def etape(texte):
    print(f"{GRIS}  → {texte}{FIN}")


DOSSIER = os.path.dirname(os.path.abspath(__file__))
os.chdir(DOSSIER)
PROFIL = "employe.json"


# ---------------------------------------------------------------------
# Profil de l'employé (stocké sur l'iPhone)
# ---------------------------------------------------------------------
def charger_profil():
    if os.path.exists(PROFIL):
        with open(PROFIL, encoding="utf-8") as f:
            return json.load(f)
    serveur = ""
    if os.path.exists("serveur.txt"):
        with open("serveur.txt") as f:
            serveur = f.read().strip()
    return {"serveur": serveur}


def sauver_profil(p):
    with open(PROFIL, "w", encoding="utf-8") as f:
        json.dump(p, f, indent=1)


# ---------------------------------------------------------------------
# Connexion HTTPS / TLS au serveur
# ---------------------------------------------------------------------
def contexte_tls():
    """On ne fait confiance qu'au certificat de NOTRE serveur (cert.pem du kit)."""
    ctx = ssl.create_default_context(cafile="cert.pem")
    ctx.check_hostname = False        # l'adresse IP du Galaxy change selon le partage de connexion
    return ctx                        # mais le certificat, lui, est toujours vérifié


class Refus(Exception):
    pass


def appeler(profil, chemin, donnees=None):
    """Envoie une requête HTTPS au serveur. Renvoie la réponse (JSON ou octets)."""
    url = profil["serveur"] + chemin
    corps = json.dumps(donnees).encode() if donnees is not None else None
    req = urllib.request.Request(url, data=corps, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=contexte_tls(), timeout=8) as rep:
            contenu = rep.read()
    except urllib.error.HTTPError as e:
        try:
            raise Refus(json.loads(e.read())["raison"])
        except (ValueError, KeyError):
            raise Refus(f"Erreur du serveur ({e.code}).")
    except (urllib.error.URLError, OSError):
        raise Refus("Serveur injoignable : vous n'êtes pas connecté au réseau du bureau.")
    return contenu


# ---------------------------------------------------------------------
# 1. Inscription
# ---------------------------------------------------------------------
def inscription(profil):
    nom = input("Ton nom : ").strip()
    if not nom:
        return
    etape("Création de tes clés RSA 2048 bits (quelques secondes)...")
    (n, e), (_, d) = generer_cles_rsa(2048)
    rep = json.loads(appeler(profil, "/api/inscription", {"nom": nom, "n": str(n), "e": e}))
    # Le serveur nous envoie notre clé secrète (GMAC), chiffrée avec NOTRE clé publique
    cle_demande = rsa_dechiffrer(int(rep["cle_demande_chiffree"]), (n, d))
    profil.update({"nom": nom, "n": str(n), "e": e, "d": str(d),
                   "cle_demande": cle_demande.hex(), "compteur": 0})
    sauver_profil(profil)
    ok("Inscription envoyée. Ta clé privée RSA reste sur ce téléphone.")
    etape("L'administrateur doit maintenant t'accepter sur le serveur.")


# ---------------------------------------------------------------------
# 2. Téléchargement d'un document protégé
# ---------------------------------------------------------------------
def telecharger(profil):
    liste = json.loads(appeler(profil, "/api/documents"))
    if not liste:
        print("Aucun document protégé sur le serveur.")
        return
    for i, d in enumerate(liste, 1):
        print(f"  {i}. {d['nom']}")
    choix = input("Numéro : ").strip()
    if not choix.isdigit() or not 1 <= int(choix) <= len(liste):
        return
    doc = liste[int(choix) - 1]
    contenu = appeler(profil, "/telecharger/" + doc["fichier"])
    with open(doc["fichier"], "wb") as f:
        f.write(contenu)
    ok(f"Enregistré : {doc['fichier']} ({len(contenu)} octets, chiffré)")


# ---------------------------------------------------------------------
# 3. Ouverture d'un document
# ---------------------------------------------------------------------
def ouvrir_document(profil):
    fichiers = sorted(f for f in os.listdir(".") if f.endswith(".lock"))
    if not fichiers:
        print("Aucun fichier .lock ici. Télécharge d'abord un document (choix 2).")
        return
    for i, f in enumerate(fichiers, 1):
        print(f"  {i}. {f}")
    choix = input("Numéro : ").strip()
    if not choix.isdigit() or not 1 <= int(choix) <= len(fichiers):
        return
    with open(fichiers[int(choix) - 1], "rb") as f:
        contenu = f.read()

    entete, _ = lire_entete(contenu)
    print(f"{GRAS}Document : {entete['nom']}{FIN}")

    # Demande signée avec GMAC (AES-GCM) + compteur (anti-rejeu)
    profil["compteur"] += 1
    sauver_profil(profil)
    tag = tag_demande(bytes.fromhex(profil["cle_demande"]), profil["nom"], entete["id"], profil["compteur"])
    etape("Demande du morceau K2 au serveur (signée GMAC + compteur)...")
    rep = json.loads(appeler(profil, "/api/ouvrir", {"nom": profil["nom"], "doc": entete["id"],
                                                     "compteur": profil["compteur"], "tag": tag.hex()}))

    # K2 arrive chiffré avec notre clé publique : on le déchiffre avec la clé PRIVÉE
    K2 = rsa_dechiffrer(int(rep["k2"]), (int(profil["n"]), int(profil["d"])))
    etape("K2 reçu, chiffré en RSA : déchiffré avec ma clé privée")
    etape("K = K1 XOR K2, vérification du tag GCM, déchiffrement AES-256-GCM...")
    entete, document = ouvrir(contenu, K2)

    ok("Document authentique et déchiffré")
    if entete["mime"].startswith("text/"):
        print("\n" + BLEU + "─" * 40 + FIN)
        print(document.decode("utf-8", errors="replace"))
        print(BLEU + "─" * 40 + FIN)
        input("\nEntrée pour fermer le document...")
    else:
        clair = "OUVERT_" + entete["nom"]
        with open(clair, "wb") as f:
            f.write(document)
        ok(f"Document ouvert : {clair}")
        print("Ouvre-le dans l'app Fichiers (dossier BureauLock).")
        input("Quand tu as fini, appuie sur Entrée : la copie en clair sera supprimée...")
        os.remove(clair)
        ok("Copie en clair supprimée.")


# ---------------------------------------------------------------------
# Menu
# ---------------------------------------------------------------------
def main():
    profil = charger_profil()
    if not profil.get("serveur"):
        profil["serveur"] = input("Adresse du serveur (ex. https://192.168.43.1:5000) : ").strip()
        sauver_profil(profil)
    while True:
        print(f"\n{BLEU}╔══════════════════════════════╗{FIN}")
        print(f"{BLEU}║{FIN}  {GRAS}🔐 BureauLock — Employé{FIN}      {BLEU}║{FIN}")
        print(f"{BLEU}╚══════════════════════════════╝{FIN}")
        print(f"{GRIS}Serveur : {profil['serveur']}{FIN}")
        print(f"{GRIS}Employé : {profil.get('nom', '(pas encore inscrit)')}{FIN}")
        print("  1. S'inscrire")
        print("  2. Télécharger un document")
        print("  3. Ouvrir un document")
        print("  4. Changer l'adresse du serveur")
        print("  5. Quitter")
        choix = input(f"{GRAS}Choix : {FIN}").strip()
        try:
            if choix == "1":
                inscription(profil)
            elif choix == "2":
                telecharger(profil)
            elif choix == "3":
                if "nom" not in profil:
                    print("Inscris-toi d'abord (choix 1).")
                else:
                    ouvrir_document(profil)
            elif choix == "4":
                profil["serveur"] = input("Nouvelle adresse : ").strip()
                sauver_profil(profil)
            elif choix == "5":
                break
        except Refus as r:
            print(f"\n{ROUGE}{GRAS}✖ REFUSÉ : {r}{FIN}")
        except ErreurBureauLock as r:
            print(f"\n{ROUGE}{GRAS}✖ {r}{FIN}")


if __name__ == "__main__":
    main()
