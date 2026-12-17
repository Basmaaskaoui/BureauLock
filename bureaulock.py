# =====================================================================
# BureauLock — bureaulock.py   (utilisé par le serveur ET par l'employé)
# =====================================================================
# Le format des fichiers .lock et les petites fonctions communes.
# Tout le chiffrement vient de MON code : aes.py
#
# Un fichier .lock contient :
#   "BLOCK01"                  7 octets  : la signature du format
#   longueur de l'en-tête      4 octets
#   en-tête (JSON)             nom du document, type, taille, id, morceau K1
#   nonce                      12 octets
#   document chiffré           AES-256-GCM avec la clé K
#   tag GCM                    16 octets : protège le document ET l'en-tête
#
# La clé K n'est écrite nulle part en entier :
#   K = K1 XOR K2      K1 est dans le fichier, K2 reste sur le serveur.

import os
import json
import time
from aes import gcm_chiffrer, gcm_dechiffrer, xor_bytes

MAGIE = b"BLOCK01"


class ErreurBureauLock(Exception):
    """Erreur avec un message clair à afficher à l'utilisateur."""


def proteger(donnees, nom, mime, doc_id):
    """
    Chiffre un document. Renvoie (contenu du fichier .lock, K2).
      1. K  = clé AES-256 aléatoire
      2. K1 = morceau aléatoire, K2 = K XOR K1   (partage de la clé en deux)
      3. document chiffré en AES-GCM avec K ; le tag protège aussi l'en-tête
    """
    K = os.urandom(32)                      # la vraie clé AES-256
    K1 = os.urandom(32)                     # morceau 1 : voyage avec le fichier
    K2 = xor_bytes(K, K1)                   # morceau 2 : reste sur le serveur
    nonce = os.urandom(12)                  # nouveau nonce à chaque document

    entete = json.dumps({
        "version": 2, "id": doc_id, "nom": nom, "mime": mime,
        "taille": len(donnees), "cree": time.strftime("%Y-%m-%d %H:%M"),
        "k1": K1.hex(),
    }).encode()

    debut = MAGIE + len(entete).to_bytes(4, "big") + entete
    # L'en-tête n'est pas chiffré, mais il est protégé par le tag (données associées)
    chiffre, tag = gcm_chiffrer(K, nonce, donnees, debut)
    return debut + nonce + chiffre + tag, K2


def lire_entete(contenu):
    """Lit l'en-tête d'un fichier .lock (sans rien déchiffrer)."""
    if not contenu.startswith(MAGIE) or len(contenu) < 11:
        raise ErreurBureauLock("Ce n'est pas un fichier BureauLock (.lock).")
    n = int.from_bytes(contenu[7:11], "big")
    try:
        entete = json.loads(contenu[11:11 + n])
    except ValueError:
        raise ErreurBureauLock("Fichier modifié : l'en-tête est illisible.")
    return entete, 11 + n


def ouvrir(contenu, K2):
    """
    Ouvre un fichier .lock avec le morceau K2 reçu du serveur.
      1. K = K1 XOR K2
      2. AES-GCM vérifie le tag AVANT de déchiffrer (fichier modifié -> refus)
    """
    entete, debut = lire_entete(contenu)
    if len(contenu) < debut + 12 + 16:
        raise ErreurBureauLock("Fichier modifié ou incomplet.")
    K1 = bytes.fromhex(entete["k1"])
    K = xor_bytes(K1, K2)                                   # on reconstitue la clé

    nonce = contenu[debut:debut + 12]
    chiffre, tag = contenu[debut + 12:-16], contenu[-16:]
    try:
        document = gcm_dechiffrer(K, nonce, chiffre, tag, contenu[:debut])
    except ValueError:
        raise ErreurBureauLock("Fichier modifié : le tag GCM ne correspond pas. Ouverture refusée.")
    return entete, document


def message_demande(nom, doc_id, compteur):
    """Le message signé par l'employé quand il demande K2 (le compteur empêche le rejeu)."""
    return f"OUVRIR|{nom}|{doc_id}|{compteur}".encode()


def tag_demande(cle, nom, doc_id, compteur):
    """
    Tag d'authentification d'une demande : GMAC = AES-GCM sans rien à chiffrer,
    le message de la demande passe en "données associées".
    Le nonce = le compteur : il change à chaque demande (jamais deux fois le même nonce).
    """
    nonce = int(compteur).to_bytes(12, "big")
    _, tag = gcm_chiffrer(cle, nonce, b"", message_demande(nom, doc_id, compteur))
    return tag


def verifier_demande(cle, nom, doc_id, compteur, tag):
    """Vérifie le tag GMAC d'une demande (comparaison sans indice de temps)."""
    attendu = tag_demande(cle, nom, doc_id, compteur)
    difference = 0
    for a, b in zip(attendu, tag):
        difference |= a ^ b
    return len(tag) == 16 and difference == 0
