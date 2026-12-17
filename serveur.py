# =====================================================================
# BureauLock — serveur.py   (tourne sur le Galaxy = le serveur de l'entreprise)
# =====================================================================
# Le serveur :
#   - garde le morceau K2 de chaque document protégé
#   - ne donne K2 que si : réseau du bureau + heure de travail + droit + tag GMAC (AES-GCM)
#   - envoie K2 chiffré avec la clé publique RSA de l'employé
#   - tout passe par HTTPS / TLS 1.3
#   - garde un journal de toutes les demandes
#
# Page d'administration (sur le Galaxy uniquement) : https://127.0.0.1:5000/admin

import os
import re
import io
import json
import time
import ssl
import zipfile
from flask import Flask, request, jsonify, render_template_string, redirect, send_file, abort

from aes import rsa_chiffrer
from bureaulock import proteger, lire_entete, verifier_demande, ErreurBureauLock

DOSSIER = os.path.dirname(os.path.abspath(__file__))
os.chdir(DOSSIER)
DONNEES = os.path.join(DOSSIER, "donnees")
DOCS = os.path.join(DONNEES, "docs")
ETAT = os.path.join(DONNEES, "etat.json")
os.makedirs(DOCS, exist_ok=True)

TAILLE_MAX = 500 * 1024          # notre AES est en Python pur : on limite à 500 Ko
app = Flask(__name__)


# ---------------------------------------------------------------------
# Sauvegarde de l'état (employés, documents, horaires, journal)
# ---------------------------------------------------------------------
def charger():
    if os.path.exists(ETAT):
        with open(ETAT, encoding="utf-8") as f:
            return json.load(f)
    return {"heure_debut": 8, "heure_fin": 18, "employes": {}, "documents": {}, "journal": []}


def sauver(etat):
    with open(ETAT, "w", encoding="utf-8") as f:
        json.dump(etat, f, ensure_ascii=False, indent=1)


def noter(etat, nom, doc, resultat, raison=""):
    etat["journal"].insert(0, {"date": time.strftime("%d/%m %H:%M:%S"), "nom": nom,
                               "doc": doc, "resultat": resultat, "raison": raison})
    del etat["journal"][200:]


def depuis_le_galaxy():
    return request.remote_addr in ("127.0.0.1", "::1")


def sur_reseau_du_bureau():
    """Le client doit être sur le même réseau que l'adresse du serveur qu'il a utilisée."""
    serveur = request.host.rsplit(":", 1)[0]
    client = request.remote_addr or ""
    return serveur.count(".") == 3 and client.rsplit(".", 1)[0] == serveur.rsplit(".", 1)[0]


# ---------------------------------------------------------------------
# Pages pour l'employé (depuis l'iPhone)
# ---------------------------------------------------------------------
PAGE_ACCUEIL = """<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>BureauLock</title>
<style>body{font-family:sans-serif;max-width:560px;margin:auto;padding:16px;background:#f5f6f8}
.carte{background:#fff;border-radius:12px;padding:16px;margin:12px 0}a.bouton{display:block;background:#1f4fd1;
color:#fff;text-align:center;padding:14px;border-radius:10px;text-decoration:none;font-weight:bold}</style>
<h1>🔐 BureauLock</h1>
<div class="carte"><b>Vous êtes connecté au serveur du bureau</b> (HTTPS / TLS).<br><br>
<a class="bouton" href="/kit.zip">Télécharger le kit employé</a>
<p>Le kit contient aes.py, bureaulock.py, employe.py, cert.pem et l'adresse du serveur.
Ouvrez-le ensuite avec a-Shell : <code>python3 employe.py</code></p></div>
{% if local %}<div class="carte"><a class="bouton" href="/admin">Administration</a></div>{% endif %}
</html>"""


@app.route("/")
def accueil():
    return render_template_string(PAGE_ACCUEIL, local=depuis_le_galaxy())


@app.route("/kit.zip")
def kit():
    """Le kit employé, avec l'adresse exacte que l'iPhone a utilisée pour joindre le serveur."""
    memoire = io.BytesIO()
    with zipfile.ZipFile(memoire, "w") as z:
        for f in ("aes.py", "bureaulock.py", "employe.py", "cert.pem"):
            z.write(f, "BureauLock/" + f)
        z.writestr("BureauLock/serveur.txt", "https://" + request.host)
    memoire.seek(0)
    return send_file(memoire, mimetype="application/zip", as_attachment=True,
                     download_name="BureauLock_kit.zip")


@app.route("/api/documents")
def api_documents():
    etat = charger()
    liste = []
    for doc_id, d in etat["documents"].items():
        liste.append({"fichier": doc_id + ".lock", "nom": d["nom"]})
        if d.get("copie_modifiee"):
            liste.append({"fichier": doc_id + "_modifie.lock", "nom": "COPIE MODIFIÉE de " + d["nom"]})
    return jsonify(liste)


@app.route("/telecharger/<fichier>")
def telecharger(fichier):
    if not re.fullmatch(r"[0-9a-f]{8}(_modifie)?\.lock", fichier):
        abort(404)
    chemin = os.path.join(DOCS, fichier)
    if not os.path.exists(chemin):
        abort(404)
    return send_file(chemin, mimetype="application/octet-stream", as_attachment=True, download_name=fichier)


@app.route("/api/inscription", methods=["POST"])
def api_inscription():
    """L'employé envoie sa clé PUBLIQUE RSA. Le serveur lui renvoie sa clé secrète (GMAC), chiffrée en RSA."""
    donnees = request.get_json(silent=True) or {}
    nom = str(donnees.get("nom", "")).strip()[:40]
    try:
        n, e = int(donnees["n"]), int(donnees["e"])
    except (KeyError, ValueError, TypeError):
        return jsonify(ok=False, raison="Demande invalide."), 400
    if not nom:
        return jsonify(ok=False, raison="Nom vide."), 400

    etat = charger()
    cle_demande = os.urandom(16)                                  # clé GMAC propre à cet employé
    ancien = etat["employes"].get(nom, {})
    etat["employes"][nom] = {"n": str(n), "e": e, "cle_demande": cle_demande.hex(), "compteur": 0,
                             "statut": "en attente", "droits": ancien.get("droits", [])}
    noter(etat, nom, "-", "inscription", "en attente d'acceptation")
    sauver(etat)
    return jsonify(ok=True, cle_demande_chiffree=str(rsa_chiffrer(cle_demande, (n, e))))


@app.route("/api/ouvrir", methods=["POST"])
def api_ouvrir():
    """Demande du morceau K2. Toutes les conditions doivent être vraies."""
    donnees = request.get_json(silent=True) or {}
    nom = str(donnees.get("nom", ""))
    doc_id = str(donnees.get("doc", ""))
    etat = charger()

    def refus(raison):
        noter(etat, nom, doc_id, "REFUSÉ", raison)
        sauver(etat)
        return jsonify(ok=False, raison=raison), 403

    # 1. Réseau du bureau
    if not sur_reseau_du_bureau():
        return refus("Vous n'êtes pas sur le réseau du bureau.")

    # 2. Employé connu + demande authentique (tag GMAC) + pas de rejeu (compteur)
    emp = etat["employes"].get(nom)
    if emp is None:
        return refus("Employé inconnu.")
    try:
        compteur = int(donnees["compteur"])
        tag = bytes.fromhex(donnees["tag"])
    except (KeyError, ValueError, TypeError):
        return refus("Demande invalide.")
    if not verifier_demande(bytes.fromhex(emp["cle_demande"]), nom, doc_id, compteur, tag):
        return refus("Demande non authentique : tag GMAC faux.")
    if compteur <= emp["compteur"]:
        return refus("Demande rejouée : ce compteur a déjà été utilisé.")
    emp["compteur"] = compteur

    # 3. Statut de l'employé
    if emp["statut"] == "en attente":
        return refus("Inscription pas encore acceptée par l'administrateur.")
    if emp["statut"] != "actif":
        return refus("Accès révoqué.")

    # 4. Heures de travail (horloge du SERVEUR)
    heure = time.localtime().tm_hour
    if not (etat["heure_debut"] <= heure < etat["heure_fin"]):
        return refus(f"En dehors des heures de travail ({etat['heure_debut']}h - {etat['heure_fin']}h).")

    # 5. Droit sur ce document
    doc = etat["documents"].get(doc_id)
    if doc is None:
        return refus("Document inconnu ou supprimé.")
    if doc_id not in emp["droits"]:
        return refus("Vous n'avez pas le droit d'ouvrir ce document.")

    # Tout est bon : K2 chiffré avec la clé publique RSA de l'employé
    k2_chiffre = rsa_chiffrer(bytes.fromhex(doc["k2"]), (int(emp["n"]), emp["e"]))
    noter(etat, nom, doc["nom"], "AUTORISÉ")
    sauver(etat)
    return jsonify(ok=True, k2=str(k2_chiffre))


# ---------------------------------------------------------------------
# Administration (seulement depuis le Galaxy lui-même)
# ---------------------------------------------------------------------
PAGE_ADMIN = """<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>BureauLock admin</title>
<style>body{font-family:sans-serif;max-width:640px;margin:auto;padding:12px;background:#f5f6f8;font-size:15px}
.carte{background:#fff;border-radius:12px;padding:14px;margin:12px 0}h2{font-size:17px;margin:0 0 10px}
button{padding:8px 12px;border-radius:8px;border:0;background:#1f4fd1;color:#fff;margin:2px}
button.rouge{background:#c62828}button.gris{background:#666}input[type=number]{width:60px}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{border-bottom:1px solid #eee;padding:5px;text-align:left}
.ok{color:#2e7d32;font-weight:bold}.non{color:#c62828;font-weight:bold}.msg{background:#e8f0fe;padding:10px;border-radius:8px}</style>
<h1>🔐 BureauLock — administration</h1>
{% if msg %}<p class="msg">{{ msg }}</p>{% endif %}

<div class="carte"><h2>Heures de travail</h2>
<form method="post" action="/admin/horaires">De <input type="number" name="debut" min="0" max="24" value="{{ e.heure_debut }}">h
à <input type="number" name="fin" min="0" max="24" value="{{ e.heure_fin }}">h <button>Enregistrer</button></form>
<p>Heure du serveur : <b>{{ heure }}</b> → {% if ouvert %}<span class="ok">heures de travail</span>{% else %}<span class="non">hors horaires</span>{% endif %}</p></div>

<div class="carte"><h2>Protéger un document</h2>
<form method="post" action="/admin/proteger" enctype="multipart/form-data">
<input type="file" name="fichier" required> <button>Chiffrer</button></form>
<p style="font-size:13px;color:#666">PDF, image ou texte, 500 Ko maximum (notre AES est en Python pur).</p></div>

<div class="carte"><h2>Employés</h2>
{% for nom, emp in e.employes.items() %}
<p><b>{{ nom }}</b> — {% if emp.statut == 'actif' %}<span class="ok">actif</span>{% else %}<span class="non">{{ emp.statut }}</span>{% endif %}</p>
<form method="post" action="/admin/employe" style="display:inline"><input type="hidden" name="nom" value="{{ nom }}">
{% if emp.statut != 'actif' %}<button name="action" value="accepter">Accepter</button>{% endif %}
{% if emp.statut == 'actif' %}<button class="rouge" name="action" value="revoquer">Révoquer</button>{% endif %}</form>
<form method="post" action="/admin/droits"><input type="hidden" name="nom" value="{{ nom }}">
{% for doc_id, d in e.documents.items() %}<label><input type="checkbox" name="doc" value="{{ doc_id }}" {% if doc_id in emp.droits %}checked{% endif %}> {{ d.nom }}</label><br>{% endfor %}
{% if e.documents %}<button class="gris">Enregistrer les droits</button>{% endif %}</form><hr>
{% else %}<p>Aucun employé. Sur l'iPhone : python3 employe.py → S'inscrire.</p>{% endfor %}</div>

<div class="carte"><h2>Documents protégés</h2>
{% for doc_id, d in e.documents.items() %}
<p><b>{{ d.nom }}</b> ({{ d.taille }} octets, {{ d.cree }})<br>
<form method="post" action="/admin/document" style="display:inline"><input type="hidden" name="doc" value="{{ doc_id }}">
<button class="gris" name="action" value="modifier">Créer une copie modifiée (démo)</button>
<button class="rouge" name="action" value="supprimer">Supprimer</button></form></p>
{% else %}<p>Aucun document.</p>{% endfor %}</div>

<div class="carte"><h2>Journal</h2><table><tr><th>Date</th><th>Employé</th><th>Document</th><th>Résultat</th></tr>
{% for j in e.journal %}<tr><td>{{ j.date }}</td><td>{{ j.nom }}</td><td>{{ j.doc }}</td>
<td>{% if j.resultat == 'AUTORISÉ' %}<span class="ok">{{ j.resultat }}</span>{% elif j.resultat == 'REFUSÉ' %}<span class="non">{{ j.resultat }}</span>{% else %}{{ j.resultat }}{% endif %}
{% if j.raison %}<br><small>{{ j.raison }}</small>{% endif %}</td></tr>{% endfor %}</table></div>
</html>"""


@app.before_request
def proteger_admin():
    if request.path.startswith("/admin") and not depuis_le_galaxy():
        abort(403)


@app.route("/admin")
def admin():
    etat = charger()
    h = time.localtime().tm_hour
    return render_template_string(PAGE_ADMIN, e=etat, msg=request.args.get("msg", ""),
                                  heure=time.strftime("%H:%M"),
                                  ouvert=etat["heure_debut"] <= h < etat["heure_fin"])


def retour(msg):
    return redirect("/admin?msg=" + msg)


@app.route("/admin/horaires", methods=["POST"])
def admin_horaires():
    etat = charger()
    etat["heure_debut"] = max(0, min(24, int(request.form.get("debut", 8))))
    etat["heure_fin"] = max(0, min(24, int(request.form.get("fin", 18))))
    sauver(etat)
    return retour("Heures de travail enregistrées.")


@app.route("/admin/proteger", methods=["POST"])
def admin_proteger():
    f = request.files.get("fichier")
    if not f or not f.filename:
        return retour("Aucun fichier choisi.")
    donnees = f.read()
    if len(donnees) > TAILLE_MAX:
        return retour(f"Fichier trop gros ({len(donnees) // 1024} Ko). Maximum : 500 Ko.")
    doc_id = os.urandom(4).hex()
    debut = time.time()
    contenu, k2 = proteger(donnees, os.path.basename(f.filename), f.mimetype or "application/octet-stream", doc_id)
    with open(os.path.join(DOCS, doc_id + ".lock"), "wb") as sortie:
        sortie.write(contenu)
    etat = charger()
    etat["documents"][doc_id] = {"nom": os.path.basename(f.filename), "taille": len(donnees),
                                 "k2": k2.hex(), "cree": time.strftime("%d/%m %H:%M")}
    sauver(etat)
    return retour(f"Document chiffré en {time.time() - debut:.1f} s. Donnez maintenant le droit à un employé.")


@app.route("/admin/employe", methods=["POST"])
def admin_employe():
    etat = charger()
    emp = etat["employes"].get(request.form.get("nom", ""))
    if emp:
        emp["statut"] = "actif" if request.form.get("action") == "accepter" else "révoqué"
        noter(etat, request.form["nom"], "-", "admin", "statut : " + emp["statut"])
        sauver(etat)
    return retour("Employé mis à jour.")


@app.route("/admin/droits", methods=["POST"])
def admin_droits():
    etat = charger()
    emp = etat["employes"].get(request.form.get("nom", ""))
    if emp:
        emp["droits"] = [d for d in request.form.getlist("doc") if d in etat["documents"]]
        sauver(etat)
    return retour("Droits enregistrés.")


@app.route("/admin/document", methods=["POST"])
def admin_document():
    etat = charger()
    doc_id = request.form.get("doc", "")
    if doc_id not in etat["documents"]:
        return retour("Document inconnu.")
    chemin = os.path.join(DOCS, doc_id + ".lock")
    if request.form.get("action") == "modifier":
        with open(chemin, "rb") as f:
            contenu = bytearray(f.read())
        _, debut = lire_entete(bytes(contenu))
        contenu[debut + 12 + 3] ^= 0x01                 # on change UN bit du document chiffré
        with open(os.path.join(DOCS, doc_id + "_modifie.lock"), "wb") as f:
            f.write(contenu)
        etat["documents"][doc_id]["copie_modifiee"] = True
        sauver(etat)
        return retour("Copie modifiée créée (un seul bit changé). L'employé peut la télécharger.")
    for nom_fichier in (doc_id + ".lock", doc_id + "_modifie.lock"):
        if os.path.exists(os.path.join(DOCS, nom_fichier)):
            os.remove(os.path.join(DOCS, nom_fichier))
    del etat["documents"][doc_id]
    for emp in etat["employes"].values():
        if doc_id in emp["droits"]:
            emp["droits"].remove(doc_id)
    sauver(etat)
    return retour("Document supprimé : sa clé K2 est détruite, toutes les copies sont illisibles.")


# ---------------------------------------------------------------------
# Lancement en HTTPS avec TLS 1.3 minimum
# ---------------------------------------------------------------------
if __name__ == "__main__":
    if not (os.path.exists("cert.pem") and os.path.exists("cle.pem")):
        print("Lance d'abord certificat.py pour créer le certificat HTTPS.")
        raise SystemExit
    contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexte.minimum_version = ssl.TLSVersion.TLSv1_3          # TLS 1.3 obligatoire
    contexte.load_cert_chain("cert.pem", "cle.pem")
    print("=" * 56)
    print(" Serveur BureauLock démarré (HTTPS / TLS 1.3)")
    print(" Administration (sur ce téléphone) : https://127.0.0.1:5000/admin")
    print(" iPhone : https://<adresse du Galaxy>:5000")
    print("   (l'adresse = 'Routeur' dans Réglages > Wi-Fi > BUREAU > (i))")
    print("=" * 56)
    app.run(host="0.0.0.0", port=5000, ssl_context=contexte, debug=False)
