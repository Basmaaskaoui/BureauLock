# =====================================================================
# BureauLock — certificat.py   (à lancer UNE SEULE FOIS sur le Galaxy)
# =====================================================================
# Crée le certificat HTTPS du serveur :
#   cert.pem : le certificat (public)  -> il ira aussi sur l'iPhone
#   cle.pem  : la clé privée du serveur -> elle reste sur le Galaxy
#
# C'est un certificat AUTO-SIGNÉ : en entreprise, il serait signé par une
# autorité de certification. Ici, l'iPhone fait confiance à CE certificat
# précis parce qu'on le lui donne nous-mêmes (dans le kit employé).
#
# La bibliothèque "cryptography" sert UNIQUEMENT à fabriquer ce certificat.
# Tout le chiffrement des documents utilise notre propre code (aes.py).

import datetime
import ipaddress
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

cle = ec.generate_private_key(ec.SECP256R1())          # clé du serveur (courbe P-256)
nom = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "MA"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "BureauLock"),
    x509.NameAttribute(NameOID.COMMON_NAME, "serveur-bureaulock"),
])
maintenant = datetime.datetime.now(datetime.timezone.utc)

cert = (
    x509.CertificateBuilder()
    .subject_name(nom)
    .issuer_name(nom)                                    # auto-signé : émetteur = sujet
    .public_key(cle.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(maintenant - datetime.timedelta(days=1))
    .not_valid_after(maintenant + datetime.timedelta(days=365))
    .add_extension(x509.SubjectAlternativeName([
        x509.DNSName("serveur-bureaulock"),
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]), critical=False)
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .sign(cle, hashes.SHA256())
)

with open("cle.pem", "wb") as f:
    f.write(cle.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.TraditionalOpenSSL,
                              serialization.NoEncryption()))
with open("cert.pem", "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))

print("Certificat créé : cert.pem et cle.pem")
print("Tu peux maintenant lancer serveur.py")
