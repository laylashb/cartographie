"""
S1 (destinataire) - Partie 1 : Communication Asymétrique RSA
------------------------------------------------------------------
Rôle de S1 :
  1. Génère une paire de clés RSA (publique / privée).
  2. Sauvegarde sa clé publique dans le dossier partagé (accessible par S2).
  3. Attend, puis lit le message chiffré déposé par S2 dans le dossier partagé.
  4. Déchiffre ce message avec sa clé privée et affiche le contenu original.

Bibliothèque : cryptography
Ce script doit être exécuté 2 fois, en alternance avec S2.py :
  1er run  : S1.py  -> génère les clés, publie la clé publique (S2 pas encore passé)
  2e run   : S2.py  -> chiffre le message avec la clé publique de S1
  3e run   : S1.py  -> lit et déchiffre le message chiffré par S2
"""

import os
import time
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

BASE = "."
DOSSIER_DESTINATAIRE = os.path.join(BASE, "dossier_destinataire")
SHARED = os.path.join(BASE, "shared")

os.makedirs(DOSSIER_DESTINATAIRE, exist_ok=True)
os.makedirs(SHARED, exist_ok=True)

chemin_cle_privee = os.path.join(DOSSIER_DESTINATAIRE, "S1_private_key.pem")
chemin_cle_publique_partagee = os.path.join(SHARED, "S1_public_key.pem")
chemin_message_chiffre = os.path.join(SHARED, "message_chiffre.enc")
chemin_message_recu = os.path.join(DOSSIER_DESTINATAIRE, "message_dechiffre.txt")

# --- Étape 1 & 2 : génération de la paire de clés et publication de la clé publique ---
if not os.path.exists(chemin_cle_privee):
    print("[S1] Génération de la paire de clés RSA...")
    cle_privee = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    with open(chemin_cle_privee, "wb") as f:
        f.write(cle_privee.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))

    with open(chemin_cle_publique_partagee, "wb") as f:
        f.write(cle_privee.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

    print(f"[S1] Clé privée sauvegardée localement dans {DOSSIER_DESTINATAIRE}")
    print(f"[S1] Clé publique publiée dans {SHARED} (accessible par S2)")
else:
    with open(chemin_cle_privee, "rb") as f:
        cle_privee = serialization.load_pem_private_key(f.read(), password=None)
    print("[S1] Clés déjà existantes, chargement de la clé privée locale.")

# Simulation du délai de synchronisation (attente que S2 dépose son message)
time.sleep(2)

# --- Étape 3 & 4 : lecture et déchiffrement du message envoyé par S2 ---
if os.path.exists(chemin_message_chiffre):
    with open(chemin_message_chiffre, "rb") as f:
        message_chiffre = f.read()

    message_clair = cle_privee.decrypt(
        message_chiffre,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    ).decode()

    with open(chemin_message_recu, "w", encoding="utf-8") as f:
        f.write(message_clair)

    print(f"[S1] Message chiffré trouvé dans {SHARED}, déchiffrement en cours...")
    print(f"[S1] Contenu original du message : \"{message_clair}\"")
else:
    print(f"[S1] Aucun message chiffré disponible pour le moment. "
          f"Réessayez après avoir exécuté S2.py")