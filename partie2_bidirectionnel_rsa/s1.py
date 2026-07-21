"""
S1 - Communication Bidirectionnelle (Partie 2)
--------------------------------------------------
Dans la Partie 1, S1 était uniquement destinataire.
Ici, S1 peut aussi ENVOYER un message chiffré à S2 en plus de recevoir.

Bibliothèque : cryptography
Ce script doit être exécuté PLUSIEURS FOIS (en alternance avec S2.py)
pour simuler une vraie synchronisation asynchrone via le dossier partagé.
"""

import os
import time
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

BASE = "."
DOSSIER_LOCAL = os.path.join(BASE, "dossier_destinataire")
SHARED = os.path.join(BASE, "shared")

NOM = "S1"
PAIR = "S2"

os.makedirs(DOSSIER_LOCAL, exist_ok=True)
os.makedirs(SHARED, exist_ok=True)

chemin_cle_privee = os.path.join(DOSSIER_LOCAL, f"{NOM}_private_key.pem")
chemin_cle_publique_partagee = os.path.join(SHARED, f"{NOM}_public_key.pem")

# --- 1. Génération de la paire de clés (une seule fois) ---
if not os.path.exists(chemin_cle_privee):
    print(f"[{NOM}] Génération de la paire de clés RSA...")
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

    print(f"[{NOM}] Clé privée sauvegardée localement, clé publique publiée dans {SHARED}")
else:
    with open(chemin_cle_privee, "rb") as f:
        cle_privee = serialization.load_pem_private_key(f.read(), password=None)
    print(f"[{NOM}] Clés déjà existantes, chargement de la clé privée locale.")

# Simulation du délai de synchronisation (attente que le dossier partagé se mette à jour)
time.sleep(2)

# --- 2. Envoi d'un message chiffré vers S2 (si sa clé publique est disponible) ---
chemin_cle_publique_pair = os.path.join(SHARED, f"{PAIR}_public_key.pem")
message_a_envoyer = f"Bonjour {PAIR}, ceci est un message chiffré envoyé par {NOM}."
chemin_message_sortant = os.path.join(SHARED, f"message_{NOM}_vers_{PAIR}.enc")

if os.path.exists(chemin_cle_publique_pair) and not os.path.exists(chemin_message_sortant):
    with open(chemin_cle_publique_pair, "rb") as f:
        cle_publique_pair = serialization.load_pem_public_key(f.read())

    message_chiffre = cle_publique_pair.encrypt(
        message_a_envoyer.encode(),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    with open(chemin_message_sortant, "wb") as f:
        f.write(message_chiffre)

    print(f"[{NOM}] Message chiffré envoyé vers {PAIR} : {chemin_message_sortant}")

elif not os.path.exists(chemin_cle_publique_pair):
    print(f"[{NOM}] Clé publique de {PAIR} pas encore disponible dans le dossier partagé. "
          f"Réessayez après avoir exécuté {PAIR}.py")
else:
    print(f"[{NOM}] Un message a déjà été envoyé vers {PAIR}.")

time.sleep(2)

# --- 3. Lecture et déchiffrement d'un message reçu de S2 (si disponible) ---
chemin_message_entrant = os.path.join(SHARED, f"message_{PAIR}_vers_{NOM}.enc")
chemin_message_recu_local = os.path.join(DOSSIER_LOCAL, f"message_recu_de_{PAIR}.txt")

if os.path.exists(chemin_message_entrant):
    with open(chemin_message_entrant, "rb") as f:
        message_chiffre_recu = f.read()

    message_clair = cle_privee.decrypt(
        message_chiffre_recu,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    ).decode()

    with open(chemin_message_recu_local, "w") as f:
        f.write(message_clair)

    print(f"[{NOM}] Message reçu de {PAIR} et déchiffré : \"{message_clair}\"")
else:
    print(f"[{NOM}] Aucun message de {PAIR} disponible pour le moment dans le dossier partagé.")