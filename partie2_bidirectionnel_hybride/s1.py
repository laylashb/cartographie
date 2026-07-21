"""
S1 - Communication Bidirectionnelle avec Chiffrement HYBRIDE (RSA + AES)
--------------------------------------------------------------------------
Principe (cf. section 7.2 du support) :
  1. Générer une paire de clés asymétriques (clé publique et clé privée).
  2. Générer une clé symétrique aléatoire (AES).
  3. Chiffrer les données avec la clé symétrique (AES).
  4. Chiffrer la clé symétrique avec la clé publique asymétrique (RSA).
  5. Transmettre le message chiffré ainsi que la clé symétrique chiffrée.
  6. Déchiffrer la clé symétrique en utilisant la clé privée asymétrique (RSA).
  7. Déchiffrer le message en utilisant la clé symétrique (AES).

Bibliothèque : cryptography
Ce script doit être exécuté PLUSIEURS FOIS en alternance avec S2.py
pour simuler la synchronisation asynchrone via le dossier partagé.
"""

import os
import json
import base64
import time
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import hashes, serialization, padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import secrets

BASE = "."
DOSSIER_LOCAL = os.path.join(BASE, "dossier_destinataire")
SHARED = os.path.join(BASE, "shared")

NOM = "S1"
PAIR = "S2"

os.makedirs(DOSSIER_LOCAL, exist_ok=True)
os.makedirs(SHARED, exist_ok=True)

chemin_cle_privee = os.path.join(DOSSIER_LOCAL, f"{NOM}_private_key.pem")
chemin_cle_publique_partagee = os.path.join(SHARED, f"{NOM}_public_key.pem")


# --- Étape 1 : génération de la paire de clés asymétriques (une seule fois) ---
if not os.path.exists(chemin_cle_privee):
    print(f"[{NOM}] Génération de la paire de clés RSA (asymétrique)...")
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

time.sleep(2)  # simulation du délai de synchronisation


# --- Étapes 2, 3, 4, 5 : chiffrement hybride et envoi vers le pair ---
chemin_cle_publique_pair = os.path.join(SHARED, f"{PAIR}_public_key.pem")
chemin_paquet_sortant = os.path.join(SHARED, f"paquet_{NOM}_vers_{PAIR}.json")
message_a_envoyer = f"Bonjour {PAIR}, ceci est un message chiffré en mode HYBRIDE par {NOM}."

if os.path.exists(chemin_cle_publique_pair) and not os.path.exists(chemin_paquet_sortant):
    with open(chemin_cle_publique_pair, "rb") as f:
        cle_publique_pair = serialization.load_pem_public_key(f.read())

    # Étape 2 : génération d'une clé symétrique AES aléatoire (256 bits) + IV
    cle_aes = secrets.token_bytes(32)
    iv = secrets.token_bytes(16)

    # Étape 3 : chiffrement des données avec AES (mode CBC + padding PKCS7)
    padder = sym_padding.PKCS7(algorithms.AES.block_size).padder()
    donnees_paddees = padder.update(message_a_envoyer.encode()) + padder.finalize()

    cipher_aes = Cipher(algorithms.AES(cle_aes), modes.CBC(iv), backend=default_backend())
    encryptor = cipher_aes.encryptor()
    donnees_chiffrees = encryptor.update(donnees_paddees) + encryptor.finalize()

    # Étape 4 : chiffrement de la clé AES avec la clé publique RSA du pair
    cle_aes_chiffree = cle_publique_pair.encrypt(
        cle_aes,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # Étape 5 : transmission du paquet (données chiffrées + clé AES chiffrée + IV)
    paquet = {
        "de": NOM,
        "pour": PAIR,
        "donnees_chiffrees": base64.b64encode(donnees_chiffrees).decode(),
        "cle_aes_chiffree": base64.b64encode(cle_aes_chiffree).decode(),
        "iv": base64.b64encode(iv).decode(),
    }
    with open(chemin_paquet_sortant, "w") as f:
        json.dump(paquet, f, indent=2)

    print(f"[{NOM}] Paquet hybride (AES + RSA) envoyé vers {PAIR} : {chemin_paquet_sortant}")

elif not os.path.exists(chemin_cle_publique_pair):
    print(f"[{NOM}] Clé publique de {PAIR} pas encore disponible. Réessayez après {PAIR}.py")
else:
    print(f"[{NOM}] Un paquet a déjà été envoyé vers {PAIR}.")

time.sleep(2)


# --- Étapes 6 & 7 : réception, déchiffrement de la clé AES puis des données ---
chemin_paquet_entrant = os.path.join(SHARED, f"paquet_{PAIR}_vers_{NOM}.json")
chemin_message_recu_local = os.path.join(DOSSIER_LOCAL, f"message_recu_de_{PAIR}.txt")

if os.path.exists(chemin_paquet_entrant):
    with open(chemin_paquet_entrant, "r") as f:
        paquet_recu = json.load(f)

    # Étape 6 : déchiffrement de la clé AES avec la clé privée RSA locale
    cle_aes_recue = cle_privee.decrypt(
        base64.b64decode(paquet_recu["cle_aes_chiffree"]),
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # Étape 7 : déchiffrement des données avec la clé AES retrouvée
    iv_recu = base64.b64decode(paquet_recu["iv"])
    donnees_chiffrees_recues = base64.b64decode(paquet_recu["donnees_chiffrees"])

    cipher_aes = Cipher(algorithms.AES(cle_aes_recue), modes.CBC(iv_recu), backend=default_backend())
    decryptor = cipher_aes.decryptor()
    donnees_paddees = decryptor.update(donnees_chiffrees_recues) + decryptor.finalize()

    unpadder = sym_padding.PKCS7(algorithms.AES.block_size).unpadder()
    message_clair = (unpadder.update(donnees_paddees) + unpadder.finalize()).decode()

    with open(chemin_message_recu_local, "w") as f:
        f.write(message_clair)

    print(f"[{NOM}] Paquet reçu de {PAIR}, clé AES déchiffrée (RSA) puis message déchiffré (AES) :")
    print(f"[{NOM}] Message : \"{message_clair}\"")
else:
    print(f"[{NOM}] Aucun paquet de {PAIR} disponible pour le moment.")