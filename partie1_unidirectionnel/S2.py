"""
S2 (expéditeur) - Partie 1 : Communication Asymétrique RSA
------------------------------------------------------------------
Rôle de S2 :
  1. Lit la clé publique de S1 depuis le dossier partagé.
  2. Chiffre le contenu d'un fichier message avec cette clé publique.
  3. Sauvegarde le message chiffré dans le dossier partagé.

Bibliothèque : cryptography
À exécuter APRÈS le premier passage de S1.py (qui doit avoir publié sa clé publique).
"""

import os
import time
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization

BASE = "."
DOSSIER_EXPEDITEUR = os.path.join(BASE, "dossier_expediteur")
SHARED = os.path.join(BASE, "shared")

os.makedirs(DOSSIER_EXPEDITEUR, exist_ok=True)
os.makedirs(SHARED, exist_ok=True)

chemin_cle_publique_S1 = os.path.join(SHARED, "S1_public_key.pem")
chemin_message_source = os.path.join(DOSSIER_EXPEDITEUR, "message.txt")
chemin_message_chiffre = os.path.join(SHARED, "message_chiffre.enc")

# --- Étape 1 : lecture de la clé publique de S1 dans le dossier partagé ---
if not os.path.exists(chemin_cle_publique_S1):
    print(f"[S2] Clé publique de S1 introuvable dans {SHARED}. "
          f"Exécutez d'abord S1.py.")
else:
    with open(chemin_cle_publique_S1, "rb") as f:
        cle_publique_S1 = serialization.load_pem_public_key(f.read())
    print(f"[S2] Clé publique de S1 récupérée depuis {SHARED}")

    # Simulation du délai de synchronisation
    time.sleep(2)

    # --- Étape 2 : lecture du message en clair à envoyer ---
    if not os.path.exists(chemin_message_source):
        # Message par défaut si aucun fichier n'existe encore
        with open(chemin_message_source, "w") as f:
            f.write("Bonjour S1, ceci est un message confidentiel envoyé par S2.")

    with open(chemin_message_source, "r", encoding="utf-8") as f:
        message_clair = f.read()
    print(f"[S2] Message à chiffrer lu depuis {chemin_message_source} : \"{message_clair}\"")

    # --- Étape 2 (suite) : chiffrement du message avec la clé publique de S1 ---
    message_chiffre = cle_publique_S1.encrypt(
        message_clair.encode(),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # --- Étape 3 : sauvegarde du message chiffré dans le dossier partagé ---
    with open(chemin_message_chiffre, "wb") as f:
        f.write(message_chiffre)

    print(f"[S2] Message chiffré sauvegardé dans {chemin_message_chiffre}")