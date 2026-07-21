"""
Exercice - Chiffrement Asymétrique (RSA)
------------------------------------------
Ce script illustre le principe de la cryptographie asymétrique :
  1. Génération d'une paire de clés (publique / privée)
  2. Chiffrement d'un message avec la clé publique
  3. Déchiffrement du message avec la clé privée
  4. Signature numérique avec la clé privée + vérification avec la clé publique

Bibliothèque utilisée : pycryptodome
Installation : pip install pycryptodome
"""

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256


# generer_cles : génère une paire de clés RSA (publique, privée)
def generer_cles(taille_bits=2048):
    cle = RSA.generate(taille_bits)
    cle_privee = cle
    cle_publique = cle.publickey()
    return cle_privee, cle_publique


# chiffrer_rsa : chiffre "message" avec la clé publique fournie
def chiffrer_rsa(message, cle_publique):
    cipher = PKCS1_OAEP.new(cle_publique)
    message_chiffre = cipher.encrypt(message.encode())
    return message_chiffre


# dechiffrer_rsa : déchiffre "message_chiffre" avec la clé privée fournie
def dechiffrer_rsa(message_chiffre, cle_privee):
    cipher = PKCS1_OAEP.new(cle_privee)
    message_clair = cipher.decrypt(message_chiffre)
    return message_clair.decode()


# signer_message : crée une signature numérique du message avec la clé privée
def signer_message(message, cle_privee):
    hash_message = SHA256.new(message.encode())
    signature = pkcs1_15.new(cle_privee).sign(hash_message)
    return signature


# verifier_signature : vérifie la signature d'un message avec la clé publique
def verifier_signature(message, signature, cle_publique):
    hash_message = SHA256.new(message.encode())
    try:
        pkcs1_15.new(cle_publique).verify(hash_message, signature)
        return True
    except (ValueError, TypeError):
        return False


if __name__ == "__main__":

    # 1. Génération des clés (simulation : Alice génère sa paire de clés)
    cle_privee_alice, cle_publique_alice = generer_cles()

    message = "Bonjour Bob, voici un message confidentiel."

    # 2. Bob chiffre le message avec la clé PUBLIQUE d'Alice
    message_chiffre = chiffrer_rsa(message, cle_publique_alice)
    print(f"Message chiffré (RSA) : {message_chiffre}\n")

    # 3. Alice déchiffre le message avec sa clé PRIVÉE
    message_dechiffre = dechiffrer_rsa(message_chiffre, cle_privee_alice)
    print(f"Message déchiffré : {message_dechiffre}\n")

    # 4. Alice signe le message avec sa clé PRIVÉE
    signature = signer_message(message, cle_privee_alice)
    print(f"Signature (hex) : {signature.hex()}\n")

    # 5. Bob vérifie la signature avec la clé PUBLIQUE d'Alice
    est_valide = verifier_signature(message, signature, cle_publique_alice)
    print(f"Signature valide : {est_valide}")

    # Test avec un message altéré pour montrer que la vérification échoue
    est_valide_altere = verifier_signature("Message modifié", signature, cle_publique_alice)
    print(f"Signature valide (message altéré) : {est_valide_altere}")