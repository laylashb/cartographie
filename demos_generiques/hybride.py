"""
Exercice - Chiffrement Hybride (RSA + AES)
----------------------------------------------
Principe (cf. section 7 du support) :
  - Un algorithme SYMÉTRIQUE (AES) chiffre les données (rapide).
  - Un algorithme ASYMÉTRIQUE (RSA) chiffre la clé symétrique (échange sécurisé).

Étapes :
  1. Générer une paire de clés asymétriques (publique / privée).
  2. Générer une clé symétrique aléatoire (clé AES).
  3. Chiffrer les données avec la clé symétrique (AES).
  4. Chiffrer la clé symétrique avec la clé publique asymétrique (RSA).
  5. Transmettre le message chiffré + la clé symétrique chiffrée.
  6. Déchiffrer la clé symétrique avec la clé privée asymétrique (RSA).
  7. Déchiffrer le message avec la clé symétrique (AES).

Bibliothèque utilisée : pycryptodome
Installation : pip install pycryptodome
"""

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


# generer_cles_rsa : génère une paire de clés RSA (publique, privée)
def generer_cles_rsa(taille_bits=2048):
    cle = RSA.generate(taille_bits)
    return cle, cle.publickey()


# chiffrement_hybride : chiffre "message" en combinant AES (données) et RSA (clé AES)
def chiffrement_hybride(message, cle_publique_rsa):

    # Étape 2 : génération d'une clé symétrique AES aléatoire (256 bits = 32 octets)
    cle_aes = get_random_bytes(32)

    # Étape 3 : chiffrement des données avec AES (mode CBC)
    cipher_aes = AES.new(cle_aes, AES.MODE_CBC)
    donnees_chiffrees = cipher_aes.encrypt(pad(message.encode(), AES.block_size))
    iv = cipher_aes.iv

    # Étape 4 : chiffrement de la clé AES avec la clé publique RSA
    cipher_rsa = PKCS1_OAEP.new(cle_publique_rsa)
    cle_aes_chiffree = cipher_rsa.encrypt(cle_aes)

    # Étape 5 : on retourne tout ce qui doit être transmis au destinataire
    return {
        "donnees_chiffrees": donnees_chiffrees,
        "cle_aes_chiffree": cle_aes_chiffree,
        "iv": iv,
    }


# dechiffrement_hybride : déchiffre les données à partir du paquet reçu et de la clé privée RSA
def dechiffrement_hybride(paquet, cle_privee_rsa):

    # Étape 6 : déchiffrement de la clé AES avec la clé privée RSA
    cipher_rsa = PKCS1_OAEP.new(cle_privee_rsa)
    cle_aes = cipher_rsa.decrypt(paquet["cle_aes_chiffree"])

    # Étape 7 : déchiffrement des données avec la clé AES retrouvée
    cipher_aes = AES.new(cle_aes, AES.MODE_CBC, iv=paquet["iv"])
    donnees_claires = unpad(cipher_aes.decrypt(paquet["donnees_chiffrees"]), AES.block_size)

    return donnees_claires.decode()


if __name__ == "__main__":

    # Étape 1 : Bob génère sa paire de clés RSA
    cle_privee_bob, cle_publique_bob = generer_cles_rsa()

    message = "Ceci est un message confidentiel chiffré en mode hybride (AES + RSA)."

    # Alice chiffre le message pour Bob avec sa clé publique
    paquet_transmis = chiffrement_hybride(message, cle_publique_bob)

    print(f"Clé AES chiffrée (RSA)  : {paquet_transmis['cle_aes_chiffree'][:32]}...\n")
    print(f"IV                       : {paquet_transmis['iv'].hex()}\n")
    print(f"Données chiffrées (AES) : {paquet_transmis['donnees_chiffrees']}\n")

    # Bob déchiffre le paquet reçu avec sa clé privée
    message_dechiffre = dechiffrement_hybride(paquet_transmis, cle_privee_bob)
    print(f"Message déchiffré : {message_dechiffre}")
