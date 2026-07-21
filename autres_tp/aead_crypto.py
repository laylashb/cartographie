from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
import os

# ===== AES-GCM (AEAD) =====
def chiffrer_aes_gcm(message, key):
    """Chiffre avec AES-GCM et retourne IV + chiffré + tag"""
    cipher = AES.new(key, AES.MODE_GCM)
    iv = cipher.nonce
    chiffre, tag = cipher.encrypt_and_digest(message)
    return iv, chiffre, tag


def dechiffrer_aes_gcm(iv, chiffre, tag, key):
    """Déchiffre et vérifie l'authenticité avec AES-GCM"""
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    try:
        message = cipher.decrypt_and_verify(chiffre, tag)
        return message, True
    except ValueError:
        return None, False


# ===== CHACHA20-POLY1305 (AEAD) =====
def chiffrer_chacha20(message, key):
    """Chiffre avec Chacha20-Poly1305 et retourne nonce + chiffré + tag"""
    from Crypto.Cipher import ChaCha20_Poly1305
    cipher = ChaCha20_Poly1305.new(key=key)
    nonce = cipher.nonce
    chiffre, tag = cipher.encrypt_and_digest(message)
    return nonce, chiffre, tag


def dechiffrer_chacha20(nonce, chiffre, tag, key):
    """Déchiffre et vérifie l'authenticité avec Chacha20-Poly1305"""
    from Crypto.Cipher import ChaCha20_Poly1305
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    try:
        message = cipher.decrypt_and_verify(chiffre, tag)
        return message, True
    except ValueError:
        return None, False


if __name__ == "__main__":
    # Message à chiffrer
    message = b"ceci est un msg secret"
    print(f"[MESSAGE ORIGINAL] {message.decode()}\n")

    # ===== AES-GCM =====
    print("="*60)
    print("AES-GCM (AEAD)")
    print("="*60)

    key_aes = get_random_bytes(32)  # 256-bit key
    iv_gcm, chiffre_gcm, tag_gcm = chiffrer_aes_gcm(message, key_aes)

    print(f"\n[KEY] (hex): {key_aes.hex()}")
    print(f"\n[IV] (hex): {iv_gcm.hex()}")
    print(f"\n[CHIFFRÉ] (hex): {chiffre_gcm.hex()}")
    print(f"\n[TAG AUTHENTIFICATION] (hex): {tag_gcm.hex()}")
    print(f"   └─ Prouve que personne n'a modifié le message\n")

    # Déchiffrer (correct)
    resultat, valide = dechiffrer_aes_gcm(iv_gcm, chiffre_gcm, tag_gcm, key_aes)
    print(f"[DÉCHIFFRÉ] {resultat.decode()}")
    print(f"[AUTHENTIQUE] {valide} ✓\n")

    # Essayer de modifier le texte chiffré
    chiffre_modifie = bytearray(chiffre_gcm)
    chiffre_modifie[0] ^= 0xFF  # Change le premier byte
    resultat_modifie, valide_modifie = dechiffrer_aes_gcm(iv_gcm, bytes(chiffre_modifie), tag_gcm, key_aes)
    print(f"[TEXTE MODIFIÉ] Modification détectée: {not valide_modifie} ✓")
    print(f"   └─ Le tag n'est plus valide → sécurité garantie!\n")

    # ===== CHACHA20-POLY1305 =====
    print("="*60)
    print("CHACHA20-POLY1305 (AEAD)")
    print("="*60)

    key_chacha = get_random_bytes(32)  # 256-bit key
    nonce_chacha, chiffre_chacha, tag_chacha = chiffrer_chacha20(message, key_chacha)

    print(f"\n[KEY] (hex): {key_chacha.hex()}")
    print(f"\n[NONCE] (hex): {nonce_chacha.hex()}")
    print(f"\n[CHIFFRÉ] (hex): {chiffre_chacha.hex()}")
    print(f"\n[TAG AUTHENTIFICATION] (hex): {tag_chacha.hex()}")
    print(f"   └─ Prouve que personne n'a modifié le message\n")

    # Déchiffrer (correct)
    resultat2, valide2 = dechiffrer_chacha20(nonce_chacha, chiffre_chacha, tag_chacha, key_chacha)
    print(f"[DÉCHIFFRÉ] {resultat2.decode()}")
    print(f"[AUTHENTIQUE] {valide2} ✓\n")

    # Essayer de modifier le texte chiffré
    chiffre_modifie2 = bytearray(chiffre_chacha)
    chiffre_modifie2[0] ^= 0xFF  # Change le premier byte
    resultat_modifie2, valide_modifie2 = dechiffrer_chacha20(nonce_chacha, bytes(chiffre_modifie2), tag_chacha, key_chacha)
    print(f"[TEXTE MODIFIÉ] Modification détectée: {not valide_modifie2} ✓")
    print(f"   └─ Le tag n'est plus valide → sécurité garantie!\n")

    # ===== COMPARAISON =====
    print("="*60)
    print("COMPARAISON")
    print("="*60)
    print(f"\nAES-GCM:")
    print(f"  - IV: {len(iv_gcm)} bytes")
    print(f"  - Texte chiffré: {len(chiffre_gcm)} bytes")
    print(f"  - Tag: {len(tag_gcm)} bytes")
    print(f"  - Total: {len(iv_gcm) + len(chiffre_gcm) + len(tag_gcm)} bytes")

    print(f"\nCHACHA20-POLY1305:")
    print(f"  - Nonce: {len(nonce_chacha)} bytes")
    print(f"  - Texte chiffré: {len(chiffre_chacha)} bytes")
    print(f"  - Tag: {len(tag_chacha)} bytes")
    print(f"  - Total: {len(nonce_chacha) + len(chiffre_chacha) + len(tag_chacha)} bytes")

    print("\n" + "="*60)
