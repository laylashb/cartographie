import hashlib
import sys
import os

def calculer_hashes(data, est_fichier=False):
    """Calcule les hashes MD5, SHA-1, SHA-256, SHA-3-256"""

    if est_fichier:
        with open(data, 'rb') as f:
            contenu = f.read()
        source = f"Fichier: {data}"
    else:
        contenu = data.encode('utf-8')
        source = f"Phrase: {data}"

    print(f"\n[SOURCE] {source}")
    print(f"[CONTENU] {contenu[:50]}..." if len(contenu) > 50 else f"[CONTENU] {contenu.decode('utf-8', errors='ignore')}")
    print("="*80)

    # MD5
    hash_md5 = hashlib.md5(contenu).hexdigest()
    print(f"\nHachage MD5 (hex): {hash_md5}")
    print(f"  Longueur hex: {len(hash_md5)} caractères")
    print(f"  Longueur binaire: {len(hash_md5) * 4} bits")

    # SHA-1
    hash_sha1 = hashlib.sha1(contenu).hexdigest()
    print(f"\nHachage SHA-1 (hex): {hash_sha1}")
    print(f"  Longueur hex: {len(hash_sha1)} caractères")
    print(f"  Longueur binaire: {len(hash_sha1) * 4} bits")

    # SHA-256
    hash_sha256 = hashlib.sha256(contenu).hexdigest()
    print(f"\nHachage SHA-256 (hex): {hash_sha256}")
    print(f"  Longueur hex: {len(hash_sha256)} caractères")
    print(f"  Longueur binaire: {len(hash_sha256) * 4} bits")

    # SHA-3-256
    hash_sha3 = hashlib.sha3_256(contenu).hexdigest()
    print(f"\nHachage SHA-3-256 (hex): {hash_sha3}")
    print(f"  Longueur hex: {len(hash_sha3)} caractères")
    print(f"  Longueur binaire: {len(hash_sha3) * 4} bits")

    print("\n" + "="*80)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python hash_functions.py \"votre phrase\"")
        print("  python hash_functions.py fichier.txt")
        print("\nExemple:")
        print("  python hash_functions.py \"ceci est un message\"")
        print("  python hash_functions.py message.txt")
        sys.exit(1)

    argument = sys.argv[1]

    # Vérifie si c'est un fichier
    if os.path.isfile(argument):
        calculer_hashes(argument, est_fichier=True)
    else:
        calculer_hashes(argument, est_fichier=False)
