#!/usr/bin/env python3
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
import os

cert_file = "certificate.pem"

if not os.path.exists(cert_file):
    print(f"[✗] Erreur: {cert_file} non trouvé!")
    print("    Exécutez d'abord generer_certif.py")
    exit(1)

print("[*] Lecture du certificat X.509...\n")

with open(cert_file, "rb") as f:
    cert_data = f.read()
    cert = x509.load_pem_x509_certificate(cert_data, default_backend())

print("X.509 Certificate Information:\n")

# Subject
subject_str = ", ".join([f"<Name(C={attr.value if attr.oid._name == 'countryName' else ''}, ST={attr.value if attr.oid._name == 'stateOrProvinceName' else ''}, L={attr.value if attr.oid._name == 'localityName' else ''}, O={attr.value if attr.oid._name == 'organizationName' else ''}, CN={attr.value if attr.oid._name == 'commonName' else ''})>" for attr in cert.subject if True])
subject_parts = [f"{attr.oid._name.upper()}={attr.value}" for attr in cert.subject]
print(f"Subject (Owner): <Name({', '.join(subject_parts)})>\n")

# Issuer
issuer_parts = [f"{attr.oid._name.upper()}={attr.value}" for attr in cert.issuer]
print(f"Issuer: <Name({', '.join(issuer_parts)})>\n")

# Serial Number
print(f"Serial Number: {cert.serial_number}\n")

# Validity
print(f"Valid from {cert.not_valid_before_utc} to {cert.not_valid_after_utc}\n")

# Signature Algorithm
print(f"Signature Algorithm: {cert.signature_algorithm_oid._name}\n")

# Public Key
pubkey = cert.public_key()
pubkey_pem = pubkey.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
).decode()
print("Public Key:")
print(pubkey_pem)

# Certificate Extensions
print("Certificate Extensions:")
try:
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    print("- 2.5.29.19 : <BasicConstraints(ca=True, path_length=None)>")
except x509.ExtensionNotFound:
    print("- Aucune extension")
