"""Field encryption, pseudonyms and signatures.

- AES-256-GCM per field, a fresh 96-bit nonce per value, and Associated Data
  (AAD) = table|person_id|start_date|column. A ciphertext copied to another
  record or column fails authentication instead of decrypting silently.
- HMAC-SHA256 pseudonyms: keyed, so they cannot be reversed or rebuilt by
  hashing every possible employee number (unlike a plain hash).
- Ed25519 signatures for the batch manifest.
"""
import base64
import hashlib
import hmac
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CT_PREFIX = "v1."


def new_data_key():
    return AESGCM.generate_key(bit_length=256)


def field_aad(table, person_id, start_date, column):
    return f"{table}|{person_id}|{start_date}|{column}".encode("utf-8")


def encrypt_field(dek, plaintext, aad):
    if plaintext is None or plaintext == "":
        return None
    nonce = os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, str(plaintext).encode("utf-8"), aad)
    return CT_PREFIX + base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_field(dek, token, aad):
    """Raises cryptography.exceptions.InvalidTag if the value or its AAD changed."""
    if token is None or token == "":
        return None
    if not token.startswith(CT_PREFIX):
        raise ValueError("not a MigrateSafe ciphertext")
    raw = base64.urlsafe_b64decode(token[len(CT_PREFIX):].encode("ascii"))
    return AESGCM(dek).decrypt(raw[:12], raw[12:], aad).decode("utf-8")


def pseudonym(hmac_key, pernr, prefix="P"):
    """Deterministic keyed pseudonym: same PERNR + same key -> same pseudonym."""
    digest = hmac.new(hmac_key, str(pernr).encode("utf-8"), hashlib.sha256).hexdigest()
    return prefix + digest[:20]


# ---------------------------------------------------------------- signatures
def generate_signing_key():
    return Ed25519PrivateKey.generate()


def save_signing_key(priv, path_private, path_public, passphrase):
    enc = serialization.BestAvailableEncryption(passphrase.encode()) if passphrase \
        else serialization.NoEncryption()
    with open(path_private, "wb") as f:
        f.write(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc))
    os.chmod(path_private, 0o600)
    with open(path_public, "wb") as f:
        f.write(priv.public_key().public_bytes(serialization.Encoding.PEM,
                                               serialization.PublicFormat.SubjectPublicKeyInfo))


def load_signing_key(path_private, passphrase):
    with open(path_private, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=passphrase.encode() if passphrase else None)


def load_verify_key(path_public):
    with open(path_public, "rb") as f:
        key = serialization.load_pem_public_key(f.read())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("manifest verification key must be Ed25519")
    return key


def public_key_fingerprint(pub):
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]


def sign(priv, data):
    return base64.b64encode(priv.sign(data)).decode("ascii")


def verify(pub, data, signature_b64):
    try:
        pub.verify(base64.b64decode(signature_b64), data)
        return True
    except (InvalidSignature, ValueError):
        return False
