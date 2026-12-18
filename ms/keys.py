"""Key-encryption-key (KEK) providers for envelope encryption.

Envelope encryption: every batch gets a fresh AES-256 data key (DEK). Only the
DEK *wrapped* by the KEK is stored (in the manifest and in mig_batch). The KEK
itself never touches the data.

Two interchangeable providers, chosen with MS_KEY_PROVIDER:

  local  (default)  RSA-3072 private key in keys/, PEM encrypted with a
                    passphrase (MS_KEK_PASS or a prompt), RSA-OAEP-SHA256 wrap.
                    Used on the local VirtualBox VM.
  azure             RSA-3072 key in Azure Key Vault, RSA-OAEP-256 wrap/unwrap
                    done INSIDE the vault; the VM authenticates with its
                    managed identity. Used on the Azure VM.

Rotation: a new KEK version is created, the HMAC key and every stored DEK are
re-wrapped, and the old version can then be revoked. Data stays readable; an
old wrapped blob no longer unwraps once its KEK version is gone.

The Ed25519 manifest-signing key stays a local file in both deployments
(Azure Key Vault does not offer Ed25519 keys).
"""
import base64
import getpass
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from . import crypto

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def key_dir():
    d = Path(os.environ.get("MS_KEY_DIR", Path.home() / "migratesafe-keys"))
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def passphrase(confirm=False):
    pw = os.environ.get("MS_KEK_PASS")
    if pw:
        return pw
    pw = getpass.getpass("Key passphrase: ")
    if confirm and pw != getpass.getpass("Repeat passphrase: "):
        raise SystemExit("Passphrases do not match.")
    if len(pw) < 12:
        raise SystemExit("Use a passphrase of at least 12 characters.")
    return pw


# ---------------------------------------------------------------- local provider
class LocalKeyProvider:
    name = "local"

    def __init__(self, directory=None):
        self.dir = Path(directory) if directory else key_dir()
        self._priv_cache = {}

    def _state(self):
        p = self.dir / "kek_state.json"
        return json.loads(p.read_text()) if p.exists() else {"current": 0, "versions": []}

    def _save_state(self, st):
        (self.dir / "kek_state.json").write_text(json.dumps(st, indent=2))

    def _priv_path(self, v):
        return self.dir / f"kek_v{v}_private.pem"

    def _pub_path(self, v):
        return self.dir / f"kek_v{v}_public.pem"

    def create_version(self, pw):
        st = self._state()
        v = st["current"] + 1
        priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        self._priv_path(v).write_bytes(priv.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(pw.encode())))
        os.chmod(self._priv_path(v), 0o600)
        pub_pem = priv.public_key().public_bytes(serialization.Encoding.PEM,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo)
        self._pub_path(v).write_bytes(pub_pem)
        kid = f"local:kek:v{v}:{hashlib.sha256(pub_pem).hexdigest()[:12]}"
        st["versions"].append({"version": v, "kid": kid, "revoked": False})
        st["current"] = v
        self._save_state(st)
        return kid

    def current_kid(self):
        st = self._state()
        if not st["current"]:
            raise SystemExit("No key-encryption key yet. Run: python -m ms keys init")
        return next(x["kid"] for x in st["versions"] if x["version"] == st["current"])

    def _version_of(self, kid):
        return int(kid.split(":")[2][1:])

    def wrap(self, dek):
        v = self._state()["current"]
        pub = serialization.load_pem_public_key(self._pub_path(v).read_bytes())
        if pub.key_size != 3072:
            raise ValueError("KEK must be RSA-3072")
        return base64.b64encode(pub.encrypt(dek, OAEP)).decode(), self.current_kid()

    def unwrap(self, wrapped_b64, kid, pw=None):
        v = self._version_of(kid)
        known = {x["kid"] for x in self._state()["versions"]}
        if kid not in known:
            raise PermissionError(f"KEK {kid} is not one of this key folder's keys")
        path = self._priv_path(v)
        if not path.exists():
            raise PermissionError(f"KEK {kid} has been revoked - cannot unwrap")
        if v not in self._priv_cache:
            self._priv_cache[v] = serialization.load_pem_private_key(
                path.read_bytes(), password=(pw or passphrase()).encode())
        return self._priv_cache[v].decrypt(base64.b64decode(wrapped_b64), OAEP)

    def revoke(self, kid):
        v = self._version_of(kid)
        st = self._state()
        if v == st["current"]:
            raise SystemExit("Refusing to revoke the current KEK version; rotate first.")
        p = self._priv_path(v)
        if p.exists():
            p.write_bytes(os.urandom(p.stat().st_size))   # overwrite, then delete
            p.unlink()
        for x in st["versions"]:
            if x["version"] == v:
                x["revoked"] = True
        self._save_state(st)
        self._priv_cache.pop(v, None)


# ---------------------------------------------------------------- Azure provider
class AzureKeyVaultProvider:
    """Wrap/unwrap with an RSA key in Azure Key Vault (managed identity auth).

    Needs: pip install azure-identity azure-keyvault-keys
           MS_KEYVAULT_URL=https://<vault>.vault.azure.net  MS_KEYVAULT_KEY=migratesafe-kek
    The VM's managed identity needs the 'Key Vault Crypto User' role on the vault.
    """
    name = "azure"

    def __init__(self):
        from azure.identity import DefaultAzureCredential          # lazy: only on Azure
        from azure.keyvault.keys import KeyClient
        self._cred = DefaultAzureCredential()
        self._url = os.environ["MS_KEYVAULT_URL"]
        self._key_name = os.environ.get("MS_KEYVAULT_KEY", "migratesafe-kek")
        self._client = KeyClient(vault_url=self._url, credential=self._cred)

    def _crypto(self, kid):
        from azure.keyvault.keys.crypto import CryptographyClient
        return CryptographyClient(kid, credential=self._cred)

    def create_version(self, pw=None):
        key = self._client.create_rsa_key(self._key_name, size=3072,
                                          key_operations=["wrapKey", "unwrapKey"])
        return key.id

    def current_kid(self):
        return self._client.get_key(self._key_name).id

    def wrap(self, dek):
        from azure.keyvault.keys.crypto import KeyWrapAlgorithm
        kid = self.current_kid()
        res = self._crypto(kid).wrap_key(KeyWrapAlgorithm.rsa_oaep_256, dek)
        return base64.b64encode(res.encrypted_key).decode(), kid

    def unwrap(self, wrapped_b64, kid, pw=None):
        from azure.keyvault.keys.crypto import KeyWrapAlgorithm
        res = self._crypto(kid).unwrap_key(KeyWrapAlgorithm.rsa_oaep_256, base64.b64decode(wrapped_b64))
        return res.key

    def revoke(self, kid):
        version = kid.rstrip("/").split("/")[-1]
        self._client.update_key_properties(self._key_name, version, enabled=False)


def provider():
    kind = os.environ.get("MS_KEY_PROVIDER", "local")
    if kind == "azure":
        return AzureKeyVaultProvider()
    if kind == "local":
        return LocalKeyProvider()
    raise SystemExit(f"Unknown MS_KEY_PROVIDER={kind!r} (use local or azure)")


# ---------------------------------------------------------------- HMAC + signing keys
def init_keys(prov=None):
    """Create the KEK (first version), the HMAC pseudonym key and the signing key."""
    prov = prov or provider()
    d = key_dir()
    pw = passphrase(confirm=True)
    created = []
    if isinstance(prov, LocalKeyProvider):
        if prov._state()["current"]:
            kid = prov.current_kid()
        else:
            kid = prov.create_version(pw)
            created.append(f"KEK {kid}")
    else:
        # Azure: the key is created by an administrator (scripts/azure_setup.sh). The VM's
        # identity may only wrap/unwrap, so it never creates or deletes key versions.
        kid = prov.current_kid()
    hp = d / f"hmac_{prov.name}.wrapped.json"
    if not hp.exists():
        wrapped, wkid = prov.wrap(os.urandom(32))
        hp.write_text(json.dumps({"wrapped": wrapped, "kid": wkid}))
        os.chmod(hp, 0o600)
        created.append("HMAC pseudonym key (wrapped by the KEK)")
    if not (d / "sign_private.pem").exists():
        crypto.save_signing_key(crypto.generate_signing_key(), d / "sign_private.pem",
                                d / "sign_public.pem", pw)
        created.append("Ed25519 manifest-signing key")
    return kid, created


def load_hmac_key(prov=None, pw=None):
    prov = prov or provider()
    data = json.loads((key_dir() / f"hmac_{prov.name}.wrapped.json").read_text())
    return prov.unwrap(data["wrapped"], data["kid"], pw)


def rewrap_hmac(prov, pw=None):
    p = key_dir() / f"hmac_{prov.name}.wrapped.json"
    data = json.loads(p.read_text())
    key = prov.unwrap(data["wrapped"], data["kid"], pw)
    wrapped, kid = prov.wrap(key)
    p.write_text(json.dumps({"wrapped": wrapped, "kid": kid}))
    return data["kid"], kid


def signing_key(pw=None):
    return crypto.load_signing_key(key_dir() / "sign_private.pem", pw or passphrase())


def verify_key():
    return crypto.load_verify_key(key_dir() / "sign_public.pem")
