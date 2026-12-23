"""Demo seed data. Generates real RSA-3072 keys and one real encrypted
sample document, in exactly the same format the browser creates.
Demo passwords are documented in README. Never use these in real life."""
import os, json, base64, hashlib, uuid
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from app import db, ph, User, UserKey, Document, Share, fingerprint

VAULT_PASSPHRASE = "vault123"  # demo only


def _b64(b):
    return base64.b64encode(b).decode()


def encrypt_backup(enc_priv, sign_priv, passphrase=VAULT_PASSPHRASE):
    plain = json.dumps({
        "enc_private": _b64(enc_priv.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())),
        "sign_private": _b64(sign_priv.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())),
    }).encode()
    salt, iv = os.urandom(16), os.urandom(12)
    key = PBKDF2HMAC(hashes.SHA256(), 32, salt, 150_000).derive(passphrase.encode())
    data = AESGCM(key).encrypt(iv, plain, None)
    return json.dumps({"salt": _b64(salt), "iv": _b64(iv), "data": _b64(data)})


def make_demo_user(name, email, password, role):
    user = User(name=name, email=email, password_hash=ph.hash(password), role=role)
    db.session.add(user)
    db.session.flush()
    enc_priv = rsa.generate_private_key(65537, 3072)   # RSA-OAEP encryption
    sign_priv = rsa.generate_private_key(65537, 3072)  # RSA-PSS signing (separate!)
    enc_pub = _b64(enc_priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    sign_pub = _b64(sign_priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    db.session.add(UserKey(
        user_id=user.id, enc_public_key=enc_pub, sign_public_key=sign_pub,
        enc_fingerprint=fingerprint(enc_pub), sign_fingerprint=fingerprint(sign_pub),
        encrypted_private_backup=encrypt_backup(enc_priv, sign_priv)))
    user._enc_priv, user._sign_priv = enc_priv, sign_priv  # only for seeding sample
    return user


def make_sample_document(app, sender, receiver):
    content = (b"SecureShare sample document.\n"
               b"This file was encrypted with AES-256-GCM, its key was wrapped\n"
               b"with the receiver RSA public key, and the manifest was signed\n"
               b"with the sender RSA-PSS private key.\n")
    filename = "sample-document.txt"
    sha = hashlib.sha256(content).hexdigest()
    doc_id = str(uuid.uuid4())
    manifest = json.dumps({
        "document_id": doc_id, "sender_id": sender.id, "recipient_id": receiver.id,
        "filename": filename, "file_size": len(content),
        "created_at": datetime.now(timezone.utc).isoformat(), "sha256": sha,
    }, separators=(",", ":"))
    signature = sender._sign_priv.sign(
        manifest.encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256())
    aes_key, nonce = os.urandom(32), os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, content, None)
    wrapped = receiver._enc_priv.public_key().encrypt(
        aes_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                              algorithm=hashes.SHA256(), label=None))
    stored = uuid.uuid4().hex + ".enc"
    with open(os.path.join(app.config["UPLOAD_DIR"], stored), "wb") as fh:
        fh.write(ciphertext)
    doc = Document(id=doc_id, sender_id=sender.id, title="Sample Secure Document",
                   description="Demo document shared by Usman to Ali.",
                   original_filename=filename, file_size=len(content), sha256=sha,
                   manifest=manifest, signature=_b64(signature),
                   encrypted_path=stored, nonce=_b64(nonce))
    db.session.add(doc)
    db.session.flush()
    db.session.add(Share(document_id=doc.id, recipient_id=receiver.id,
                         wrapped_key=_b64(wrapped), allow_download=True,
                         expires_at=datetime.now() + timedelta(days=7)))
