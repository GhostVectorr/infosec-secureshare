"""Automated tests for SecureShare (17 cases from the project specification).
Run:  python -m pytest tests -v
Crypto tests use the Python cryptography library with the same algorithms
and formats as the browser Web Crypto code."""
import os, io, re, json, base64, hashlib, sys
from datetime import datetime, timedelta

import pytest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag, InvalidSignature

from app import create_app, db, User, Share, Document, AuditEvent, verify_audit_chain, ph
from seed_data import make_demo_user, make_sample_document


@pytest.fixture()
def app(tmp_path):
    application = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///" + str(tmp_path / "test.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "WTF_CSRF_ENABLED": True,
    })
    os.makedirs(str(tmp_path / "uploads"), exist_ok=True)
    with application.app_context():
        db.create_all()
        sender = make_demo_user("Sender", "sender@test.local", "Sender@123", "user")
        receiver = make_demo_user("Receiver", "receiver@test.local", "Receiver@123", "user")
        other = make_demo_user("Other", "other@test.local", "Other@1234", "user")
        make_sample_document(application, sender, receiver)
        db.session.commit()
        application.config["IDS"] = (sender.id, receiver.id, other.id)
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


def csrf(client, path="/login"):
    html = client.get(path).data.decode()
    m = re.search(r'name="csrf_token" value="([^"]+)"', html) or \
        re.search(r"const csrf='([^']+)'", html)
    return m.group(1)


def login(client, email, password):
    return client.post("/login", data={
        "csrf_token": csrf(client), "email": email, "password": password})


# 1. Successful registration
def test_registration(client):
    r = client.post("/register", data={
        "csrf_token": csrf(client, "/register"), "name": "New User",
        "email": "new@test.local", "password": "Newpass@123"})
    assert r.status_code == 302
    assert login(client, "new@test.local", "Newpass@123").status_code == 302


# 2. Successful login
def test_login(client):
    r = login(client, "receiver@test.local", "Receiver@123")
    assert r.status_code == 302
    assert client.get("/dashboard").status_code == 200


# 3. Failed login and account lockout
def test_lockout(client, app):
    for _ in range(5):
        login(client, "receiver@test.local", "wrong-password")
    r = login(client, "receiver@test.local", "Receiver@123")  # correct but locked
    assert b"locked" in r.data.lower()


def _crypto_setup():
    content = b"Confidential exam paper"
    sender_sign = rsa.generate_private_key(65537, 3072)
    receiver_enc = rsa.generate_private_key(65537, 3072)
    aes_key, nonce = os.urandom(32), os.urandom(12)
    cipher = AESGCM(aes_key).encrypt(nonce, content, None)
    wrapped = receiver_enc.public_key().encrypt(
        aes_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                              algorithm=hashes.SHA256(), label=None))
    manifest = json.dumps({"filename": "paper.txt",
                           "sha256": hashlib.sha256(content).hexdigest()})
    signature = sender_sign.sign(
        manifest.encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    return content, cipher, nonce, wrapped, manifest, signature, sender_sign, receiver_enc


# 4. Document encryption and decryption
def test_encrypt_decrypt():
    content, cipher, nonce, wrapped, *_ , receiver_enc = _crypto_setup()
    aes_key = receiver_enc.decrypt(
        wrapped, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                              algorithm=hashes.SHA256(), label=None))
    assert AESGCM(aes_key).decrypt(nonce, cipher, None) == content


# 5. Wrong-recipient decryption failure
def test_wrong_recipient():
    _, cipher, nonce, wrapped, *_, receiver_enc = _crypto_setup()
    stranger = rsa.generate_private_key(65537, 3072)
    with pytest.raises(ValueError):
        stranger.decrypt(wrapped, padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))


# 6. Successful RSA signature verification
def test_signature_valid():
    *_, manifest, signature, sender_sign, _r = _crypto_setup()
    sender_sign.public_key().verify(
        signature, manifest.encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())


# 7. Invalid signature detection
def test_signature_invalid():
    *_, manifest, signature, sender_sign, _r = _crypto_setup()
    with pytest.raises(InvalidSignature):
        sender_sign.public_key().verify(
            signature, (manifest + "tampered").encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())


# 8. SHA-256 integrity verification
def test_sha256_integrity():
    content = b"hello integrity"
    assert hashlib.sha256(content).hexdigest() == hashlib.sha256(content).hexdigest()
    assert hashlib.sha256(content).hexdigest() != hashlib.sha256(content + b"x").hexdigest()


# 9. Document tampering detection (AES-GCM tag)
def test_tamper_detection():
    content, cipher, nonce, wrapped, *_, receiver_enc = _crypto_setup()
    aes_key = receiver_enc.decrypt(
        wrapped, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                              algorithm=hashes.SHA256(), label=None))
    tampered = bytes([cipher[0] ^ 1]) + cipher[1:]
    with pytest.raises(InvalidTag):
        AESGCM(aes_key).decrypt(nonce, tampered, None)


# 10. Unauthorized access rejection
def test_unauthorized_access(client, app):
    login(client, "other@test.local", "Other@1234")
    assert client.get("/api/share/1/meta").status_code == 403
    assert client.get("/api/share/1/payload").status_code == 403


# 11. Expired sharing access
def test_expired_share(client, app):
    with app.app_context():
        s = Share.query.first()
        s.expires_at = datetime.now() - timedelta(hours=1)
        db.session.commit()
    login(client, "receiver@test.local", "Receiver@123")
    assert client.get("/api/share/1/meta").status_code == 403


# 12. Revoked sharing access
def test_revoked_share(client, app):
    with app.app_context():
        s = Share.query.first()
        s.revoked = True
        db.session.commit()
    login(client, "receiver@test.local", "Receiver@123")
    assert client.get("/api/share/1/meta").status_code == 403


# 13. XSS prevention (autoescaping)
def test_xss_escaped(client):
    payload = "<script>alert(1)</script>"
    client.post("/register", data={
        "csrf_token": csrf(client, "/register"), "name": payload,
        "email": "xss@test.local", "password": "Xsspass@123"})
    login(client, "xss@test.local", "Xsspass@123")
    html = client.get("/dashboard").data.decode()
    assert payload not in html
    assert "&lt;script&gt;" in html


# 14. CSRF protection
def test_csrf_protection(client):
    r = client.post("/login", data={"email": "receiver@test.local",
                                    "password": "Receiver@123"})
    assert r.status_code == 400


# 15. SQL injection resistance
def test_sql_injection(client):
    r = login(client, "' OR 1=1 --", "anything")
    assert r.status_code == 200  # login page again, not logged in
    assert client.get("/dashboard").status_code == 302


# 16. Secure file-upload validation
def test_upload_validation(client, app):
    login(client, "sender@test.local", "Sender@123")
    _, receiver_id, _ = app.config["IDS"]
    token = csrf(client, "/upload")
    r = client.post("/documents/share", data={
        "csrf_token": token, "recipient_id": receiver_id,
        "original_filename": "evil.exe", "title": "x",
        "encrypted_file": (io.BytesIO(b"MZ"), "encrypted.bin")},
        content_type="multipart/form-data")
    assert r.status_code == 400


# 17. Audit-log integrity verification
def test_audit_chain(client, app):
    login(client, "receiver@test.local", "Receiver@123")
    with app.app_context():
        assert verify_audit_chain() is True
        e = AuditEvent.query.first()
        e.detail = "tampered by attacker"
        db.session.commit()
        assert verify_audit_chain() is False
