# SecureShare - Secure Document Sharing System

**Usman Akbar (24MDBCS675), BS Computer Science (Data Science), 5th Semester,
UET Mardan - Information Security Semester Project (Sir Taseer Ullah)**

SecureShare lets users upload, encrypt, share, receive, decrypt and verify
confidential documents. All document cryptography happens **in the browser**
(Web Crypto API), so the server never sees the plain document, the AES key,
or a plain private key.

## How it works (one paragraph for viva)
The sender's browser hashes the file with SHA-256, encrypts it with a random
AES-256-GCM key, wraps that AES key with the receiver's RSA-OAEP public key,
and signs a manifest (file name, size, hash, sender, receiver, time) with the
sender's RSA-PSS private key. Only the encrypted file, wrapped key and
signature go to the server. The receiver unlocks their private key with a
vault passphrase, unwraps the AES key, decrypts, and the app verifies the
signature and compares the SHA-256 hash. Any tampering makes verification fail.

External link sharing: if the receiver has NO account, choose "External link
for email / WhatsApp" on the upload page and set a share password. The
browser derives the AES-256 key from that password (PBKDF2, 150,000
iterations, random salt), encrypts and signs the file as usual, and the app
gives an unguessable link (/s/<token>) with Copy / WhatsApp / Email buttons.
Send the link by WhatsApp or email and tell the password SEPARATELY (call or
in person). The receiver opens the link with no login and types the password;
a wrong password cannot open the file, 10 wrong attempts lock the link for
15 minutes. Expiry, view-only vs download permission and revocation (Sent
Documents) all apply. The share password is never sent to or stored on the
server. Note: the link only works where the app is reachable - deployed
online, or same Wi-Fi using the laptop IP address (not 127.0.0.1 on the
receiver's phone).

## Run on Windows (4 commands)
1. Install Python 3.11+ from python.org (tick "Add Python to PATH").
2. Open Command Prompt in this folder and run:
```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
3. Open http://127.0.0.1:5000 in Chrome/Edge.
First run creates an empty database. There are no pre-created accounts:
register your own account. The first account registered becomes the
administrator; everyone after that is a normal user (sender + receiver).

## Optional deployment on Render (not currently live)
SecureShare is **not currently deployed on a public live site** - it is demonstrated locally (above). The steps below are only if a hosting account is available later; a free-hosting attempt was stopped because the provider requested payment-card details.
This repo root is the app root (`app.py` sits at the top), so no
Root Directory setting is needed on Render.
1. Render Dashboard -> New -> Web Service -> connect GitHub repo
   `GhostVectorr/infosec-secureshare`.
2. Name: `secureshare` - Instance Type: **Free**
3. Build Command: `pip install -r requirements.txt`
4. Start Command: `gunicorn app:app`
5. Environment variables: `COOKIE_SECURE=1` and a long random `SECRET_KEY`
   (or deploy via the included `render.yaml` Blueprint, which sets these).
6. Create Web Service. First start creates an empty SQLite database;
   register your own account (the first one becomes administrator).
Note: Render's free filesystem is temporary - after a restart/redeploy the
database is recreated empty, so accounts and documents are not kept
permanently. That is fine for a class presentation.

## Accounts

SecureShare ships with **no accounts at all**. Every user registers
themselves with their own name, email, login password and vault
passphrase; their RSA key pairs are generated in their browser at
registration. The **first account registered** on a fresh installation
automatically becomes the **administrator** (so register the admin account
first). Later accounts are normal users who can both send and receive.

## Presentation script (2 minutes)
1. Register the first account (it becomes administrator), then register a
   second account as the receiver, each with its own vault passphrase.
2. Log in as the sender, Upload & Share a TXT/PDF to the receiver,
   entering the sender vault passphrase to sign.
3. Log in as the receiver, Received -> Verify & open, enter the receiver
   vault passphrase -> signature VALID, SHA-256 matches, download works.
4. External demo: Upload & Share -> External link, set a share password,
   copy the link, open it in a private/incognito window (no login), wrong
   password is rejected, correct password shows signature VALID + hash match.
   Then Sent -> Revoke link -> link no longer opens.
5. ECDH Demo page -> Run -> both sides derive the same session key.
6. Log in as the administrator -> alerts, users, audit chain INTACT.
   The administrator cannot read documents.

## Features
- Registration/login, Argon2id password hashing, 5-attempt lockout (15 min),
  optional TOTP 2FA, role-based access (admin / user = sender + receiver)
- Browser-side AES-256-GCM, RSA-3072 OAEP key wrapping, RSA-PSS signatures,
  SHA-256 integrity, separate encryption and signing key pairs
- Encrypted private-key vault backup (PBKDF2 150,000 iterations + AES-GCM),
  key fingerprints, key rotation, key revocation, backup download
- Expiry (1h / 24h / 7d / custom), revocation, download permission,
  access history, dynamic watermark on preview
- External password-protected link sharing for receivers without an account
  (PBKDF2-derived key, WhatsApp/email share buttons, view-only mode,
  wrong-password lockout, link revocation)
- Security monitoring: failed-login, unauthorized, expired and repeated
  decrypt-fail alerts; hash-linked audit log with integrity check
- ECDH P-256 + HKDF demonstration and Kerberos ticket-flow explanation
- Web security: SQLAlchemy parameterized queries, Jinja autoescaping (XSS),
  CSRF tokens, secure cookies, security headers/CSP, upload validation,
  random server-side file names, authorization on every document endpoint

## Tests
```
python -m pytest tests -v
```
24 tests: registration, login, lockout, encrypt/decrypt, wrong recipient,
signature valid/invalid, SHA-256, tampering, unauthorized, expired, revoked,
XSS, CSRF, SQL injection, upload validation, audit-chain integrity, first-user
admin, external link public access/validation/revoke/expire/view-only/
wrong-password lockout/PBKDF2 password crypto.

## Project structure
- `app.py` - Flask app, models, routes, security monitoring
- `static/js/crypto.js` - all browser cryptography (Web Crypto)
- `templates/` - 17 pages + base layout (Bootstrap 5)
- `tests/test_secureshare.py` - automated tests
- `docs/` - lecture mapping, lab guides, diagrams, report outline, viva guide

## Honest limits (say these in viva)
- Revocation/expiry block future access in the app; copies already downloaded
  cannot be taken back. Watermark discourages sharing but cannot stop screenshots.
- Download permission is enforced by the app; a technical receiver who
  decrypts in the browser could still save the bytes. Real DRM is out of scope.
- Losing the vault passphrase without a backup means losing the private keys.
- Password reset shows a temporary password on screen because no email server
  is configured; in production it must be emailed over HTTPS.
- Security monitoring is a simple rule-based application monitor, not a full IDS.
- Kerberos page is an educational simulation, not a real Kerberos deployment.
- External links: anyone with the link can try the password, so use a strong
  share password and tell it separately from the link. Wrong-password
  attempts are reported by the browser; PBKDF2 is the real guessing barrier.
  View-only cannot stop screenshots.
- Run behind HTTPS in real deployment (see docs/LAB_GUIDES.md, IIS section).
