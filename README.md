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
First run creates the database and demo accounts automatically.

## Deploy live on Render (free)
This repo root is the app root (`app.py` sits at the top), so no
Root Directory setting is needed on Render.
1. Render Dashboard -> New -> Web Service -> connect GitHub repo
   `GhostVectorr/infosec-secureshare`.
2. Name: `secureshare` - Instance Type: **Free**
3. Build Command: `pip install -r requirements.txt`
4. Start Command: `gunicorn app:app`
5. Environment variables: `COOKIE_SECURE=1` and a long random `SECRET_KEY`
   (or deploy via the included `render.yaml` Blueprint, which sets these).
6. Create Web Service. First start creates the SQLite database and demo
   accounts automatically, so the demo logins below work on the live site.
Note: Render's free filesystem is temporary - after a restart/redeploy the
database is recreated and demo accounts are seeded again; documents uploaded
by visitors are not kept permanently. That is fine for a class demo.

## Demo accounts (demo data only - change in real use)
| Role | Email | Password |
|---|---|---|
| Admin | admin@secureshare.local | Admin@123 |
| Sender | usman@secureshare.local | Usman@123 |
| Receiver | ali@secureshare.local | Ali@12345 |

Vault passphrase for all three demo key pairs: `vault123`
A sample document is already shared from Usman to Ali: log in as Ali,
open Received -> Verify & open, enter vault passphrase `vault123`.

## Demo script (2 minutes)
1. Login as Ali, Received, open sample document, vault `vault123` ->
   signature VALID, SHA-256 matches, download works.
2. Login as Usman, Upload & Share a TXT/PDF to Ali, vault `vault123`.
3. Login as Ali again, open the new document.
4. Login as Usman, Sent, Revoke -> Ali can no longer open it.
5. ECDH Demo page -> Run -> both sides derive the same session key.
6. Login as Admin -> alerts, users, audit chain INTACT. Admin cannot read documents.

## Features
- Registration/login, Argon2id password hashing, 5-attempt lockout (15 min),
  optional TOTP 2FA, role-based access (admin / user = sender + receiver)
- Browser-side AES-256-GCM, RSA-3072 OAEP key wrapping, RSA-PSS signatures,
  SHA-256 integrity, separate encryption and signing key pairs
- Encrypted private-key vault backup (PBKDF2 150,000 iterations + AES-GCM),
  key fingerprints, key rotation, key revocation, backup download
- Expiry (1h / 24h / 7d / custom), revocation, download permission,
  access history, dynamic watermark on preview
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
17 tests: registration, login, lockout, encrypt/decrypt, wrong recipient,
signature valid/invalid, SHA-256, tampering, unauthorized, expired, revoked,
XSS, CSRF, SQL injection, upload validation, audit-chain integrity.

## Project structure
- `app.py` - Flask app, models, routes, security monitoring
- `seed_data.py` - demo accounts + sample encrypted document
- `static/js/crypto.js` - all browser cryptography (Web Crypto)
- `templates/` - 16 pages (Bootstrap 5)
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
- Run behind HTTPS in real deployment (see docs/LAB_GUIDES.md, IIS section).
