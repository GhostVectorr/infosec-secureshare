"""
SecureShare - Secure Document Sharing System
Usman Akbar (24MDBCS675), UET Mardan - Information Security Semester Project

IMPORTANT IDEA (for viva):
The browser does the real cryptography (Web Crypto API):
  - AES-256-GCM encrypts the document.
  - RSA-OAEP (receiver public key) protects the AES key.
  - RSA-PSS (sender private key) signs the document manifest.
  - SHA-256 gives the document fingerprint.
The server only stores: encrypted file, wrapped AES key, signature,
public keys and encrypted private-key backups. It never sees the
plain document, the AES key, or a plain private key.

External link sharing (email / WhatsApp): the receiver has no account,
so there is no RSA public key to wrap with. Instead the sender sets a
share password; the browser derives the AES-256 key from that password
with PBKDF2 (150,000 iterations, random salt) and encrypts the file.
The sender copies an unguessable link (/s/<token>) and sends it by
WhatsApp or email, and tells the password separately. The server never
receives the share password, so the link alone cannot open the file.
"""
import os, json, hashlib, secrets, base64, uuid
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, render_template, request, redirect, url_for, flash,
                   abort, send_file, jsonify, session)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (LoginManager, UserMixin, login_user, logout_user,
                         login_required, current_user)
from flask_wtf.csrf import CSRFProtect
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from werkzeug.utils import secure_filename
import pyotp

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()
ph = PasswordHasher()  # Argon2id by default

ALLOWED_EXT = {"pdf", "docx", "txt"}
MAX_BYTES = 10 * 1024 * 1024


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ---------------------------------------------------------------- models
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(160), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)  # Argon2id
    role = db.Column(db.String(20), default="user")  # admin | user (sender+receiver)
    is_active_account = db.Column(db.Boolean, default=True)
    failed_logins = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime)
    totp_secret = db.Column(db.String(64))
    created_at = db.Column(db.DateTime, default=now)


class UserKey(db.Model):
    """Public keys + encrypted private-key backup. No plain private key."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    version = db.Column(db.Integer, default=1)
    enc_public_key = db.Column(db.Text)      # RSA-OAEP public, SPKI base64
    sign_public_key = db.Column(db.Text)     # RSA-PSS public, SPKI base64
    enc_fingerprint = db.Column(db.String(80))
    sign_fingerprint = db.Column(db.String(80))
    encrypted_private_backup = db.Column(db.Text)  # JSON, AES-GCM(vault passphrase)
    revoked = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=now)
    user = db.relationship("User", backref="keys")


class Document(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    sender_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, default="")
    original_filename = db.Column(db.String(255))
    file_size = db.Column(db.Integer)
    sha256 = db.Column(db.String(64))
    manifest = db.Column(db.Text)            # canonical JSON that was signed
    signature = db.Column(db.Text)           # RSA-PSS, base64
    encrypted_path = db.Column(db.String(255))  # random server-side name
    nonce = db.Column(db.String(64))         # AES-GCM nonce, base64
    created_at = db.Column(db.DateTime, default=now)
    sender = db.relationship("User", backref="sent_documents")


class Share(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(db.String(36), db.ForeignKey("document.id"), nullable=False)
    recipient_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    wrapped_key = db.Column(db.Text)         # AES key wrapped with RSA-OAEP
    allow_download = db.Column(db.Boolean, default=True)
    expires_at = db.Column(db.DateTime)
    revoked = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=now)
    document = db.relationship("Document", backref="shares")
    recipient = db.relationship("User", backref="received_shares")


class ExternalShare(db.Model):
    """Password-protected link share for a person WITHOUT an account.

    The file key is derived in the browser from the sender-chosen share
    password (PBKDF2 + random salt). The password itself is never sent
    to or stored on the server - only the salt. The token makes the link
    unguessable; the password is the real protection, so even a leaked
    link cannot open the file.
    """
    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(db.String(36), db.ForeignKey("document.id"), nullable=False)
    token = db.Column(db.String(64), unique=True, index=True, nullable=False)
    recipient_label = db.Column(db.String(160), default="")  # name/email, optional
    salt = db.Column(db.String(64))          # PBKDF2 salt, base64
    allow_download = db.Column(db.Boolean, default=True)
    expires_at = db.Column(db.DateTime)
    revoked = db.Column(db.Boolean, default=False)
    failed_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime)
    access_count = db.Column(db.Integer, default=0)
    last_accessed_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=now)
    document = db.relationship("Document", backref="external_shares")


class AccessLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(db.String(36))
    user_id = db.Column(db.Integer)
    action = db.Column(db.String(60))        # view/download/verify/decrypt-fail...
    success = db.Column(db.Boolean, default=True)
    detail = db.Column(db.String(255), default="")
    created_at = db.Column(db.DateTime, default=now)


class AuditEvent(db.Model):
    """Hash-linked audit log: changing an old row breaks the chain."""
    id = db.Column(db.Integer, primary_key=True)
    actor = db.Column(db.String(160), default="system")
    event = db.Column(db.String(120), nullable=False)
    detail = db.Column(db.Text, default="")
    prev_hash = db.Column(db.String(64), default="0" * 64)
    event_hash = db.Column(db.String(64))
    created_at = db.Column(db.DateTime, default=now)


class SecurityAlert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(80))
    detail = db.Column(db.Text)
    severity = db.Column(db.String(20), default="medium")
    created_at = db.Column(db.DateTime, default=now)


# ---------------------------------------------------------------- helpers
def audit(actor, event, detail=""):
    last = AuditEvent.query.order_by(AuditEvent.id.desc()).first()
    prev = last.event_hash if last else "0" * 64
    ts = now().isoformat()
    h = hashlib.sha256(f"{prev}|{actor}|{event}|{detail}|{ts}".encode()).hexdigest()
    db.session.add(AuditEvent(actor=actor, event=event, detail=detail,
                              prev_hash=prev, event_hash=h,
                              created_at=datetime.fromisoformat(ts)))


def alert(kind, detail, severity="medium"):
    db.session.add(SecurityAlert(kind=kind, detail=detail, severity=severity))


def verify_audit_chain():
    prev = "0" * 64
    for e in AuditEvent.query.order_by(AuditEvent.id).all():
        if e.prev_hash != prev:
            return False
        h = hashlib.sha256(
            f"{e.prev_hash}|{e.actor}|{e.event}|{e.detail}|{e.created_at.isoformat()}".encode()
        ).hexdigest()
        if h != e.event_hash:
            return False
        prev = e.event_hash
    return True


def fingerprint(spki_b64):
    if not spki_b64:
        return ""
    return hashlib.sha256(base64.b64decode(spki_b64)).hexdigest()


def current_key(user):
    return (UserKey.query.filter_by(user_id=user.id, revoked=False)
            .order_by(UserKey.version.desc()).first())


def admin_required(f):
    @wraps(f)
    @login_required
    def wrap(*a, **kw):
        if current_user.role != "admin":
            abort(403)
        return f(*a, **kw)
    return wrap


@login_manager.user_loader
def load_user(uid):
    return db.session.get(User, int(uid))


# ---------------------------------------------------------------- app
def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY", "dev-only-change-me-in-env"),
        SQLALCHEMY_DATABASE_URI=os.environ.get(
            "DATABASE_URL", "sqlite:///" + os.path.join(app.instance_path, "secureshare.db")),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        MAX_CONTENT_LENGTH=MAX_BYTES + 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",
        UPLOAD_DIR=os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads_encrypted"),
    )
    if config:
        app.config.update(config)
    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config["UPLOAD_DIR"], exist_ok=True)
    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "login"
    csrf.init_app(app)

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "font-src 'self' https://cdn.jsdelivr.net data:; "
            "img-src 'self' data: blob:; "
            "connect-src 'self' https://cdn.jsdelivr.net; "
            "frame-src 'self' blob:; "  # PDF preview of a decrypted file
            "frame-ancestors 'none'")
        return resp

    register_routes(app)
    with app.app_context():
        db.create_all()  # empty database: users register themselves
    return app


def register_routes(app):
    # ---------------------------------------------------------- public
    @app.route("/")
    def landing():
        return render_template("landing.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            pw = request.form.get("password", "")
            if not name or "@" not in email or len(pw) < 8:
                flash("Name, valid email and password (8+ chars) are required.", "danger")
                return render_template("register.html",
                                       first_user=User.query.first() is None)
            if User.query.filter_by(email=email).first():
                flash("This email is already registered.", "danger")
                return render_template("register.html",
                                       first_user=User.query.first() is None)
            # No pre-created accounts: the first person to register on a
            # fresh installation becomes the administrator.
            first_user = User.query.first() is None
            user = User(name=name, email=email, password_hash=ph.hash(pw),
                        role="admin" if first_user else "user")
            db.session.add(user)
            db.session.flush()
            # Keys were generated in the browser; only public keys and the
            # encrypted private-key backup reach the server.
            enc_pub = request.form.get("enc_public_key", "")
            sign_pub = request.form.get("sign_public_key", "")
            backup = request.form.get("encrypted_private_backup", "")
            if enc_pub and sign_pub and backup:
                db.session.add(UserKey(
                    user_id=user.id, enc_public_key=enc_pub, sign_public_key=sign_pub,
                    enc_fingerprint=fingerprint(enc_pub),
                    sign_fingerprint=fingerprint(sign_pub),
                    encrypted_private_backup=backup))
            audit(email, "register",
                  "first account (administrator)" if first_user else "new account")
            db.session.commit()
            flash("Account created. You are the administrator. Please log in."
                  if first_user else "Account created. Please log in.", "success")
            return redirect(url_for("login"))
        return render_template("register.html",
                                       first_user=User.query.first() is None)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            pw = request.form.get("password", "")
            user = User.query.filter_by(email=email).first()
            if user and user.locked_until and user.locked_until > now():
                flash("Account temporarily locked. Try again later.", "danger")
                return render_template("login.html")
            ok = False
            if user:
                try:
                    ph.verify(user.password_hash, pw)
                    ok = True
                except VerifyMismatchError:
                    ok = False
            if not ok or not user.is_active_account:
                if user:
                    user.failed_logins += 1
                    audit(email, "login-failed", f"attempt {user.failed_logins}")
                    if user.failed_logins >= 5:
                        user.locked_until = now() + timedelta(minutes=15)
                        alert("repeated-failed-login",
                              f"{email} locked after 5 failed logins", "high")
                    db.session.commit()
                flash("Invalid email/password or account deactivated.", "danger")
                return render_template("login.html")
            if user.totp_secret:
                code = request.form.get("totp", "").strip()
                if not pyotp.TOTP(user.totp_secret).verify(code, valid_window=1):
                    flash("Enter the correct 6-digit authenticator code.", "danger")
                    return render_template("login.html", need_totp=True)
            user.failed_logins = 0
            user.locked_until = None
            audit(email, "login", "successful login")
            db.session.commit()
            login_user(user)
            session.permanent = False
            return redirect(url_for("admin_dashboard" if user.role == "admin" else "dashboard"))
        return render_template("login.html")

    @app.route("/logout")
    @login_required
    def logout():
        audit(current_user.email, "logout", "")
        db.session.commit()
        logout_user()
        return redirect(url_for("landing"))

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        # No email server in this student project: a reset token is created
        # and shown to the admin / server console (documented honestly).
        token = None
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            user = User.query.filter_by(email=email).first()
            if user:
                token = secrets.token_urlsafe(24)
                user.password_hash = ph.hash("reset-" + token)  # old password stops working
                audit(email, "password-reset-requested", "temporary password issued")
                alert("password-reset", f"Reset issued for {email}", "low")
                db.session.commit()
                flash(f"Password reset: your temporary password is reset-{token} "
                      f"(in real deployment this is emailed). Change it after login.", "warning")
            else:
                flash("If the account exists, reset instructions were issued.", "info")
        return render_template("forgot.html")

    # ---------------------------------------------------------- user pages
    @app.route("/dashboard")
    @login_required
    def dashboard():
        sent = Document.query.filter_by(sender_id=current_user.id).count()
        received = Share.query.filter_by(recipient_id=current_user.id, revoked=False).count()
        logs = AccessLog.query.filter_by(user_id=current_user.id) \
            .order_by(AccessLog.id.desc()).limit(8).all()
        return render_template("dashboard.html", sent=sent, received=received, logs=logs,
                               has_key=current_key(current_user) is not None)

    @app.route("/upload")
    @login_required
    def upload():
        users = [u for u in User.query.filter(User.id != current_user.id,
                                              User.is_active_account.is_(True)).all()
                 if current_key(u)]
        return render_template("upload.html", users=users)

    @app.route("/api/recipient-key/<int:uid>")
    @login_required
    def recipient_key(uid):
        u = db.session.get(User, uid)
        k = current_key(u) if u else None
        if not k:
            abort(404)
        return jsonify(name=u.name, email=u.email, enc_public_key=k.enc_public_key,
                       fingerprint=k.enc_fingerprint)

    @app.route("/api/my-vault")
    @login_required
    def my_vault():
        k = current_key(current_user)
        if not k:
            return jsonify(error="no keys"), 404
        return jsonify(encrypted_private_backup=k.encrypted_private_backup,
                       enc_fingerprint=k.enc_fingerprint,
                       sign_fingerprint=k.sign_fingerprint, version=k.version)

    @app.route("/documents/share", methods=["POST"])
    @login_required
    def share_document():
        """Receives ONLY the encrypted file + wrapped key + signature."""
        f = request.files.get("encrypted_file")
        recipient_id = request.form.get("recipient_id", type=int)
        filename = request.form.get("original_filename", "")
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        if not f or ext not in ALLOWED_EXT:
            return jsonify(error="Only PDF, DOCX or TXT documents are allowed."), 400
        recipient = db.session.get(User, recipient_id)
        if not recipient or recipient.id == current_user.id:
            return jsonify(error="Choose a valid recipient."), 400
        blob = f.read()
        if len(blob) > MAX_BYTES:
            return jsonify(error="File too large (max 10 MB)."), 400
        # Random server-side name; the uploaded name is never used as a path
        # and never passed to any shell command (Lab 9 lesson).
        stored = uuid.uuid4().hex + ".enc"
        with open(os.path.join(app.config["UPLOAD_DIR"], stored), "wb") as fh:
            fh.write(blob)
        expiry_choice = request.form.get("expiry", "7d")
        hours = {"1h": 1, "24h": 24, "7d": 24 * 7}.get(expiry_choice)
        expires = now() + timedelta(hours=hours) if hours else None
        if expiry_choice == "custom" and request.form.get("custom_expiry"):
            try:
                expires = datetime.fromisoformat(request.form["custom_expiry"])
            except ValueError:
                expires = None
        try:
            doc_id = str(uuid.UUID(request.form.get("document_id", "")))
        except ValueError:
            doc_id = str(uuid.uuid4())
        doc = Document(
            id=doc_id, sender_id=current_user.id,
            title=request.form.get("title", "Untitled")[:200],
            description=request.form.get("description", "")[:1000],
            original_filename=secure_filename(filename),
            file_size=request.form.get("file_size", type=int),
            sha256=request.form.get("sha256", ""),
            manifest=request.form.get("manifest", ""),
            signature=request.form.get("signature", ""),
            encrypted_path=stored, nonce=request.form.get("nonce", ""))
        db.session.add(doc)
        db.session.flush()
        db.session.add(Share(
            document_id=doc.id, recipient_id=recipient.id,
            wrapped_key=request.form.get("wrapped_key", ""),
            allow_download=request.form.get("allow_download") == "1",
            expires_at=expires))
        audit(current_user.email, "document-shared",
              f"doc {doc.id} to {recipient.email}")
        db.session.commit()
        return jsonify(ok=True, document_id=doc.id)

    # ------------------------------------------------ external link sharing
    def _expiry_from_form():
        choice = request.form.get("expiry", "7d")
        hours = {"1h": 1, "24h": 24, "7d": 24 * 7}.get(choice)
        expires = now() + timedelta(hours=hours) if hours else None
        if choice == "custom" and request.form.get("custom_expiry"):
            try:
                expires = datetime.fromisoformat(request.form["custom_expiry"])
            except ValueError:
                expires = None
        return expires

    @app.route("/documents/share-external", methods=["POST"])
    @login_required
    def share_external():
        """Encrypted file for a person without an account.

        The share password never reaches this server: the browser derived
        the AES key from it (PBKDF2) and sends only ciphertext + salt +
        nonce + signature. We return an unguessable link the sender can
        copy into WhatsApp or email; the password is told separately.
        """
        f = request.files.get("encrypted_file")
        filename = request.form.get("original_filename", "")
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        if not f or ext not in ALLOWED_EXT:
            return jsonify(error="Only PDF, DOCX or TXT documents are allowed."), 400
        if not request.form.get("salt") or not request.form.get("nonce"):
            return jsonify(error="Missing encryption salt/nonce."), 400
        blob = f.read()
        if len(blob) > MAX_BYTES:
            return jsonify(error="File too large (max 10 MB)."), 400
        stored = uuid.uuid4().hex + ".enc"
        with open(os.path.join(app.config["UPLOAD_DIR"], stored), "wb") as fh:
            fh.write(blob)
        try:
            doc_id = str(uuid.UUID(request.form.get("document_id", "")))
        except ValueError:
            doc_id = str(uuid.uuid4())
        doc = Document(
            id=doc_id, sender_id=current_user.id,
            title=request.form.get("title", "Untitled")[:200],
            description=request.form.get("description", "")[:1000],
            original_filename=secure_filename(filename),
            file_size=request.form.get("file_size", type=int),
            sha256=request.form.get("sha256", ""),
            manifest=request.form.get("manifest", ""),
            signature=request.form.get("signature", ""),
            encrypted_path=stored, nonce=request.form.get("nonce", ""))
        db.session.add(doc)
        db.session.flush()
        ext_share = ExternalShare(
            document_id=doc.id,
            token=secrets.token_urlsafe(32),  # 256-bit random, unguessable
            recipient_label=request.form.get("recipient_label", "")[:160],
            salt=request.form.get("salt", ""),
            allow_download=request.form.get("allow_download") == "1",
            expires_at=_expiry_from_form())
        db.session.add(ext_share)
        audit(current_user.email, "external-link-created",
              f"doc {doc.id} label={ext_share.recipient_label!r}")
        db.session.commit()
        return jsonify(ok=True, document_id=doc.id,
                       link=url_for("public_share", token=ext_share.token,
                                    _external=True))

    def _external_state(ext_share):
        """Return (state, message): ok | revoked | expired | locked."""
        if ext_share is None:
            return "notfound", "This link is not valid."
        if ext_share.revoked:
            return "revoked", "The sender has revoked this link. The document can no longer be opened."
        if ext_share.expires_at and ext_share.expires_at < now():
            return "expired", "This link has expired. Ask the sender to share the document again."
        if ext_share.locked_until and ext_share.locked_until > now():
            return "locked", ("Too many wrong password attempts. This link is "
                              "temporarily locked; try again later.")
        return "ok", ""

    def _get_external(token):
        return ExternalShare.query.filter_by(token=token).first()

    @app.route("/s/<token>")
    def public_share(token):
        """Public page: no login. Password is checked in the browser by
        trying to decrypt - the server never sees the password."""
        ext_share = _get_external(token)
        state, message = _external_state(ext_share)
        if ext_share is None:
            return render_template("share_public.html", state=state,
                                   message=message, share=None), 404
        return render_template("share_public.html", state=state, message=message,
                               share=ext_share, doc=ext_share.document)

    @app.route("/api/s/<token>/meta")
    def public_share_meta(token):
        ext_share = _get_external(token)
        state, message = _external_state(ext_share)
        if state != "ok":
            return jsonify(error=message, state=state), 403
        doc = ext_share.document
        sender_key = current_key(doc.sender)
        return jsonify(
            salt=ext_share.salt, nonce=doc.nonce, manifest=doc.manifest,
            signature=doc.signature, sha256=doc.sha256,
            filename=doc.original_filename,
            allow_download=ext_share.allow_download,
            sender_name=doc.sender.name, sender_email=doc.sender.email,
            sender_sign_public_key=sender_key.sign_public_key if sender_key else "",
            sender_fingerprint=sender_key.sign_fingerprint if sender_key else "")

    @app.route("/api/s/<token>/payload")
    def public_share_payload(token):
        ext_share = _get_external(token)
        state, message = _external_state(ext_share)
        if state != "ok":
            return jsonify(error=message, state=state), 403
        if not ext_share.allow_download and request.args.get("download") == "1":
            abort(403, "Sender disabled downloads for this document.")
        path = os.path.join(app.config["UPLOAD_DIR"], ext_share.document.encrypted_path)
        db.session.add(AccessLog(document_id=ext_share.document_id, user_id=None,
                                 action="external-view", success=True,
                                 detail=ext_share.recipient_label[:255]))
        db.session.commit()
        return send_file(path, mimetype="application/octet-stream")

    @app.route("/api/s/<token>/attempt", methods=["POST"])
    def public_share_attempt(token):
        """Password attempts are reported by the browser because decryption
        happens there. 10 reported failures lock the link for 15 minutes.
        Honest limit: a technical attacker could skip reporting, so the
        real protection is PBKDF2 (150k iterations) + a strong password."""
        ext_share = _get_external(token)
        if ext_share is None:
            return jsonify(error="This link is not valid."), 404
        data = request.get_json(force=True, silent=True) or {}
        if data.get("success"):
            ext_share.failed_attempts = 0
            ext_share.access_count += 1
            ext_share.last_accessed_at = now()
            audit("external-link", "external-opened",
                  f"doc {ext_share.document_id} label={ext_share.recipient_label!r}")
            db.session.commit()
            return jsonify(ok=True)
        ext_share.failed_attempts += 1
        remaining = max(0, 10 - ext_share.failed_attempts)
        if ext_share.failed_attempts >= 10:
            ext_share.locked_until = now() + timedelta(minutes=15)
            ext_share.failed_attempts = 0
            alert("external-link-locked",
                  f"Link for doc {ext_share.document_id} locked after "
                  f"10 wrong passwords", "high")
            audit("external-link", "external-locked",
                  f"doc {ext_share.document_id}")
        db.session.commit()
        return jsonify(ok=True, attempts_remaining=remaining,
                       locked=remaining == 0)

    @app.route("/external/<int:ext_id>/revoke", methods=["POST"])
    @login_required
    def revoke_external(ext_id):
        ext_share = db.session.get(ExternalShare, ext_id)
        if not ext_share or ext_share.document.sender_id != current_user.id:
            abort(403)
        ext_share.revoked = True
        audit(current_user.email, "external-link-revoked", f"share {ext_share.id}")
        db.session.commit()
        flash("Link revoked. It will no longer open. Note: copies already "
              "downloaded cannot be taken back.", "info")
        return redirect(url_for("sent"))

    @app.route("/sent")
    @login_required
    def sent():
        docs = Document.query.filter_by(sender_id=current_user.id) \
            .order_by(Document.created_at.desc()).all()
        external = (ExternalShare.query.join(Document)
                    .filter(Document.sender_id == current_user.id)
                    .order_by(ExternalShare.created_at.desc()).all())
        return render_template("sent.html", docs=docs, external=external,
                               now=now())

    @app.route("/received")
    @login_required
    def received():
        shares = Share.query.filter_by(recipient_id=current_user.id) \
            .order_by(Share.created_at.desc()).all()
        return render_template("received.html", shares=shares, now=now())

    @app.route("/share/<int:share_id>/revoke", methods=["POST"])
    @login_required
    def revoke_share(share_id):
        s = db.session.get(Share, share_id)
        if not s or s.document.sender_id != current_user.id:
            abort(403)
        s.revoked = True
        audit(current_user.email, "share-revoked", f"share {s.id}")
        db.session.commit()
        flash("Access revoked. Note: copies already downloaded cannot be taken back.", "info")
        return redirect(url_for("sent"))

    def _share_access(share_id):
        """Authorization check used by every document endpoint."""
        s = db.session.get(Share, share_id)
        if not s:
            abort(404)
        is_recipient = s.recipient_id == current_user.id
        is_sender = s.document.sender_id == current_user.id
        if not (is_recipient or is_sender):
            db.session.add(AccessLog(document_id=s.document_id, user_id=current_user.id,
                                     action="unauthorized-access", success=False))
            alert("unauthorized-access",
                  f"{current_user.email} tried share {s.id}", "high")
            audit(current_user.email, "unauthorized-access", f"share {s.id}")
            db.session.commit()
            abort(403)
        if is_recipient and s.revoked:
            abort(403, "Access was revoked by the sender.")
        if is_recipient and s.expires_at and s.expires_at < now():
            db.session.add(AccessLog(document_id=s.document_id, user_id=current_user.id,
                                     action="expired-access", success=False))
            alert("expired-access", f"{current_user.email} opened expired share {s.id}")
            db.session.commit()
            abort(403, "This share has expired.")
        return s

    @app.route("/verify/<int:share_id>")
    @login_required
    def verify_page(share_id):
        s = _share_access(share_id)
        sender_key = current_key(s.document.sender)
        return render_template("verify.html", share=s, doc=s.document,
                               sender_fingerprint=sender_key.sign_fingerprint if sender_key else "")

    @app.route("/api/share/<int:share_id>/payload")
    @login_required
    def share_payload(share_id):
        s = _share_access(share_id)
        if not s.allow_download and s.recipient_id == current_user.id \
                and request.args.get("download") == "1":
            abort(403, "Sender disabled downloads for this document.")
        path = os.path.join(app.config["UPLOAD_DIR"], s.document.encrypted_path)
        db.session.add(AccessLog(document_id=s.document_id, user_id=current_user.id,
                                 action="download" if request.args.get("download") else "view",
                                 success=True))
        db.session.commit()
        return send_file(path, mimetype="application/octet-stream")

    @app.route("/api/share/<int:share_id>/meta")
    @login_required
    def share_meta(share_id):
        s = _share_access(share_id)
        sender_key = current_key(s.document.sender)
        return jsonify(
            wrapped_key=s.wrapped_key, nonce=s.document.nonce,
            manifest=s.document.manifest, signature=s.document.signature,
            sha256=s.document.sha256, filename=s.document.original_filename,
            allow_download=s.allow_download,
            sender_name=s.document.sender.name, sender_email=s.document.sender.email,
            sender_sign_public_key=sender_key.sign_public_key if sender_key else "",
            sender_fingerprint=sender_key.sign_fingerprint if sender_key else "")

    @app.route("/api/log-event", methods=["POST"])
    @login_required
    def log_event():
        data = request.get_json(force=True, silent=True) or {}
        action = str(data.get("action", ""))[:60]
        success = bool(data.get("success", True))
        db.session.add(AccessLog(document_id=str(data.get("document_id", ""))[:36],
                                 user_id=current_user.id, action=action, success=success,
                                 detail=str(data.get("detail", ""))[:255]))
        if action == "decrypt-fail":
            recent = AccessLog.query.filter_by(user_id=current_user.id,
                                               action="decrypt-fail").count()
            if recent >= 3:
                alert("repeated-decrypt-fail",
                      f"{current_user.email} failed decryption {recent + 1} times", "high")
        audit(current_user.email, action, str(data.get("detail", ""))[:200])
        db.session.commit()
        return jsonify(ok=True)

    @app.route("/keys")
    @login_required
    def keys_page():
        keys = UserKey.query.filter_by(user_id=current_user.id) \
            .order_by(UserKey.version.desc()).all()
        return render_template("keys.html", keys=keys)

    @app.route("/keys/save", methods=["POST"])
    @login_required
    def keys_save():
        """Key rotation: browser generated a new pair; old version revoked."""
        data = request.get_json(force=True, silent=True) or {}
        old = current_key(current_user)
        version = (old.version + 1) if old else 1
        if old:
            old.revoked = True
        db.session.add(UserKey(
            user_id=current_user.id, version=version,
            enc_public_key=data.get("enc_public_key", ""),
            sign_public_key=data.get("sign_public_key", ""),
            enc_fingerprint=fingerprint(data.get("enc_public_key", "")),
            sign_fingerprint=fingerprint(data.get("sign_public_key", "")),
            encrypted_private_backup=data.get("encrypted_private_backup", "")))
        audit(current_user.email, "key-rotated", f"version {version}")
        db.session.commit()
        return jsonify(ok=True, version=version)

    @app.route("/keys/revoke", methods=["POST"])
    @login_required
    def keys_revoke():
        k = current_key(current_user)
        if k:
            k.revoked = True
            audit(current_user.email, "key-revoked", f"version {k.version}")
            db.session.commit()
            flash("Current keys revoked. Generate new keys before sharing again.", "warning")
        return redirect(url_for("keys_page"))

    @app.route("/keys/backup")
    @login_required
    def keys_backup():
        k = current_key(current_user)
        if not k:
            abort(404)
        path = os.path.join(app.config["UPLOAD_DIR"], f"backup-{current_user.id}.json")
        with open(path, "w") as fh:
            fh.write(k.encrypted_private_backup or "{}")
        return send_file(path, as_attachment=True,
                         download_name="secureshare-encrypted-key-backup.json")

    @app.route("/ecdh")
    @login_required
    def ecdh_page():
        return render_template("ecdh.html")

    @app.route("/logs")
    @login_required
    def logs_page():
        logs = AccessLog.query.filter_by(user_id=current_user.id) \
            .order_by(AccessLog.id.desc()).limit(100).all()
        return render_template("logs.html", logs=logs)

    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        if request.method == "POST":
            action = request.form.get("action")
            if action == "password":
                old, new = request.form.get("old", ""), request.form.get("new", "")
                try:
                    ph.verify(current_user.password_hash, old)
                except VerifyMismatchError:
                    flash("Old password is wrong.", "danger")
                    return redirect(url_for("profile"))
                if len(new) < 8:
                    flash("New password must be 8+ characters.", "danger")
                    return redirect(url_for("profile"))
                current_user.password_hash = ph.hash(new)
                audit(current_user.email, "password-changed", "")
                flash("Password changed.", "success")
            elif action == "totp":
                current_user.totp_secret = pyotp.random_base32()
                flash(f"2FA secret (add to authenticator app): {current_user.totp_secret}",
                      "warning")
            elif action == "totp-off":
                current_user.totp_secret = None
                flash("2FA disabled.", "info")
            db.session.commit()
            return redirect(url_for("profile"))
        return render_template("profile.html")

    # ---------------------------------------------------------- admin
    @app.route("/admin")
    @admin_required
    def admin_dashboard():
        return render_template(
            "admin.html", users=User.query.count(), docs=Document.query.count(),
            shares=Share.query.count(), alerts=SecurityAlert.query.count(),
            recent_alerts=SecurityAlert.query.order_by(SecurityAlert.id.desc()).limit(8).all(),
            chain_ok=verify_audit_chain())

    @app.route("/admin/users")
    @admin_required
    def admin_users():
        return render_template("admin_users.html", users=User.query.all())

    @app.route("/admin/users/<int:uid>/toggle", methods=["POST"])
    @admin_required
    def admin_toggle(uid):
        u = db.session.get(User, uid)
        if u and u.id != current_user.id:
            u.is_active_account = not u.is_active_account
            audit(current_user.email, "account-toggle",
                  f"{u.email} active={u.is_active_account}")
            db.session.commit()
        return redirect(url_for("admin_users"))

    @app.route("/admin/alerts")
    @admin_required
    def admin_alerts():
        return render_template("admin_alerts.html",
                               alerts=SecurityAlert.query.order_by(
                                   SecurityAlert.id.desc()).limit(100).all(),
                               audit_events=AuditEvent.query.order_by(
                                   AuditEvent.id.desc()).limit(100).all(),
                               chain_ok=verify_audit_chain())



app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
