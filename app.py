from __future__ import annotations

import hmac
import io
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    abort,
    flash,
    make_response,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
import pyotp
import qrcode
from cryptography.fernet import Fernet, InvalidToken
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
DATABASE = DATA_DIR / "university_iam_demo.sqlite3"


def load_or_create_text_key(path: Path) -> str:
    """Load a persistent local key, creating it on the first run."""
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    value = secrets.token_urlsafe(48)
    path.write_text(value, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return value


def load_or_create_fernet_key(path: Path) -> bytes:
    if path.exists():
        return path.read_bytes().strip()
    value = Fernet.generate_key()
    path.write_bytes(value)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return value


FERNET = Fernet(load_or_create_fernet_key(DATA_DIR / "totp.key"))

PERMISSIONS = {
    "document.read": "Xem tài liệu",
    "document.upload": "Tải tài liệu lên",
    "document.delete": "Xóa tài liệu",
    "users.manage": "Quản lý tài khoản",
    "roles.manage": "Quản lý quyền theo vai trò",
    "sessions.manage": "Quản lý phiên đăng nhập",
    "audit.read": "Xem nhật ký kiểm toán",
}

ROLE_DESCRIPTIONS = {
    "STUDENT": "Sinh viên – chỉ xem tài liệu của học phần đã đăng ký.",
    "LECTURER": "Giảng viên – xem và tải tài liệu lên học phần được phân công.",
    "ADMIN": "Quản trị viên – quản lý người dùng, chính sách và nhật ký.",
}

DEFAULT_ROLE_PERMISSIONS = {
    "STUDENT": {"document.read"},
    "LECTURER": {"document.read", "document.upload"},
    "ADMIN": set(PERMISSIONS.keys()),
}


app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY") or load_or_create_text_key(DATA_DIR / "session.key"),
    DATABASE=str(DATABASE),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,  # Local HTTP demo only. Set True behind HTTPS in production.
    PERMANENT_SESSION_LIFETIME=60 * 60,
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        connection = sqlite3.connect(app.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        g.db = connection
    return g.db


@app.teardown_appcontext
def close_db(_error=None) -> None:
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_db() -> None:
    connection = sqlite3.connect(app.config["DATABASE"])
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('STUDENT', 'LECTURER', 'ADMIN')),
            is_active INTEGER NOT NULL DEFAULT 1,
            mfa_enabled INTEGER NOT NULL DEFAULT 0,
            mfa_code_hash TEXT,
            mfa_secret_encrypted TEXT,
            mfa_last_counter INTEGER NOT NULL DEFAULT -1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS courses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS user_courses (
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
            PRIMARY KEY(user_id, course_id)
        );

        CREATE TABLE IF NOT EXISTS role_permissions (
            role TEXT NOT NULL CHECK(role IN ('STUDENT', 'LECTURER', 'ADMIN')),
            permission TEXT NOT NULL,
            PRIMARY KEY(role, permission)
        );

        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            course_id INTEGER NOT NULL REFERENCES courses(id),
            body TEXT NOT NULL,
            created_by INTEGER REFERENCES users(id),
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS pending_totp_setups (
            user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            secret_encrypted TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS app_sessions (
            sid TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            revoked_at TEXT
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_user_id INTEGER,
            actor_username TEXT NOT NULL,
            action TEXT NOT NULL,
            resource TEXT NOT NULL,
            result TEXT NOT NULL,
            detail TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )

    user_columns = {row["name"] for row in connection.execute("PRAGMA table_info(users)").fetchall()}
    if "mfa_code_hash" not in user_columns:
        connection.execute("ALTER TABLE users ADD COLUMN mfa_code_hash TEXT")
    if "mfa_secret_encrypted" not in user_columns:
        connection.execute("ALTER TABLE users ADD COLUMN mfa_secret_encrypted TEXT")
    if "mfa_last_counter" not in user_columns:
        connection.execute("ALTER TABLE users ADD COLUMN mfa_last_counter INTEGER NOT NULL DEFAULT -1")

    # Previous demo builds used a static personal code. It is not TOTP, so
    # clear that legacy setting and require users to enroll an authenticator.
    connection.execute(
        "UPDATE users SET mfa_enabled = 0, mfa_code_hash = NULL "
        "WHERE mfa_secret_encrypted IS NULL OR mfa_secret_encrypted = ''"
    )
    # Remove the one-time static-code table from earlier demo builds.
    connection.execute("DROP TABLE IF EXISTS mfa_setup_codes")

    for role, permissions in DEFAULT_ROLE_PERMISSIONS.items():
        for permission in permissions:
            connection.execute(
                "INSERT OR IGNORE INTO role_permissions(role, permission) VALUES (?, ?)",
                (role, permission),
            )

    courses = [
        ("AI101", "Nhập môn Trí tuệ nhân tạo"),
        ("CS101", "Cơ sở Khoa học máy tính"),
        ("NET201", "Mạng máy tính"),
    ]
    for code, title in courses:
        connection.execute("INSERT OR IGNORE INTO courses(code, title) VALUES (?, ?)", (code, title))

    user_count = connection.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
    if user_count == 0:
        demo_users = [
            ("admin", "Quản trị viên", "admin", "ADMIN"),
            ("sv-an", "Nguyễn An", "123", "STUDENT"),
            ("sv-minh", "Trần Minh", "123", "STUDENT"),
            ("gv-binh", "Lê Bình", "123", "LECTURER"),
            ("gv-lan", "Phạm Lan", "123", "LECTURER"),
        ]
        for username, display_name, password, role in demo_users:
            connection.execute(
                """INSERT INTO users(username, display_name, password_hash, role, is_active, created_at)
                   VALUES (?, ?, ?, ?, 1, ?)""",
                (username, display_name, generate_password_hash(password, method="scrypt"), role, utc_now()),
            )

        assignments = {
            "sv-an": ["AI101"],
            "sv-minh": ["CS101"],
            "gv-binh": ["AI101"],
            "gv-lan": ["CS101", "NET201"],
        }
        for username, codes in assignments.items():
            user = connection.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            for code in codes:
                course = connection.execute("SELECT id FROM courses WHERE code = ?", (code,)).fetchone()
                connection.execute(
                    "INSERT OR IGNORE INTO user_courses(user_id, course_id) VALUES (?, ?)",
                    (user["id"], course["id"]),
                )

    doc_count = connection.execute("SELECT COUNT(*) AS n FROM documents").fetchone()["n"]
    if doc_count == 0:
        admin = connection.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()
        ai101 = connection.execute("SELECT id FROM courses WHERE code = 'AI101'").fetchone()
        cs101 = connection.execute("SELECT id FROM courses WHERE code = 'CS101'").fetchone()
        net201 = connection.execute("SELECT id FROM courses WHERE code = 'NET201'").fetchone()
        sample_docs = [
            ("Tổng quan về Machine Learning", ai101["id"], "Tài liệu mẫu của học phần AI101. Sinh viên AI101 được xem tài liệu này."),
            ("Cấu trúc dữ liệu cơ bản", cs101["id"], "Tài liệu mẫu của học phần CS101. Chỉ thành viên CS101 được xem."),
            ("Mô hình OSI", net201["id"], "Tài liệu mẫu của học phần NET201."),
        ]
        for title, course_id, body in sample_docs:
            connection.execute(
                """INSERT INTO documents(title, course_id, body, created_by, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (title, course_id, body, admin["id"], utc_now()),
            )

    connection.commit()
    connection.close()


def audit(action: str, resource: str, result: str, detail: str = "", actor=None) -> None:
    user = actor if actor is not None else getattr(g, "user", None)
    actor_id = user["id"] if user else None
    actor_name = user["username"] if user else "anonymous"
    forwarded_for = request.headers.get("X-Forwarded-For", "")
    ip_address = forwarded_for.split(",")[0].strip() if forwarded_for else (request.remote_addr or "unknown")
    db = get_db()
    db.execute(
        """INSERT INTO audit_logs(actor_user_id, actor_username, action, resource, result, detail, ip_address, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (actor_id, actor_name, action, resource, result, detail[:500], ip_address, utc_now()),
    )
    db.commit()


def get_user_courses(user_id: int) -> list[sqlite3.Row]:
    return get_db().execute(
        """SELECT c.id, c.code, c.title
           FROM courses c JOIN user_courses uc ON uc.course_id = c.id
           WHERE uc.user_id = ? ORDER BY c.code""",
        (user_id,),
    ).fetchall()


def has_permission(role: str, permission: str) -> bool:
    row = get_db().execute(
        "SELECT 1 FROM role_permissions WHERE role = ? AND permission = ?",
        (role, permission),
    ).fetchone()
    return row is not None


def is_assigned_to_course(user_id: int, course_id: int) -> bool:
    return get_db().execute(
        "SELECT 1 FROM user_courses WHERE user_id = ? AND course_id = ?",
        (user_id, course_id),
    ).fetchone() is not None


def can_read_document(user: sqlite3.Row, document: sqlite3.Row) -> bool:
    if not has_permission(user["role"], "document.read"):
        return False
    if user["role"] == "ADMIN":
        return True
    return is_assigned_to_course(user["id"], document["course_id"])


def can_upload_to_course(user: sqlite3.Row, course_id: int) -> bool:
    if not has_permission(user["role"], "document.upload"):
        return False
    if user["role"] == "ADMIN":
        return True
    return is_assigned_to_course(user["id"], course_id)


def encrypt_totp_secret(secret: str) -> str:
    """Encrypt the TOTP seed because the server must recover it to verify codes."""
    return FERNET.encrypt(secret.encode("utf-8")).decode("ascii")


def decrypt_totp_secret(encrypted_secret: str | None) -> str | None:
    if not encrypted_secret:
        return None
    try:
        return FERNET.decrypt(encrypted_secret.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeDecodeError):
        return None


def match_totp_counter(secret: str, submitted_code: str, valid_window: int = 1) -> int | None:
    """Return the matching 30-second TOTP counter, allowing +/- one time step."""
    code = submitted_code.strip()
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret, digits=6, interval=30)
    current_counter = int(time.time()) // totp.interval
    for counter in range(current_counter - valid_window, current_counter + valid_window + 1):
        if counter >= 0 and hmac.compare_digest(totp.generate_otp(counter), code):
            return counter
    return None


def verify_totp_code(user: sqlite3.Row, submitted_code: str) -> int | None:
    """Verify TOTP and reject a code whose time counter has already been used."""
    secret = decrypt_totp_secret(user["mfa_secret_encrypted"])
    if not secret:
        return None
    matched_counter = match_totp_counter(secret, submitted_code)
    if matched_counter is None:
        return None
    last_counter = user["mfa_last_counter"] if user["mfa_last_counter"] is not None else -1
    if matched_counter <= last_counter:
        return None
    return matched_counter


def finalize_login(user: sqlite3.Row) -> None:
    sid = secrets.token_urlsafe(32)
    now = utc_now()
    db = get_db()
    db.execute(
        "INSERT INTO app_sessions(sid, user_id, created_at, last_seen) VALUES (?, ?, ?, ?)",
        (sid, user["id"], now, now),
    )
    db.commit()
    session.clear()
    session["sid"] = sid
    session["_csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    audit("LOGIN", "session", "ALLOW", "Đăng nhập thành công.", actor=user)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if getattr(g, "user", None) is None:
            flash("Vui lòng đăng nhập để tiếp tục.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def permission_required(permission: str):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if not has_permission(g.user["role"], permission):
                audit("AUTHORIZATION", request.path, "DENY", f"Thiếu permission: {permission}.")
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


@app.before_request
def load_current_user_and_check_csrf():
    g.user = None
    sid = session.get("sid")
    if sid:
        record = get_db().execute(
            """SELECT s.sid, s.user_id, s.revoked_at, u.*
               FROM app_sessions s JOIN users u ON u.id = s.user_id
               WHERE s.sid = ?""",
            (sid,),
        ).fetchone()
        if record is None or record["revoked_at"] is not None or record["is_active"] != 1:
            session.clear()
        else:
            g.user = record
            get_db().execute("UPDATE app_sessions SET last_seen = ? WHERE sid = ?", (utc_now(), sid))
            get_db().commit()

    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_urlsafe(32)

    if request.method == "POST":
        expected = session.get("_csrf_token", "")
        supplied = request.form.get("csrf_token", "")
        if not expected or not hmac.compare_digest(expected, supplied):
            abort(400, description="CSRF token không hợp lệ. Hãy tải lại trang và thử lại.")


@app.context_processor
def inject_template_helpers():
    def csrf_field() -> Markup:
        token = session.get("_csrf_token", "")
        return Markup(f'<input type="hidden" name="csrf_token" value="{token}">')

    def permission_check(permission: str) -> bool:
        return bool(getattr(g, "user", None)) and has_permission(g.user["role"], permission)

    return {
        "current_user": getattr(g, "user", None),
        "csrf_field": csrf_field,
        "has_perm": permission_check,
        "role_descriptions": ROLE_DESCRIPTIONS,
    }


@app.route("/")
def index():
    return redirect(url_for("dashboard" if g.user else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
        if user is None or not check_password_hash(user["password_hash"], password):
            audit("LOGIN", f"user:{username or '(empty)'}", "DENY", "Sai tên đăng nhập hoặc mật khẩu.")
            flash("Tên đăng nhập hoặc mật khẩu không đúng.", "danger")
            return render_template("login.html"), 401
        if user["is_active"] != 1:
            audit("LOGIN", f"user:{username}", "DENY", "Tài khoản đã bị khóa.", actor=user)
            flash("Tài khoản đã bị vô hiệu hóa. Hãy liên hệ quản trị viên.", "danger")
            return render_template("login.html"), 403
        if user["mfa_enabled"] == 1:
            session.clear()
            session["pending_mfa_user_id"] = user["id"]
            session["mfa_attempts"] = 0
            session["_csrf_token"] = secrets.token_urlsafe(32)
            return redirect(url_for("mfa_challenge"))
        finalize_login(user)
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/mfa/challenge", methods=["GET", "POST"])
def mfa_challenge():
    pending_id = session.get("pending_mfa_user_id")
    if not pending_id:
        return redirect(url_for("login"))
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (pending_id,)).fetchone()
    if user is None or user["is_active"] != 1 or user["mfa_enabled"] != 1:
        session.clear()
        flash("Phiên xác minh không còn hợp lệ.", "warning")
        return redirect(url_for("login"))
    if request.method == "POST":
        otp = request.form.get("otp", "")
        matched_counter = verify_totp_code(user, otp)
        if matched_counter is not None:
            get_db().execute(
                "UPDATE users SET mfa_last_counter = ? WHERE id = ?",
                (matched_counter, user["id"]),
            )
            get_db().commit()
            finalize_login(user)
            audit("SECOND_STEP_LOGIN", "totp", "ALLOW", "TOTP hợp lệ.", actor=user)
            return redirect(url_for("dashboard"))

        attempts = int(session.get("mfa_attempts", 0)) + 1
        session["mfa_attempts"] = attempts
        audit("SECOND_STEP_LOGIN", "totp", "DENY", "TOTP không hợp lệ hoặc đã được sử dụng.", actor=user)
        if attempts >= 5:
            session.clear()
            flash("Đã vượt quá số lần xác minh. Hãy đăng nhập lại.", "danger")
            return redirect(url_for("login"))
        flash("Mã OTP không hợp lệ hoặc đã được sử dụng. Hãy lấy mã mới nhất từ Authenticator.", "danger")
    response = make_response(render_template("mfa_challenge.html", username=user["username"]))
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return response


@app.post("/logout")
@login_required
def logout():
    sid = session.get("sid")
    if sid:
        get_db().execute("UPDATE app_sessions SET revoked_at = ? WHERE sid = ? AND revoked_at IS NULL", (utc_now(), sid))
        get_db().commit()
    audit("LOGOUT", "session", "ALLOW", "Người dùng đăng xuất.")
    session.clear()
    flash("Bạn đã đăng xuất.", "success")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    courses = get_user_courses(g.user["id"])
    if g.user["role"] == "ADMIN":
        stats = {
            "users": db.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"],
            "documents": db.execute("SELECT COUNT(*) AS n FROM documents").fetchone()["n"],
            "sessions": db.execute("SELECT COUNT(*) AS n FROM app_sessions WHERE revoked_at IS NULL").fetchone()["n"],
            "denied": db.execute("SELECT COUNT(*) AS n FROM audit_logs WHERE result = 'DENY'").fetchone()["n"],
        }
    else:
        stats = None
    recent_logs = []
    if has_permission(g.user["role"], "audit.read"):
        recent_logs = db.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 6").fetchall()
    return render_template("dashboard.html", courses=courses, stats=stats, recent_logs=recent_logs)


@app.route("/documents")
@login_required
def documents():
    all_documents = get_db().execute(
        """SELECT d.*, c.code AS course_code, c.title AS course_title, u.display_name AS creator
           FROM documents d JOIN courses c ON c.id = d.course_id
           LEFT JOIN users u ON u.id = d.created_by ORDER BY d.id DESC"""
    ).fetchall()
    visible = [doc for doc in all_documents if can_read_document(g.user, doc)]
    return render_template("documents.html", documents=visible, hidden_count=len(all_documents) - len(visible))


@app.route("/documents/<int:document_id>")
@login_required
def document_detail(document_id: int):
    document = get_db().execute(
        """SELECT d.*, c.code AS course_code, c.title AS course_title, u.display_name AS creator
           FROM documents d JOIN courses c ON c.id = d.course_id
           LEFT JOIN users u ON u.id = d.created_by WHERE d.id = ?""",
        (document_id,),
    ).fetchone()
    if document is None:
        abort(404)
    allowed = can_read_document(g.user, document)
    audit("DOCUMENT_READ", f"document:{document_id}", "ALLOW" if allowed else "DENY", f"Học phần {document['course_code']}.")
    if not allowed:
        abort(403)
    return render_template("document_detail.html", document=document)


@app.route("/documents/upload", methods=["GET", "POST"])
@permission_required("document.upload")
def upload_document():
    courses = get_db().execute("SELECT * FROM courses ORDER BY code").fetchall()
    assigned_ids = {course["id"] for course in get_user_courses(g.user["id"])}
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        body = request.form.get("body", "").strip()
        try:
            course_id = int(request.form.get("course_id", "0"))
        except ValueError:
            course_id = 0
        course = get_db().execute("SELECT * FROM courses WHERE id = ?", (course_id,)).fetchone()
        if not title or not body or course is None:
            flash("Vui lòng nhập tiêu đề, nội dung và chọn học phần hợp lệ.", "danger")
        elif not can_upload_to_course(g.user, course_id):
            audit("DOCUMENT_UPLOAD", f"course:{course_id}", "DENY", "Không được phân công học phần này.")
            abort(403)
        else:
            cursor = get_db().execute(
                """INSERT INTO documents(title, course_id, body, created_by, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (title, course_id, body, g.user["id"], utc_now()),
            )
            get_db().commit()
            audit("DOCUMENT_UPLOAD", f"document:{cursor.lastrowid}", "ALLOW", f"Tải lên học phần {course['code']}.")
            flash("Đã tạo tài liệu.", "success")
            return redirect(url_for("documents"))
    return render_template("upload.html", courses=courses, assigned_ids=assigned_ids)


@app.post("/documents/<int:document_id>/delete")
@permission_required("document.delete")
def delete_document(document_id: int):
    document = get_db().execute("SELECT * FROM documents WHERE id = ?", (document_id,)).fetchone()
    if document is None:
        abort(404)
    get_db().execute("DELETE FROM documents WHERE id = ?", (document_id,))
    get_db().commit()
    audit("DOCUMENT_DELETE", f"document:{document_id}", "ALLOW", f"Đã xóa {document['title']}.")
    flash("Đã xóa tài liệu.", "success")
    return redirect(url_for("documents"))


@app.route("/profile")
@login_required
def profile():
    response = make_response(render_template("profile.html"))
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return response


@app.post("/profile/mfa/setup")
@login_required
def begin_mfa_setup():
    if g.user["mfa_enabled"] == 1:
        flash("Authenticator đã được bật cho tài khoản này.", "info")
        return redirect(url_for("profile"))
    # Keep the pending seed encrypted in SQLite until enrollment is confirmed.
    secret = pyotp.random_base32()
    get_db().execute(
        "INSERT OR REPLACE INTO pending_totp_setups(user_id, secret_encrypted, created_at) VALUES (?, ?, ?)",
        (g.user["id"], encrypt_totp_secret(secret), utc_now()),
    )
    get_db().commit()
    audit("MFA_SETUP_START", "totp-authenticator", "ALLOW", "Bắt đầu đăng ký Authenticator.")
    return redirect(url_for("mfa_setup"))


@app.route("/profile/mfa/setup", methods=["GET"])
@login_required
def mfa_setup():
    pending = get_db().execute(
        "SELECT secret_encrypted FROM pending_totp_setups WHERE user_id = ?", (g.user["id"],)
    ).fetchone()
    secret = decrypt_totp_secret(pending["secret_encrypted"]) if pending else None
    if not secret:
        return redirect(url_for("profile"))
    response = make_response(render_template("mfa_setup.html", secret=secret))
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return response


@app.get("/profile/mfa/qr.png")
@login_required
def mfa_setup_qr():
    pending = get_db().execute(
        "SELECT secret_encrypted FROM pending_totp_setups WHERE user_id = ?", (g.user["id"],)
    ).fetchone()
    secret = decrypt_totp_secret(pending["secret_encrypted"]) if pending else None
    if not secret:
        abort(404)
    provisioning_uri = pyotp.TOTP(secret, digits=6, interval=30).provisioning_uri(
        name=g.user["username"], issuer_name="University IAM Demo"
    )
    image = qrcode.make(provisioning_uri)
    output = io.BytesIO()
    image.save(output, format="PNG")
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "image/png"
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return response


@app.post("/profile/mfa/confirm")
@login_required
def confirm_mfa_setup():
    pending = get_db().execute(
        "SELECT secret_encrypted FROM pending_totp_setups WHERE user_id = ?", (g.user["id"],)
    ).fetchone()
    secret = decrypt_totp_secret(pending["secret_encrypted"]) if pending else None
    if not secret:
        flash("Phiên thiết lập Authenticator đã hết hạn. Hãy bắt đầu lại.", "warning")
        return redirect(url_for("profile"))

    submitted_code = request.form.get("otp", "")
    matched_counter = match_totp_counter(secret, submitted_code)
    if matched_counter is None:
        flash("OTP không hợp lệ. Hãy lấy mã hiện tại từ Microsoft Authenticator và thử lại.", "danger")
        return redirect(url_for("mfa_setup"))

    db = get_db()
    db.execute(
        "UPDATE users SET mfa_enabled = 1, mfa_secret_encrypted = ?, mfa_code_hash = NULL, mfa_last_counter = ? WHERE id = ?",
        (encrypt_totp_secret(secret), matched_counter, g.user["id"]),
    )
    db.execute("DELETE FROM pending_totp_setups WHERE user_id = ?", (g.user["id"],))
    db.commit()
    audit("MFA_ENABLE", "totp-authenticator", "ALLOW", "Đã đăng ký Authenticator thành công.")
    flash("Đã bật xác minh bằng Authenticator.", "success")
    return redirect(url_for("profile"))


@app.post("/profile/mfa/cancel")
@login_required
def cancel_mfa_setup():
    get_db().execute("DELETE FROM pending_totp_setups WHERE user_id = ?", (g.user["id"],))
    get_db().commit()
    flash("Đã hủy thiết lập Authenticator.", "info")
    return redirect(url_for("profile"))


@app.post("/profile/mfa/disable")
@login_required
def disable_demo_mfa():
    db = get_db()
    db.execute(
        "UPDATE users SET mfa_enabled = 0, mfa_code_hash = NULL, mfa_secret_encrypted = NULL, mfa_last_counter = -1 WHERE id = ?",
        (g.user["id"],),
    )
    db.execute("DELETE FROM pending_totp_setups WHERE user_id = ?", (g.user["id"],))
    db.commit()
    audit("MFA_DISABLE", "totp-authenticator", "ALLOW", "Tắt xác minh bằng Authenticator.")
    flash("Đã tắt xác minh bằng Authenticator.", "success")
    return redirect(url_for("profile"))


@app.route("/admin/users", methods=["GET", "POST"])
@permission_required("users.manage")
def admin_users():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        display_name = request.form.get("display_name", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "STUDENT")
        course_codes = [code.strip().upper() for code in request.form.get("courses", "").split(",") if code.strip()]
        valid_codes = {row["code"] for row in get_db().execute("SELECT code FROM courses").fetchall()}
        if not username or not display_name or len(password) < 3 or role not in ROLE_DESCRIPTIONS:
            flash("Hãy nhập đủ thông tin; mật khẩu phải có ít nhất 3 ký tự.", "danger")
        elif any(code not in valid_codes for code in course_codes):
            flash("Có mã học phần không tồn tại. Kiểm tra AI101, CS101, NET201.", "danger")
        else:
            try:
                cursor = get_db().execute(
                    """INSERT INTO users(username, display_name, password_hash, role, is_active, created_at)
                       VALUES (?, ?, ?, ?, 1, ?)""",
                    (username, display_name, generate_password_hash(password, method="scrypt"), role, utc_now()),
                )
                user_id = cursor.lastrowid
                for code in course_codes:
                    course = get_db().execute("SELECT id FROM courses WHERE code = ?", (code,)).fetchone()
                    get_db().execute("INSERT INTO user_courses(user_id, course_id) VALUES (?, ?)", (user_id, course["id"]))
                get_db().commit()
                audit("USER_CREATE", f"user:{username}", "ALLOW", f"Tạo tài khoản role={role}; courses={','.join(course_codes)}.")
                flash(f"Đã tạo tài khoản {username}.", "success")
                return redirect(url_for("admin_users"))
            except sqlite3.IntegrityError:
                get_db().rollback()
                flash("Tên đăng nhập đã tồn tại.", "danger")
    users = get_db().execute("SELECT * FROM users ORDER BY role, username").fetchall()
    courses = get_db().execute("SELECT * FROM courses ORDER BY code").fetchall()
    user_courses_map = {user["id"]: get_user_courses(user["id"]) for user in users}
    return render_template("admin_users.html", users=users, courses=courses, user_courses_map=user_courses_map)


@app.post("/admin/users/<int:user_id>/role")
@permission_required("users.manage")
def update_user_role(user_id: int):
    role = request.form.get("role", "")
    target = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    if role not in ROLE_DESCRIPTIONS:
        flash("Vai trò không hợp lệ.", "danger")
    elif target["id"] == g.user["id"] and role != "ADMIN":
        flash("Không thể tự hạ quyền tài khoản quản trị đang sử dụng.", "danger")
    else:
        get_db().execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
        get_db().commit()
        audit("USER_ROLE_CHANGE", f"user:{target['username']}", "ALLOW", f"{target['role']} -> {role}.")
        flash(f"Đã cập nhật vai trò của {target['username']}.", "success")
    return redirect(url_for("admin_users"))


@app.post("/admin/users/<int:user_id>/toggle")
@permission_required("users.manage")
def toggle_user(user_id: int):
    target = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    if target["id"] == g.user["id"]:
        flash("Không thể tự khóa tài khoản đang sử dụng.", "danger")
        return redirect(url_for("admin_users"))
    new_active = 0 if target["is_active"] else 1
    get_db().execute("UPDATE users SET is_active = ? WHERE id = ?", (new_active, user_id))
    if new_active == 0:
        get_db().execute(
            "UPDATE app_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (utc_now(), user_id),
        )
    get_db().commit()
    audit("USER_DISABLE" if new_active == 0 else "USER_ENABLE", f"user:{target['username']}", "ALLOW", "Tài khoản và các phiên liên quan đã được cập nhật.")
    flash(f"Đã {'kích hoạt' if new_active else 'khóa'} tài khoản {target['username']}.", "success")
    return redirect(url_for("admin_users"))


@app.post("/admin/users/<int:user_id>/courses")
@permission_required("users.manage")
def update_user_courses(user_id: int):
    target = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    codes = [code.strip().upper() for code in request.form.get("courses", "").split(",") if code.strip()]
    course_map = {row["code"]: row["id"] for row in get_db().execute("SELECT id, code FROM courses").fetchall()}
    if any(code not in course_map for code in codes):
        flash("Mã học phần không hợp lệ.", "danger")
        return redirect(url_for("admin_users"))
    get_db().execute("DELETE FROM user_courses WHERE user_id = ?", (user_id,))
    for code in sorted(set(codes)):
        get_db().execute("INSERT INTO user_courses(user_id, course_id) VALUES (?, ?)", (user_id, course_map[code]))
    get_db().commit()
    audit("USER_COURSES_CHANGE", f"user:{target['username']}", "ALLOW", f"Courses={','.join(sorted(set(codes)))}.")
    flash(f"Đã cập nhật học phần cho {target['username']}.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/roles", methods=["GET", "POST"])
@permission_required("roles.manage")
def admin_roles():
    if request.method == "POST":
        role = request.form.get("role", "")
        selected = set(request.form.getlist("permissions"))
        if role not in ROLE_DESCRIPTIONS or not selected.issubset(PERMISSIONS.keys()):
            flash("Dữ liệu vai trò hoặc permission không hợp lệ.", "danger")
        else:
            get_db().execute("DELETE FROM role_permissions WHERE role = ?", (role,))
            for permission in selected:
                get_db().execute(
                    "INSERT INTO role_permissions(role, permission) VALUES (?, ?)",
                    (role, permission),
                )
            get_db().commit()
            audit("ROLE_POLICY_UPDATE", f"role:{role}", "ALLOW", f"Permissions={','.join(sorted(selected))}.")
            flash(f"Đã lưu permission cho vai trò {role}.", "success")
        return redirect(url_for("admin_roles"))
    matrix = {
        role: {
            row["permission"]
            for row in get_db().execute("SELECT permission FROM role_permissions WHERE role = ?", (role,)).fetchall()
        }
        for role in ROLE_DESCRIPTIONS
    }
    return render_template("admin_roles.html", roles=ROLE_DESCRIPTIONS, permissions=PERMISSIONS, matrix=matrix)


@app.route("/admin/audit")
@permission_required("audit.read")
def admin_audit():
    logs = get_db().execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 250").fetchall()
    return render_template("admin_audit.html", logs=logs)


@app.route("/admin/sessions")
@permission_required("sessions.manage")
def admin_sessions():
    sessions = get_db().execute(
        """SELECT s.*, u.username, u.display_name, u.role
           FROM app_sessions s JOIN users u ON u.id = s.user_id
           WHERE s.revoked_at IS NULL ORDER BY s.last_seen DESC"""
    ).fetchall()
    return render_template("admin_sessions.html", sessions=sessions)


@app.post("/admin/sessions/<path:sid>/revoke")
@permission_required("sessions.manage")
def revoke_session(sid: str):
    target = get_db().execute(
        """SELECT s.*, u.username FROM app_sessions s JOIN users u ON u.id = s.user_id
           WHERE s.sid = ? AND s.revoked_at IS NULL""",
        (sid,),
    ).fetchone()
    if target is None:
        flash("Phiên không tồn tại hoặc đã bị thu hồi.", "warning")
    else:
        get_db().execute("UPDATE app_sessions SET revoked_at = ? WHERE sid = ?", (utc_now(), sid))
        get_db().commit()
        audit("SESSION_REVOKE", f"user:{target['username']}", "ALLOW", "Quản trị viên thu hồi một phiên đăng nhập.")
        flash(f"Đã thu hồi phiên của {target['username']}.", "success")
    return redirect(url_for("admin_sessions"))


@app.errorhandler(403)
def forbidden(_error):
    return render_template("error.html", code=403, message="Bạn không có quyền thực hiện thao tác này."), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template("error.html", code=404, message="Không tìm thấy tài nguyên."), 404


@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", code=400, message=getattr(error, "description", "Yêu cầu không hợp lệ.")), 400


init_db()

if __name__ == "__main__":
    # Local classroom demo only. Do not expose the Flask development server to the Internet.
    app.run(host="127.0.0.1", port=5000, debug=False)
