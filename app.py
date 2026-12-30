import io, secrets, sqlite3
from pathlib import Path
from flask import Flask, abort, flash, g, redirect, render_template, request, send_from_directory, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from flask_wtf import CSRFProtect
from PIL import Image, ImageOps
from werkzeug.security import check_password_hash, generate_password_hash

ALLOWED = {"png", "jpg", "jpeg", "pdf", "txt"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, session_token TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, stored_name TEXT NOT NULL, original_name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS shares(file_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY(file_id, user_id));
"""

class User(UserMixin):
    def __init__(self, row):
        self.id, self.email, self.token = row["id"], row["email"], row["session_token"]

    def get_id(self):  # changing the token on logout kills old cookies
        return f"{self.id}:{self.token}"

def create_app(data_dir="instance"):
    data = Path(data_dir).resolve()
    uploads = data / "uploads"
    uploads.mkdir(parents=True, exist_ok=True)
    key = data / "secret_key"
    if not key.exists():
        key.write_text(secrets.token_hex(32))
        key.chmod(0o600)
    app = Flask(__name__)
    app.config.update(SECRET_KEY=key.read_text(), MAX_CONTENT_LENGTH=5 * 1024 * 1024,
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
    CSRFProtect(app)
    limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")
    manager = LoginManager(app)
    manager.login_view = "login"
    manager.login_message = None

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(data / "app.db")
            g.db.row_factory = sqlite3.Row
        return g.db

    def query(sql, *args):
        with db():
            return db().execute(sql, args).fetchall()

    @app.teardown_appcontext
    def close(_):
        if "db" in g:
            g.pop("db").close()

    with app.app_context():
        db().executescript(SCHEMA)


    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @manager.user_loader
    def load_user(value):
        uid, _, token = value.partition(":")
        rows = query("SELECT * FROM users WHERE id=? AND session_token=?", uid, token)
        return User(rows[0]) if rows else None

    def owned(fid):
        rows = query("SELECT * FROM files WHERE id=? AND owner_id=?", fid, current_user.id)
        return rows[0] if rows else abort(404)

    @app.route("/register", methods=["GET", "POST"])
    @limiter.limit("5 per minute", methods=["POST"])
    def register():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if "@" not in email or len(password) < 10:
                flash("Enter an email and a password of at least 10 characters.")
            else:
                query("INSERT OR IGNORE INTO users(email, password_hash) VALUES(?, ?)", email, generate_password_hash(password))
                flash("If that email is new, your account is ready. Log in.")
                return redirect(url_for("login"))
        return render_template("auth.html", mode="register")

    @app.route("/login", methods=["GET", "POST"])
    @limiter.limit("5 per minute", methods=["POST"])
    def login():
        if request.method == "POST":
            rows = query("SELECT * FROM users WHERE email=?", request.form.get("email", "").strip().lower())
            if rows and check_password_hash(rows[0]["password_hash"], request.form.get("password", "")):
                session.clear()
                login_user(User(rows[0]))
                return redirect(url_for("index"))
            flash("Wrong email or password.")
        return render_template("auth.html", mode="login")

    @app.post("/logout")
    @login_required
    def logout():
        query("UPDATE users SET session_token=? WHERE id=?", secrets.token_hex(16), current_user.id)
        logout_user()
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def index():
        mine = query("SELECT f.*, group_concat(u.email, ', ') AS shared FROM files f LEFT JOIN shares s ON s.file_id=f.id LEFT JOIN users u ON u.id=s.user_id WHERE f.owner_id=? GROUP BY f.id", current_user.id)
        others = query("SELECT f.*, u.email AS owner FROM files f JOIN shares s ON s.file_id=f.id JOIN users u ON u.id=f.owner_id WHERE s.user_id=?", current_user.id)
        return render_template("files.html", mine=mine, others=others)

    @app.post("/upload")
    @limiter.limit("20 per minute")
    @login_required
    def upload():
        if query("SELECT count(*) AS n FROM files WHERE owner_id=?", current_user.id)[0]["n"] >= 100:
            flash("You have 100 files. Delete one to upload more.")
            return redirect(url_for("index"))
        f = request.files.get("file")
        name = Path(f.filename.replace("\\", "/")).name if f else ""
        name = "".join(c for c in name if c.isprintable())[-100:]
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if ext not in ALLOWED:
            flash("Allowed types: png, jpg, pdf, txt.")
            return redirect(url_for("index"))
        body = f.read()
        try:
            if ext in {"png", "jpg", "jpeg"}:
                image = Image.open(io.BytesIO(body), formats=["PNG", "JPEG"])
                if image.width * image.height > 25_000_000:  # check before decoding
                    raise ValueError
                image = ImageOps.exif_transpose(image)
                image.info.clear()  # drops location and other metadata
                out = io.BytesIO()
                image.save(out, "PNG" if ext == "png" else "JPEG")
                body = out.getvalue()
            elif ext == "pdf" and not body.startswith(b"%PDF-"):
                raise ValueError
            elif ext == "txt":
                body.decode("utf-8")
        except (OSError, ValueError, Image.DecompressionBombError):
            flash("The file content does not match its type.")
            return redirect(url_for("index"))
        stored = f"{secrets.token_hex(16)}.{ext}"
        (uploads / stored).write_bytes(body)
        query("INSERT INTO files(owner_id, stored_name, original_name) VALUES(?, ?, ?)", current_user.id, stored, name)
        return redirect(url_for("index"))

    @app.get("/download/<int:fid>")
    @login_required
    def download(fid):
        rows = query("SELECT * FROM files WHERE id=? AND (owner_id=? OR EXISTS(SELECT 1 FROM shares WHERE file_id=files.id AND user_id=?))", fid, current_user.id, current_user.id)
        if not rows:
            abort(404)
        return send_from_directory(uploads, rows[0]["stored_name"], as_attachment=True, download_name=rows[0]["original_name"])

    @app.post("/share/<int:fid>")
    @limiter.limit("20 per minute")
    @login_required
    def share(fid):
        owned(fid)
        rows = query("SELECT id FROM users WHERE email=?", request.form.get("email", "").strip().lower())
        if not rows:
            flash("No user with that email.")
        else:
            query("INSERT OR IGNORE INTO shares VALUES(?, ?)", fid, rows[0]["id"])
            flash("Shared.")
        return redirect(url_for("index"))

    @app.post("/delete/<int:fid>")
    @login_required
    def delete(fid):
        row = owned(fid)
        query("DELETE FROM shares WHERE file_id=?", fid)
        query("DELETE FROM files WHERE id=?", fid)
        (uploads / row["stored_name"]).unlink(missing_ok=True)
        return redirect(url_for("index"))

    return app

if __name__ == "__main__":
    from werkzeug.serving import WSGIRequestHandler
    WSGIRequestHandler.version_string = lambda self: "server"  # hide versions
    create_app().run(host="127.0.0.1", port=5000, debug=False)
