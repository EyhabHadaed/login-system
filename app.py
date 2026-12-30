import secrets
import sqlite3
from functools import wraps
from pathlib import Path

from flask import (
    Flask, abort, flash, g, redirect, render_template, request, session, url_for
)
from werkzeug.security import check_password_hash, generate_password_hash

# مجلد البيانات: فيه قاعدة البيانات والمفتاح السري، ولا يُرفع على GitHub
DATA_DIR = Path(__file__).parent / "instance"
DATA_DIR.mkdir(exist_ok=True)
DB_PATH = DATA_DIR / "users.db"
KEY_PATH = DATA_DIR / "secret.key"


def load_secret_key():
    """يقرأ المفتاح السري، أو ينشئ واحدا جديدا أول مرة."""
    if not KEY_PATH.exists():
        KEY_PATH.write_text(secrets.token_hex(32))
    return KEY_PATH.read_text()


app = Flask(__name__)
app.secret_key = load_secret_key()
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# نقارن به عندما لا يكون المستخدم موجودا، حتى لا يكشف وقت الرد ذلك
DUMMY_HASH = generate_password_hash("dummy-password")


# ---------- قاعدة البيانات ----------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def create_table():
    db = sqlite3.connect(DB_PATH)
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL
        )
        """
    )
    db.commit()
    db.close()


create_table()


# ---------- الحماية ----------

@app.before_request
def check_csrf():
    """يتأكد أن كل نموذج مرسل جاء من موقعنا نحن."""
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        saved = session.get("csrf_token", "")
        if not saved or not secrets.compare_digest(sent.encode(), saved.encode()):
            abort(400)


@app.context_processor
def add_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return {"csrf_token": session["csrf_token"]}


def login_required(view):
    """يمنع فتح الصفحة قبل تسجيل الدخول."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("سجّل دخولك أولا.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


# ---------- الصفحات ----------

@app.route("/")
@login_required
def home():
    return render_template("home.html", username=session["username"])


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        error = None
        if not 3 <= len(username) <= 30:
            error = "اسم المستخدم يجب أن يكون بين 3 و30 حرفا."
        elif len(password) < 8:
            error = "كلمة السر يجب أن تكون 8 أحرف على الأقل."
        elif password != confirm:
            error = "كلمتا السر غير متطابقتين."

        if error is None:
            try:
                db = get_db()
                # نحفظ الـ hash فقط، ولا نحفظ كلمة السر نفسها أبدا
                db.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
                db.commit()
            except sqlite3.IntegrityError:
                error = "اسم المستخدم محجوز، اختر اسما آخر."
            else:
                flash("تم إنشاء الحساب. سجّل دخولك الآن.", "success")
                return redirect(url_for("login"))

        flash(error, "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        stored_hash = user["password_hash"] if user else DUMMY_HASH
        password_ok = check_password_hash(stored_hash, password)

        if user and password_ok:
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("home"))

        # نفس الرسالة في الحالتين، حتى لا نكشف أي الأسماء مسجلة
        flash("اسم المستخدم أو كلمة السر غير صحيحة.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("تم تسجيل الخروج.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    # debug للتطوير على جهازك فقط
    app.run(debug=True)
