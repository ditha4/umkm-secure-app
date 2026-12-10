import os
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timedelta
from functools import wraps
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, jsonify, has_request_context
)
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

# Secret Management: semua kredensial diambil dari Environment Variable.
# Tidak ada password/secret yang ditulis langsung di source code.
# Jika variabel kosong, nilai acak dibuat saat start (aman, tidak bisa ditebak).
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
DATABASE_PATH = os.environ.get("DATABASE_PATH") or "umkm_secure.db"
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME") or "admin_indika"
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL") or "admin@umkm.id"
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD") or ""
DEMO_USER_PASSWORD = os.environ.get("DEMO_USER_PASSWORD") or ""

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",  # mitigasi CSRF dasar
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
)

UPLOAD_FOLDER = os.path.join("static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024


PAYMENT_METHODS = {"QRIS", "GoPay", "ShopeePay", "OVO", "DANA", "blu by BCA Digital"}
DELIVERY_TYPES = {"Dine-In (Pickup Counter)", "Delivery (Diantar Kurir)"}
ORDER_STATUSES = {"Sedang Diproses", "Siap Di-Pickup", "Diantar Kurir", "Selesai"}
CATEGORIES = {"Kue & Roti", "Minuman", "Paket Bundling"}

# Pembatasan percobaan login (anti brute-force, prinsip Zero Trust: verifikasi terus-menerus)
MAX_FAILED_LOGIN = 5
LOCKOUT_SECONDS = 300
_failed_logins = {}


def to_int(value, default=0, min_value=None, max_value=None):
    """Konversi aman ke int; nilai tidak valid -> default (mencegah HTTP 500)."""
    try:
        number = int(str(value).strip())
    except (ValueError, TypeError):
        return default
    if min_value is not None and number < min_value:
        return min_value
    if max_value is not None and number > max_value:
        return max_value
    return number


def to_float(value, default=0.0, min_value=None, max_value=None):
    try:
        number = float(str(value).strip())
    except (ValueError, TypeError):
        return default
    if min_value is not None and number < min_value:
        return min_value
    if max_value is not None and number > max_value:
        return max_value
    return number


def is_locked(key):
    entry = _failed_logins.get(key)
    if not entry:
        return False
    count, first_ts = entry
    if time.time() - first_ts > LOCKOUT_SECONDS:
        _failed_logins.pop(key, None)
        return False
    return count >= MAX_FAILED_LOGIN


def register_failed_login(key):
    count, first_ts = _failed_logins.get(key, (0, time.time()))
    if time.time() - first_ts > LOCKOUT_SECONDS:
        count, first_ts = 0, time.time()
    _failed_logins[key] = (count + 1, first_ts)


@app.after_request
def set_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def get_db():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def log_audit(actor, role, action, endpoint, status, detail=""):
    try:
        conn = get_db()
        ip_addr = (request.remote_addr if has_request_context() else None) or "127.0.0.1"
        conn.execute(
            """
            INSERT INTO audit_logs (timestamp, actor, role, action, endpoint, ip_address, status, detail)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                actor or "anonymous",
                role or "GUEST",
                action,
                endpoint,
                ip_addr,
                status,
                detail,
            ),
        )
        conn.commit()
        conn.close()
    except Exception as exc:
        print(f"[AUDIT LOG ERROR] {exc}")


def init_db():
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    db_dir = os.path.dirname(DATABASE_PATH)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    conn = get_db()
    cur = conn.cursor()

    # Tabel Users (RBAC: ADMIN vs USER + Kategori: Reguler / Member)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            contact TEXT UNIQUE NOT NULL,
            address TEXT DEFAULT 'Purwakarta, Jawa Barat',
            birth_date TEXT,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'USER',
            tier TEXT NOT NULL DEFAULT 'Reguler',
            auth_provider TEXT NOT NULL DEFAULT 'Email/HP',
            created_at TEXT NOT NULL
        )
    """)

    # Tabel Produk Katalog (Terlaris, Rating Tertinggi, Paket Bundling)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'Kue & Roti',
            price INTEGER NOT NULL,
            stock INTEGER NOT NULL,
            rating REAL NOT NULL DEFAULT 4.8,
            sold_count INTEGER NOT NULL DEFAULT 50,
            is_bestseller INTEGER NOT NULL DEFAULT 0,
            image_url TEXT NOT NULL,
            description TEXT
        )
    """)

    # Tabel Voucher Diskon
    cur.execute("""
        CREATE TABLE IF NOT EXISTS vouchers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            title TEXT NOT NULL,
            discount_amount INTEGER NOT NULL,
            min_spend INTEGER NOT NULL,
            target_tier TEXT NOT NULL DEFAULT 'Semua',
            description TEXT
        )
    """)

    # Tabel Klaim Voucher Pelanggan
    cur.execute("""
        CREATE TABLE IF NOT EXISTS user_vouchers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            voucher_code TEXT NOT NULL,
            claimed_at TEXT NOT NULL,
            UNIQUE(username, voucher_code)
        )
    """)

    # Tabel Pesanan / Transaksi
    cur.execute("""
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_code TEXT UNIQUE NOT NULL,
            queue_number TEXT NOT NULL DEFAULT '041',
            customer_name TEXT NOT NULL,
            username TEXT NOT NULL,
            product_name TEXT NOT NULL,
            qty INTEGER NOT NULL,
            delivery_type TEXT NOT NULL,
            delivery_address TEXT DEFAULT '-',
            payment_method TEXT NOT NULL DEFAULT 'QRIS',
            transaction_id TEXT NOT NULL,
            voucher_code TEXT,
            discount_amount INTEGER NOT NULL DEFAULT 0,
            total_price INTEGER NOT NULL,
            pickup_estimate TEXT DEFAULT '-',
            status TEXT NOT NULL DEFAULT 'Sedang Diproses',
            created_at TEXT NOT NULL
        )
    """)

    # Tabel Security Audit Log
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            status TEXT NOT NULL,
            detail TEXT
        )
    """)

    # Seed Admin (password dari environment variable ADMIN_PASSWORD)
    if not cur.execute("SELECT id FROM users WHERE username = ?", (ADMIN_USERNAME,)).fetchone():
        admin_password = ADMIN_PASSWORD
        if not admin_password:
            admin_password = secrets.token_urlsafe(12)
            print("=" * 60)
            print("[SETUP] ADMIN_PASSWORD belum di-set. Password acak dibuat:")
            print(f"[SETUP] username={ADMIN_USERNAME}  password={admin_password}")
            print("[SETUP] Set ADMIN_PASSWORD di .env agar tetap sama tiap deploy.")
            print("=" * 60)
        cur.execute(
            """
            INSERT INTO users (full_name, username, contact, address, birth_date, password_hash, role, tier, auth_provider, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'ADMIN', 'Member', 'System Env', ?)
            """,
            ("Administrator UMKM", ADMIN_USERNAME, ADMIN_EMAIL, "Outlet Utama Dapur Indika, Purwakarta", "1995-05-12", generate_password_hash(admin_password), datetime.now().strftime("%Y-%m-%d")),
        )

    # Seed Pelanggan Demo (Member & Reguler)
    # Password demo diambil dari env DEMO_USER_PASSWORD; jika kosong, user demo tidak dibuat.
    demo_users = [
        ("Indhika", "indhika", "0896-5544-3322", "Sadang, Purwakarta", "2001-08-17", DEMO_USER_PASSWORD, "USER", "Member", "Email/HP"),
        ("Rian Maulana", "rian_maulana", "0821-1122-3344", "Jl. Ipik Gandamanah, Purwakarta", "2000-03-21", DEMO_USER_PASSWORD, "USER", "Reguler", "Email/HP"),
        ("Fadila Mumtaza", "fadila_m", "0857-9876-5432", "Perum Bukit Indah, Sukatani", "2002-11-05", DEMO_USER_PASSWORD, "USER", "Member", "Email/HP"),
    ]
    for u in (demo_users if DEMO_USER_PASSWORD else []):
        if not cur.execute("SELECT id FROM users WHERE username = ?", (u[1],)).fetchone():
            cur.execute(
                """
                INSERT INTO users (full_name, username, contact, address, birth_date, password_hash, role, tier, auth_provider, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (u[0], u[1], u[2], u[3], u[4], generate_password_hash(u[5]), u[6], u[7], u[8], datetime.now().strftime("%Y-%m-%d")),
            )

    # Seed Voucher Diskon (Reguler & Member)
    if cur.execute("SELECT COUNT(*) FROM vouchers").fetchone()[0] == 0:
        vouchers_data = [
            ("REGULER5RB", "Diskon Reguler Hemat Rp 5.000", 5000, 15000, "Reguler", "Tersedia untuk kategori Reguler & Member (Min. belanja Rp 15.000)."),
            ("HEMAT10RB", "Voucher Harian Semua Kategori Rp 10.000", 10000, 30000, "Semua", "Potongan Rp 10.000 untuk semua kategori pelanggan (Min. belanja Rp 30.000)."),
            ("MEMBER15RB", "Voucher Eksklusif Member Rp 15.000", 15000, 35000, "Member", "Khusus kategori Member! Potongan Rp 15.000 untuk semua menu & bundling."),
            ("VIPMEMBER25", "Voucher Prioritas Member Rp 25.000", 25000, 60000, "Member", "Khusus kategori Member untuk pembelian Paket Bundling atau Kue Toples."),
        ]
        cur.executemany(
            "INSERT INTO vouchers (code, title, discount_amount, min_spend, target_tier, description) VALUES (?, ?, ?, ?, ?, ?)",
            vouchers_data,
        )

    # Seed Produk (Terlaris, Rating Tertinggi, Paket Bundling)
    if cur.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
        initial_products = [
            ("Brownies Cokelat Lumer", "Kue & Roti", 35000, 18, 4.9, 340, 1, "https://images.unsplash.com/photo-1606313564200-e75d5e30476c?auto=format&fit=crop&w=600&q=80", "Terlaris #1! Fudgy brownies panggang dengan lelehan dark chocolate premium."),
            ("Es Kopi Susu Gula Aren", "Minuman", 18000, 40, 4.9, 412, 1, "https://images.unsplash.com/photo-1517701550927-30cf4ba1dba5?auto=format&fit=crop&w=600&q=80", "Minuman terlaris! Espresso house blend dipadu susu segar dan gula aren."),
            ("Paket Bundling Santai Sore (Brownies + 2 Es Kopi)", "Paket Bundling", 62000, 15, 5.0, 285, 1, "https://images.unsplash.com/photo-1495474472287-4d71bcdd2085?auto=format&fit=crop&w=600&q=80", "Hemat Rp 9.000! 1 Box Brownies Cokelat Lumer + 2 Cup Es Kopi Susu Gula Aren."),
            ("Paket Bundling Duo Manis (Chocolate Donut + Matcha Latte)", "Paket Bundling", 34000, 22, 4.9, 210, 1, "https://images.unsplash.com/photo-1533910534207-90f31029a78e?auto=format&fit=crop&w=600&q=80", "Kombinasi favorit: 1 Chocolate Donut empuk + 1 Iced Matcha Latte."),
            ("Paket Bundling Keluarga (Nastar + Bolu Pandan + 2 Minuman)", "Paket Bundling", 105000, 10, 4.8, 130, 0, "https://images.unsplash.com/photo-1555507036-ab1f4038808a?auto=format&fit=crop&w=600&q=80", "Paket lengkap sajian kue & minuman untuk acara keluarga atau hantaran spesial."),
            ("Chocolate Donut", "Kue & Roti", 17000, 30, 4.8, 260, 1, "https://images.unsplash.com/photo-1551024601-bec78aea704b?auto=format&fit=crop&w=600&q=80", "Donat kentang empuk berlapis cokelat pekat dan taburan meses melimpah."),
            ("Bolu Pandan Lembut", "Kue & Roti", 25000, 15, 4.7, 145, 0, "https://images.unsplash.com/photo-1563729784474-d77dbb933a9e?auto=format&fit=crop&w=600&q=80", "Sponge cake pandan hijau wangi daun suji asli bertekstur lembut."),
            ("Kue Nastar Butter (Toples)", "Kue & Roti", 60000, 10, 4.9, 190, 0, "https://images.unsplash.com/photo-1618923850107-d1a234d7a73a?auto=format&fit=crop&w=600&q=80", "Kue kering nastar butter keemasan dengan isian selai nanas madu."),
            ("Iced Matcha Latte", "Minuman", 22000, 32, 4.8, 230, 0, "https://images.unsplash.com/photo-1515823064-d6e0c04616a7?auto=format&fit=crop&w=600&q=80", "Pure ceremonial Uji matcha dengan fresh milk dingin."),
        ]
        cur.executemany(
            "INSERT INTO products (name, category, price, stock, rating, sold_count, is_bestseller, image_url, description) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            initial_products,
        )

    # Seed Pesanan Contoh
    if cur.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 0:
        sample_orders = [
            ("SF-202603", "041", "Indhika", "indhika", "Chocolate Donut", 1, "Dine-In (Pickup Counter)", "Pickup di Counter Outlet Utama", "QRIS", "349325518-1796379041", "-", 0, 17000, "17:30 - 17:40", "Sedang Diproses", datetime.now().strftime("%Y-%m-%d %H:%M")),
            ("SF-202602", "040", "Rian Maulana", "rian_maulana", "Paket Bundling Santai Sore", 1, "Delivery (Diantar Kurir)", "Jl. Ipik Gandamanah No. 45, Purwakarta", "GoPay", "349325518-1796378820", "HEMAT10RB", 10000, 52000, "-", "Diantar Kurir", (datetime.now() - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M")),
            ("SF-202601", "039", "Fadila Mumtaza", "fadila_m", "Brownies Cokelat Lumer", 2, "Delivery (Diantar Kurir)", "Perum Bukit Indah Blok C2, Sukatani", "DANA", "349325518-1796378102", "MEMBER15RB", 15000, 55000, "-", "Selesai", (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d %H:%M")),
        ]
        cur.executemany(
            """
            INSERT INTO orders (order_code, queue_number, customer_name, username, product_name, qty, delivery_type, delivery_address, payment_method, transaction_id, voucher_code, discount_amount, total_price, pickup_estimate, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            sample_orders,
        )

    conn.commit()
    conn.close()


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            log_audit("anonymous", "GUEST", "UNAUTHENTICATED_ACCESS", request.path, "DENIED", "Akses ditolak karena belum login")
            flash("Silakan login terlebih dahulu untuk mengakses halaman ini.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            log_audit("anonymous", "GUEST", "ADMIN_ACCESS_NO_SESSION", request.path, "DENIED", "Percobaan akses /admin tanpa sesi")
            return redirect(url_for("login"))
        if session.get("role") != "ADMIN":
            log_audit(session.get("username"), session.get("role"), "PRIVILEGE_ESCALATION_ATTEMPT", request.path, "DENIED (403)", "Role USER mencoba mengakses endpoint khusus ADMIN")
            return render_template("access_denied.html"), 403
        return f(*args, **kwargs)
    return decorated


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("admin_dashboard") if session.get("role") == "ADMIN" else url_for("user_dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        contact = request.form.get("contact", "").strip()
        password = request.form.get("password", "").strip()
        day = request.form.get("day", "01")
        month = request.form.get("month", "01")
        year = request.form.get("year", "2000")
        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip().lower()
        address = request.form.get("address", "Purwakarta, Jawa Barat").strip()

        if not contact or not password or not full_name or not username:
            flash("Semua kolom wajib diisi untuk mendaftar.", "danger")
            return render_template("register.html")

        if len(password) < 8:
            flash("Kata sandi minimal 8 karakter.", "danger")
            return render_template("register.html")

        try:
            datetime.strptime(f"{year}-{month}-{day}", "%Y-%m-%d")
        except ValueError:
            flash("Tanggal lahir tidak valid.", "danger")
            return render_template("register.html")

        birth_date = f"{year}-{month}-{day}"
        conn = get_db()
        try:
            conn.execute(
                """
                INSERT INTO users (full_name, username, contact, address, birth_date, password_hash, role, tier, auth_provider, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'USER', 'Reguler', 'Email/HP', ?)
                """,
                (full_name, username, contact, address, birth_date, generate_password_hash(password), datetime.now().strftime("%Y-%m-%d")),
            )
            conn.commit()
            log_audit(username, "USER", "USER_REGISTER", "/register", "SUCCESS", f"Registrasi pelanggan baru: {full_name}")
            flash("Registrasi berhasil! Silakan login.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username atau Email/Nomor HP sudah terdaftar.", "danger")
        finally:
            conn.close()
    return render_template("register.html")


@app.route("/register/google", methods=["POST"])
def register_google():
    google_email = request.form.get("google_email", "member.google@gmail.com").strip()
    base_user = google_email.split("@")[0].replace(".", "_")
    username = f"{base_user}_{uuid.uuid4().hex[:4]}"
    full_name = base_user.replace("_", " ").title()

    # Simulasi OAuth: password acak per akun (bukan password statis di source code)
    temp_password = secrets.token_urlsafe(9)
    conn = get_db()
    try:
        conn.execute(
            """
            INSERT INTO users (full_name, username, contact, address, birth_date, password_hash, role, tier, auth_provider, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'USER', 'Reguler', 'Google OAuth', ?)
            """,
            (full_name, username, google_email, "Purwakarta, Jawa Barat", "2000-01-01", generate_password_hash(temp_password), datetime.now().strftime("%Y-%m-%d")),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        flash("Akun dengan email Google ini sudah terdaftar. Silakan login.", "warning")
        return redirect(url_for("login"))
    finally:
        conn.close()

    log_audit(username, "USER", "GOOGLE_OAUTH_REGISTER", "/register/google", "SUCCESS", f"Akun Google ({google_email}) terdaftar")
    flash(f"Akun Google terdaftar! Username: {username} | Password sementara: {temp_password} (catat sekarang)", "success")
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "").strip()
        portal_mode = "ADMIN" if request.form.get("portal_mode") == "ADMIN" else "USER"

        lock_key = f"{identifier.lower()}|{request.remote_addr}"
        if is_locked(lock_key):
            log_audit(identifier, "UNKNOWN", "LOGIN_LOCKED", "/login", "DENIED", "Terlalu banyak percobaan login gagal")
            flash("Terlalu banyak percobaan gagal. Coba lagi dalam 5 menit.", "danger")
            return render_template("login.html", portal_mode=portal_mode), 429

        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username = ? OR contact = ?", (identifier, identifier)).fetchone()
        conn.close()

        if not user or not check_password_hash(user["password_hash"], password):
            register_failed_login(lock_key)
            log_audit(identifier, "UNKNOWN", "LOGIN_FAILED", "/login", "DENIED", "Username tidak ditemukan atau password salah")
            flash("Login ditolak: Nama pengguna atau kata sandi salah.", "danger")
            return render_template("login.html", portal_mode=portal_mode)

        if portal_mode == "ADMIN" and user["role"] != "ADMIN":
            log_audit(user["username"], user["role"], "ADMIN_PORTAL_REJECTED", "/login", "DENIED", "Akun USER mencoba login melalui Portal Admin")
            flash("Akses Ditolak: Akun Anda tidak memiliki hak akses Administrator.", "danger")
            return render_template("login.html", portal_mode="ADMIN")

        _failed_logins.pop(lock_key, None)
        session.clear()  # cegah session fixation
        session.permanent = True
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["full_name"] = user["full_name"]
        session["role"] = user["role"]
        session["tier"] = user["tier"]

        log_audit(user["username"], user["role"], "LOGIN_SUCCESS", "/login", "SUCCESS", f"Login berhasil sebagai {user['role']} ({user['tier']})")
        return redirect(url_for("admin_dashboard") if user["role"] == "ADMIN" else url_for("user_dashboard"))

    return render_template("login.html", portal_mode="ADMIN" if request.args.get("mode") == "ADMIN" else "USER")


@app.route("/logout")
def logout():
    log_audit(session.get("username", "anonymous"), session.get("role", "GUEST"), "LOGOUT", "/logout", "SUCCESS", "Sesi diakhiri")
    session.clear()
    flash("Anda telah keluar dari sistem.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def user_dashboard():
    conn = get_db()
    user_info = conn.execute("SELECT * FROM users WHERE username = ?", (session["username"],)).fetchone()
    user_tier = user_info["tier"] if user_info else "Reguler"
    session["tier"] = user_tier

    filter_type = request.args.get("filter", "Semua")
    if filter_type == "Terlaris":
        products = conn.execute("SELECT * FROM products WHERE is_bestseller = 1 ORDER BY sold_count DESC").fetchall()
    elif filter_type == "Rating Tertinggi":
        products = conn.execute("SELECT * FROM products ORDER BY rating DESC, sold_count DESC").fetchall()
    elif filter_type in ["Kue & Roti", "Minuman", "Paket Bundling"]:
        products = conn.execute("SELECT * FROM products WHERE category = ? ORDER BY id DESC", (filter_type,)).fetchall()
    else:
        products = conn.execute("SELECT * FROM products ORDER BY is_bestseller DESC, id ASC").fetchall()

    bestsellers = conn.execute("SELECT * FROM products WHERE is_bestseller = 1 ORDER BY sold_count DESC LIMIT 3").fetchall()
    top_rated = conn.execute("SELECT * FROM products ORDER BY rating DESC, sold_count DESC LIMIT 3").fetchall()
    bundlings = conn.execute("SELECT * FROM products WHERE category = 'Paket Bundling' ORDER BY id ASC").fetchall()

    all_vouchers = conn.execute("SELECT * FROM vouchers ORDER BY discount_amount ASC").fetchall()
    claimed_rows = conn.execute("SELECT voucher_code FROM user_vouchers WHERE username = ?", (session["username"],)).fetchall()
    claimed_codes = [r["voucher_code"] for r in claimed_rows]

    claimed_vouchers = conn.execute(
        """
        SELECT v.* FROM vouchers v
        JOIN user_vouchers uv ON v.code = uv.voucher_code
        WHERE uv.username = ?
        """,
        (session["username"],),
    ).fetchall()

    my_orders = conn.execute("SELECT * FROM orders WHERE username = ? ORDER BY id DESC", (session["username"],)).fetchall()
    conn.close()

    return render_template(
        "user_dashboard.html",
        user_info=user_info,
        user_tier=user_tier,
        products=products,
        bestsellers=bestsellers,
        top_rated=top_rated,
        bundlings=bundlings,
        all_vouchers=all_vouchers,
        claimed_codes=claimed_codes,
        claimed_vouchers=claimed_vouchers,
        my_orders=my_orders,
        active_filter=filter_type,
    )


@app.route("/user/tier/upgrade", methods=["POST"])
@login_required
def toggle_user_tier():
    new_tier = request.form.get("tier", "Member")
    if new_tier not in ["Reguler", "Member"]:
        new_tier = "Reguler"
    conn = get_db()
    conn.execute("UPDATE users SET tier = ? WHERE username = ?", (new_tier, session["username"]))
    conn.commit()
    conn.close()
    session["tier"] = new_tier
    log_audit(session["username"], session["role"], "CHANGE_TIER", "/user/tier/upgrade", "SUCCESS", f"Kategori akun -> {new_tier}")
    flash(f"Kategori pelanggan Anda sekarang: {new_tier}!", "success")
    return redirect(url_for("user_dashboard"))


@app.route("/voucher/claim", methods=["POST"])
@login_required
def claim_voucher():
    voucher_code = request.form.get("voucher_code", "").strip()
    conn = get_db()
    user_info = conn.execute("SELECT tier FROM users WHERE username = ?", (session["username"],)).fetchone()
    user_tier = user_info["tier"] if user_info else "Reguler"

    voucher = conn.execute("SELECT * FROM vouchers WHERE code = ?", (voucher_code,)).fetchone()
    if not voucher:
        conn.close()
        flash("Voucher tidak ditemukan.", "danger")
        return redirect(url_for("user_dashboard"))

    if voucher["target_tier"] == "Member" and user_tier != "Member":
        conn.close()
        flash("Voucher ini eksklusif untuk kategori Member! Silakan aktifkan kategori Member terlebih dahulu.", "danger")
        return redirect(url_for("user_dashboard"))

    try:
        conn.execute(
            "INSERT INTO user_vouchers (username, voucher_code, claimed_at) VALUES (?, ?, ?)",
            (session["username"], voucher_code, datetime.now().strftime("%Y-%m-%d %H:%M")),
        )
        conn.commit()
        log_audit(session["username"], session["role"], "CLAIM_VOUCHER", "/voucher/claim", "SUCCESS", f"Klaim voucher {voucher_code}")
        flash(f"Voucher {voucher_code} (Potongan Rp {voucher['discount_amount']:,}) berhasil diklaim!", "success")
    except sqlite3.IntegrityError:
        flash(f"Voucher {voucher_code} sudah pernah Anda klaim.", "warning")
    finally:
        conn.close()
    return redirect(url_for("user_dashboard"))


@app.route("/order/create", methods=["POST"])
@login_required
def create_order():
    product_id = to_int(request.form.get("product_id"), 0)
    qty = to_int(request.form.get("qty", 1), 1, 1, 99)  # tolak qty negatif/nol/non-angka
    delivery_type = request.form.get("delivery_type", "Dine-In (Pickup Counter)")
    delivery_address = request.form.get("delivery_address", "").strip()[:200]
    payment_method = request.form.get("payment_method", "QRIS")
    voucher_code = request.form.get("voucher_code", "-").strip()

    if delivery_type not in DELIVERY_TYPES:
        delivery_type = "Dine-In (Pickup Counter)"
    if payment_method not in PAYMENT_METHODS:
        payment_method = "QRIS"

    conn = get_db()
    user_info = conn.execute("SELECT * FROM users WHERE username = ?", (session["username"],)).fetchone()
    product = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()

    if not product or product["stock"] < qty:
        conn.close()
        flash("Stok produk tidak mencukupi atau tidak ditemukan.", "danger")
        return redirect(url_for("user_dashboard"))

    if "Delivery" in delivery_type:
        if not delivery_address:
            delivery_address = user_info["address"] if user_info and user_info["address"] else "Purwakarta, Jawa Barat"
    else:
        delivery_address = "Pickup di Counter Outlet Dapur Indika"

    subtotal = product["price"] * qty
    discount = 0
    applied_voucher = "-"

    if voucher_code and voucher_code != "-":
        claimed = conn.execute(
            "SELECT * FROM user_vouchers WHERE username = ? AND voucher_code = ?",
            (session["username"], voucher_code),
        ).fetchone()
        v_obj = conn.execute("SELECT * FROM vouchers WHERE code = ?", (voucher_code,)).fetchone()
        if claimed and v_obj:
            if v_obj["target_tier"] == "Member" and user_info["tier"] != "Member":
                conn.close()
                flash("Voucher ini eksklusif untuk kategori Member.", "danger")
                return redirect(url_for("user_dashboard"))
            if subtotal >= v_obj["min_spend"]:
                discount = v_obj["discount_amount"]
                applied_voucher = voucher_code
            else:
                conn.close()
                flash(f"Minimal belanja voucher {voucher_code} adalah Rp {v_obj['min_spend']:,}.", "danger")
                return redirect(url_for("user_dashboard"))

    total_price = max(0, subtotal - discount)
    order_code = f"SF-{datetime.now().strftime('%y%m')}{uuid.uuid4().hex[:3].upper()}"
    queue_number = f"{uuid.uuid4().int % 899 + 100:03d}"
    transaction_id = f"349325518-{uuid.uuid4().int % 10000000000:010d}"

    now_dt = datetime.now()
    est_start = (now_dt + timedelta(minutes=15)).strftime("%H:%M")
    est_end = (now_dt + timedelta(minutes=25)).strftime("%H:%M")
    pickup_estimate = f"{est_start} - {est_end}" if "Dine-In" in delivery_type else "Estimasi 30-45 menit"

    conn.execute(
        """
        INSERT INTO orders (
            order_code, queue_number, customer_name, username, product_name, qty,
            delivery_type, delivery_address, payment_method, transaction_id,
            voucher_code, discount_amount, total_price, pickup_estimate, status, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Sedang Diproses', ?)
        """,
        (
            order_code, queue_number, session["full_name"], session["username"],
            product["name"], qty, delivery_type, delivery_address, payment_method,
            transaction_id, applied_voucher, discount, total_price, pickup_estimate,
            now_dt.strftime("%Y-%m-%d %H:%M"),
        ),
    )
    conn.execute("UPDATE products SET stock = stock - ?, sold_count = sold_count + ? WHERE id = ? AND stock >= ?", (qty, qty, product_id, qty))
    conn.commit()
    conn.close()

    log_audit(session["username"], session["role"], "CREATE_ORDER", "/order/create", "SUCCESS", f"Order {order_code} | {payment_method} | {delivery_type}")
    flash(f"Pembayaran via {payment_method} berhasil! Nomor Order Anda: #{queue_number} ({order_code}).", "success")
    return redirect(url_for("user_dashboard"))


@app.route("/admin")
@admin_required
def admin_dashboard():
    conn = get_db()
    products = conn.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    customers = conn.execute("SELECT * FROM users WHERE role = 'USER' ORDER BY id DESC").fetchall()
    orders = conn.execute("SELECT * FROM orders ORDER BY id DESC").fetchall()
    audit_logs = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 30").fetchall()

    total_revenue = sum(o["total_price"] for o in orders)
    total_orders = len(orders)
    total_stock = sum(p["stock"] for p in products)
    total_members = len(customers)

    sales_chart = {
        "week": {"labels": ["Sen", "Sel", "Rab", "Kam", "Jum", "Sab", "Min"], "values": [420000, 510000, 390000, 640000, 780000, 950000, 860000 + total_revenue]},
        "month": {"labels": ["Minggu 1", "Minggu 2", "Minggu 3", "Minggu 4"], "values": [3250000, 4120000, 3890000, 4550000 + total_revenue]},
    }
    conn.close()

    return render_template(
        "admin_dashboard.html",
        products=products, customers=customers, orders=orders, audit_logs=audit_logs,
        total_revenue=total_revenue, total_orders=total_orders, total_stock=total_stock,
        total_members=total_members, sales_chart=sales_chart,
    )


@app.route("/admin/customer/tier/<int:user_id>", methods=["POST"])
@admin_required
def admin_update_customer_tier(user_id):
    new_tier = request.form.get("tier", "Reguler")
    if new_tier not in ["Reguler", "Member"]:
        new_tier = "Reguler"
    conn = get_db()
    cust = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
    if cust:
        conn.execute("UPDATE users SET tier = ? WHERE id = ?", (new_tier, user_id))
        conn.commit()
        log_audit(session["username"], "ADMIN", "UPDATE_CUSTOMER_TIER", f"/admin/customer/tier/{user_id}", "SUCCESS", f"Pelanggan {cust['username']} -> {new_tier}")
        flash(f"Kategori pelanggan {cust['username']} diperbarui menjadi {new_tier}.", "success")
    conn.close()
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/customer/edit/<int:user_id>", methods=["POST"])
@admin_required
def admin_edit_customer(user_id):
    full_name = request.form.get("full_name", "").strip()[:100]
    contact = request.form.get("contact", "").strip()[:100]
    address = request.form.get("address", "").strip()[:200]
    new_tier = request.form.get("tier", "Reguler")
    if new_tier not in ["Reguler", "Member"]:
        new_tier = "Reguler"

    if not full_name or not contact or not address:
        flash("Nama pelanggan, kontak, dan alamat tidak boleh kosong.", "danger")
        return redirect(url_for("admin_dashboard"))

    conn = get_db()
    cust = conn.execute("SELECT * FROM users WHERE id = ? AND role = 'USER'", (user_id,)).fetchone()
    if cust:
        try:
            conn.execute(
                "UPDATE users SET full_name = ?, contact = ?, address = ?, tier = ? WHERE id = ?",
                (full_name, contact, address, new_tier, user_id),
            )
            conn.commit()
            log_audit(
                session["username"],
                "ADMIN",
                "UPDATE_CUSTOMER_INFO",
                f"/admin/customer/edit/{user_id}",
                "SUCCESS",
                f"Memperbarui data pelanggan {cust['username']} (Kontak/Alamat/Kategori)",
            )
            flash(f"Data pelanggan '{full_name}' berhasil diperbarui.", "success")
        except sqlite3.IntegrityError:
            flash("Gagal memperbarui: Nomor kontak/email sudah digunakan akun lain.", "danger")
    conn.close()
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/customer/delete/<int:user_id>", methods=["POST"])
@admin_required
def admin_delete_customer(user_id):
    conn = get_db()
    cust = conn.execute("SELECT username, full_name FROM users WHERE id = ? AND role = 'USER'", (user_id,)).fetchone()
    if cust:
        conn.execute("DELETE FROM user_vouchers WHERE username = ?", (cust["username"],))
        conn.execute("DELETE FROM users WHERE id = ? AND role = 'USER'", (user_id,))
        conn.commit()
        log_audit(
            session["username"],
            "ADMIN",
            "DELETE_CUSTOMER",
            f"/admin/customer/delete/{user_id}",
            "SUCCESS",
            f"Menghapus akun pelanggan: {cust['full_name']} ({cust['username']})",
        )
        flash(f"Akun pelanggan '{cust['full_name']}' telah dihapus.", "info")
    conn.close()
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/product/add", methods=["POST"])
@admin_required
def admin_add_product():
    name = request.form.get("name", "").strip()
    category = request.form.get("category", "Kue & Roti")
    if category not in CATEGORIES:
        category = "Kue & Roti"
    price = to_int(request.form.get("price"), 0, 0, 100_000_000)
    stock = to_int(request.form.get("stock"), 0, 0, 100_000)
    rating = to_float(request.form.get("rating", 4.8), 4.8, 0, 5)
    if not name:
        flash("Nama produk wajib diisi.", "danger")
        return redirect(url_for("admin_dashboard"))
    is_bestseller = 1 if request.form.get("is_bestseller") == "1" else 0
    description = request.form.get("description", "Produk unggulan UMKM Dapur Indika.")
    image_url = request.form.get("preset_image", "").strip() or "https://images.unsplash.com/photo-1606313564200-e75d5e30476c?auto=format&fit=crop&w=600&q=80"

    file = request.files.get("photo")
    if file and file.filename and allowed_file(file.filename):
        ext = file.filename.rsplit(".", 1)[1].lower()
        safe_name = f"{uuid.uuid4().hex}.{ext}"
        file.save(os.path.join(app.config["UPLOAD_FOLDER"], safe_name))
        image_url = f"/static/uploads/{safe_name}"

    conn = get_db()
    conn.execute(
        "INSERT INTO products (name, category, price, stock, rating, sold_count, is_bestseller, image_url, description) VALUES (?, ?, ?, ?, ?, 10, ?, ?, ?)",
        (name, category, price, stock, rating, is_bestseller, image_url, description),
    )
    conn.commit()
    conn.close()

    log_audit(session["username"], "ADMIN", "ADD_PRODUCT", "/admin/product/add", "SUCCESS", f"Menambah produk: {name}")
    flash(f"Produk '{name}' berhasil ditambahkan.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/product/edit/<int:product_id>", methods=["POST"])
@admin_required
def admin_edit_product(product_id):
    name = request.form.get("name", "").strip()
    category = request.form.get("category", "Kue & Roti")
    if category not in CATEGORIES:
        category = "Kue & Roti"
    price = to_int(request.form.get("price"), 0, 0, 100_000_000)
    stock = to_int(request.form.get("stock"), 0, 0, 100_000)
    if not name:
        flash("Nama produk wajib diisi.", "danger")
        return redirect(url_for("admin_dashboard"))

    conn = get_db()
    existing = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if not existing:
        conn.close()
        flash("Produk tidak ditemukan.", "danger")
        return redirect(url_for("admin_dashboard"))

    image_url = existing["image_url"]
    file = request.files.get("photo")
    if file and file.filename and allowed_file(file.filename):
        ext = file.filename.rsplit(".", 1)[1].lower()
        safe_name = f"{uuid.uuid4().hex}.{ext}"
        file.save(os.path.join(app.config["UPLOAD_FOLDER"], safe_name))
        image_url = f"/static/uploads/{safe_name}"

    conn.execute("UPDATE products SET name = ?, category = ?, price = ?, stock = ?, image_url = ? WHERE id = ?", (name, category, price, stock, image_url, product_id))
    conn.commit()
    conn.close()

    log_audit(session["username"], "ADMIN", "UPDATE_PRODUCT", f"/admin/product/edit/{product_id}", "SUCCESS", f"Mengubah produk ID #{product_id}")
    flash(f"Produk '{name}' berhasil diperbarui.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/product/delete/<int:product_id>", methods=["POST"])
@admin_required
def admin_delete_product(product_id):
    conn = get_db()
    prod = conn.execute("SELECT name FROM products WHERE id = ?", (product_id,)).fetchone()
    if prod:
        conn.execute("DELETE FROM products WHERE id = ?", (product_id,))
        conn.commit()
        log_audit(session["username"], "ADMIN", "DELETE_PRODUCT", f"/admin/product/delete/{product_id}", "SUCCESS", f"Menghapus produk: {prod['name']}")
        flash(f"Produk '{prod['name']}' telah dihapus.", "info")
    conn.close()
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/order/status/<int:order_id>", methods=["POST"])
@admin_required
def admin_update_order_status(order_id):
    new_status = request.form.get("status", "Sedang Diproses")
    if new_status not in ORDER_STATUSES:
        new_status = "Sedang Diproses"
    conn = get_db()
    conn.execute("UPDATE orders SET status = ? WHERE id = ?", (new_status, order_id))
    conn.commit()
    conn.close()
    log_audit(session["username"], "ADMIN", "UPDATE_ORDER_STATUS", f"/admin/order/status/{order_id}", "SUCCESS", f"Order #{order_id} -> {new_status}")
    flash("Status pesanan diperbarui.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/security-check")
@admin_required
def admin_security_check():
    import getpass
    info = {
        "container_user": getpass.getuser(),
        "uid": os.getuid() if hasattr(os, "getuid") else "N/A (Windows)",
        "is_non_root": (os.getuid() != 0) if hasattr(os, "getuid") else True,
        "secret_from_env": bool(os.environ.get("ADMIN_PASSWORD")),
        "database_path": DATABASE_PATH,
    }
    log_audit(session["username"], "ADMIN", "SECURITY_SELF_CHECK", "/admin/security-check", "VERIFIED", f"Container user: {info['container_user']}")
    return jsonify(info)


@app.errorhandler(413)
def file_too_large(_e):
    flash("Ukuran file terlalu besar (maks. 2 MB).", "danger")
    return redirect(request.referrer or url_for("index"))


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
