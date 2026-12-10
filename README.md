# Secure Containerized Application — Sistem UMKM (Dapur Indika & Toko Kue)

Aplikasi web manajemen UMKM berbasis **Python + Flask + SQLite** yang dikemas menggunakan **Docker** dan menerapkan kontrol keamanan dasar (**Authentication**, **RBAC**, **Least Privilege**, **Secret Management**, **Non-Root Container**, dan **Zero Trust Security Audit Log**).

## Struktur Proyek (VS Code)
```text
umkm_secure_app/
├── app.py
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .dockerignore
├── .env.example
├── README.md
├── static/
│   └── uploads/
└── templates/
    ├── register.html
    ├── login.html
    ├── user_dashboard.html
    ├── admin_dashboard.html
    └── access_denied.html
```

## Konfigurasi Secret (wajib)
Tidak ada password di source code. Semua dibaca dari environment variable.
```bash
cp .env.example .env      # Windows: copy .env.example .env
# lalu edit .env: isi FLASK_SECRET_KEY, ADMIN_PASSWORD, DEMO_USER_PASSWORD
```
Jika `ADMIN_PASSWORD` kosong, password admin acak dicetak sekali di log saat pertama kali start.

## Cara Menjalankan di VS Code (Lokal)
1. Buka folder `umkm_secure_app` di VS Code, siapkan `.env` (lihat di atas).
2. Install dependency: `pip install -r requirements.txt`
3. Jalankan: `python app.py`
4. Buka `http://localhost:8080`

## Cara Build & Run Menggunakan Docker Desktop
**Opsi A — Docker Compose (disarankan):**
```bash
docker compose up -d --build
docker compose logs umkm-web      # lihat password admin acak jika belum di-set
```
**Opsi B — docker run:**
```bash
docker run -d -p 8080:5000 --env-file .env -e DATABASE_PATH=/app/data/umkm_secure.db -v umkm_data:/app/data -v umkm_uploads:/app/static/uploads --name umkm-container umkm-secure-app
Verifikasi non-root:
```bash
docker exec umkm_dapur_indika_secure whoami     # -> appuser
docker exec umkm_dapur_indika_secure id
```

## Kontrol Keamanan yang Diterapkan
Authentication (hash password), RBAC (ADMIN/USER, 403 + audit log), Least Privilege,
Secret via env, non-root container, image slim, `.dockerignore`, read-only filesystem,
`cap_drop: ALL`, `no-new-privileges`, healthcheck, anti brute-force login (5x gagal -> kunci 5 menit),
validasi input, cookie HttpOnly/SameSite, security headers, Zero Trust audit log.
