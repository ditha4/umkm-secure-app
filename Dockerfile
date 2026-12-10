# Image minimal (slim) -> attack surface lebih kecil
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Buat non-root user (Least Privilege pada container)
RUN groupadd -r appgroup && useradd -r -g appgroup -d /app -s /sbin/nologin appuser

WORKDIR /app

# Salin requirements dulu agar layer cache efisien
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Salin source code (file sensitif dikecualikan lewat .dockerignore)
COPY . .

# Folder data & upload harus bisa ditulis oleh appuser
RUN mkdir -p /app/data /app/static/uploads && \
    chown -R appuser:appgroup /app

USER appuser

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/login', timeout=3).status == 200 else 1)"

# Gunicorn (production-grade) menggantikan Flask dev server.
# 1 worker + thread: aman untuk SQLite & inisialisasi DB tanpa race condition.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "--worker-tmp-dir", "/dev/shm", "app:app"]
