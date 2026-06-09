# Étape 1: Utiliser une image Python officielle et légère comme base
FROM python:3.11.9-slim-bookworm

# Définir le répertoire de travail
WORKDIR /app

# Installer les dépendances système
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# Copier les fichiers de dépendances
COPY requirements-api.txt .

# Installer les dépendances Python
RUN pip install --no-cache-dir -r requirements-api.txt

# Copier le code source
COPY . .

# Créer le dossier templates s'il n'existe pas
RUN addgroup --system bastion && adduser --system --ingroup bastion bastion \
    && mkdir -p templates logs models \
    && chown -R bastion:bastion /app

USER bastion

# Exposer le port
EXPOSE 8000

# Commande par défaut
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl --fail http://localhost:8000/health || exit 1

CMD ["gunicorn", "main:app", "--bind", "0.0.0.0:8000", "--workers", "2", "--worker-class", "uvicorn.workers.UvicornWorker", "--access-logfile", "-", "--error-logfile", "-"]
