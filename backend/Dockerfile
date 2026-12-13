# Image du backend soc-copilot (FastAPI), construite par docker compose.
FROM python:3.12.16-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dépendances d'abord : cette couche reste en cache tant que requirements.txt ne change pas.
COPY requirements.txt .
RUN pip install -r requirements.txt

# Encodeur de tokens de gpt-oss préchargé dans l'image : le comptage marche hors ligne.
ENV TIKTOKEN_CACHE_DIR=/opt/tiktoken
RUN python -c "import tiktoken; tiktoken.get_encoding('o200k_harmony')"

COPY . .
# Utilisateur sans privilèges : le code et la configuration sont en lecture seule pour lui.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && chmod +x docker-entrypoint.sh
USER app

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/live', timeout=4)"]
ENTRYPOINT ["./docker-entrypoint.sh"]
