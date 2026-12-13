#!/bin/sh
# Démarrage du backend : applique les migrations (en attendant PostgreSQL si besoin), puis
# lance l'API. `exec` remplace le shell : Uvicorn reçoit directement les signaux d'arrêt.
set -eu

attempt=1
until alembic upgrade head; do
    if [ "$attempt" -ge 10 ]; then
        echo "Migrations impossibles après $attempt tentatives : arrêt." >&2
        exit 1
    fi
    echo "PostgreSQL indisponible (tentative $attempt/10), nouvel essai dans 3 s…" >&2
    attempt=$((attempt + 1))
    sleep 3
done

exec uvicorn --factory main:create_app \
    --host 0.0.0.0 --port 8000 \
    --proxy-headers --forwarded-allow-ips='*'
