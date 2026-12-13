#!/usr/bin/env bash
# Indexation quotidienne de la base de connaissances, lancée par le timer systemd utilisateur
# soc-copilot-index.timer (installé par `make index-timer`).
#
# Chaque jour : `make index` (budget quotidien, réserve de quota pour le développement).
# Quand la base est complète : projection UMAP finale, une seule fois.
# Dès qu'ATT&CK est entièrement indexé : Recall@5 provisoire (`make recall`), une fois ;
# quand la base est complète : Recall@5 définitif.
# Quand tout est fait : le timer se désactive lui-même.
# Journal : data/knowledge_base/daily-index.log.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
KB=data/knowledge_base
RECALL=data/processed/retrieval_recall.json
PROVISIONAL=data/processed/retrieval_recall.provisional.json
mkdir -p "$KB"
exec >>"$KB/daily-index.log" 2>&1
echo "=== $(date -Is) ==="

# ChromaDB doit répondre (Docker peut démarrer après la session) : 10 min d'attente au plus.
for _ in $(seq 1 60); do
  curl -sf http://localhost:8001/api/v2/heartbeat >/dev/null && break
  sleep 10
done

make index
rc=$?
echo "make index : code $rc (0 = base complète, 3 = à reprendre demain)"

if [ "$rc" -eq 0 ] && [ ! -f "$KB/projection.complete" ]; then
  make index ARGS="--limit 0 --projection" && date -Is >"$KB/projection.complete"
fi

# Recall@5 (D51) : mesure provisoire une fois dès qu'ATT&CK est complet, puis définitive quand
# toute la base est indexée (exigée par une campagne officielle).
if [ "$rc" -ne 0 ] && [ ! -f "$PROVISIONAL" ] && [ ! -f "$RECALL" ] \
  && make index ARGS="--status attack" >/dev/null; then
  make recall || echo "make recall (provisoire) : échec (nouvel essai demain)"
fi
if [ "$rc" -eq 0 ] && [ ! -f "$RECALL" ]; then
  make recall || echo "make recall (définitif) : échec (nouvel essai demain)"
fi

if [ "$rc" -eq 0 ] && [ -f "$KB/projection.complete" ] && [ -f "$RECALL" ]; then
  echo "Base complète, projection et Recall@5 définitif faits : arrêt du timer."
  systemctl --user disable --now soc-copilot-index.timer
fi
