#!/bin/bash
# Renova a autorização do Google Calendar e envia o token novo para o LXC.
# Uso: ./refresh_google.sh
set -euo pipefail
cd "$(dirname "$0")"

HOST=root@192.168.1.30
DIR=/root/scripts/school_calendar

# força um login novo no navegador (guarda o token antigo como backup)
[ -f google_token.json ] && mv google_token.json google_token.json.bak
if ! ./.venv/bin/python somtoday_agenda.py --google-auth; then
  echo "!! Autorização falhou; a repor o token antigo." >&2
  [ -f google_token.json.bak ] && mv google_token.json.bak google_token.json
  exit 1
fi
rm -f google_token.json.bak

echo "-> A enviar o token para $HOST"
scp google_token.json "$HOST:$DIR/"

echo "-> A testar a sincronização no LXC"
ssh "$HOST" "chmod 600 $DIR/google_token.json && $DIR/run_sync.sh; tail -n 6 $DIR/sync.log"
