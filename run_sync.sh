#!/bin/bash
# Sincroniza as agendas da escola com o Google Calendar.
# Chamado pelo cron às 06:00 e 18:00. Log em sync.log (nesta pasta).
#   ${NOME_SOMTODAY} -> Somtoday  (somtoday_agenda.py)
#   ${NOME_MAGISTER} -> Magister  (magister_agenda.py)
# Os nomes vêm do var.env (NOME_SOMTODAY=..., NOME_MAGISTER=...).
# Se alguma sincronização falhar, avisa pelo Home Assistant (notify_ha.py).
cd "$(dirname "$0")" || exit 1
set -a; [ -f var.env ] && . ./var.env; set +a
PY=./.venv/bin/python
LOG=sync.log
erros=()

run() {  # $1 = nome, $2 = script
  local out rc
  out=$($PY "$2" --sync 2>&1); rc=$?
  { echo "== $1 =="; echo "$out"; } >> "$LOG"
  if [ $rc -ne 0 ]; then
    echo "!! $1 falhou (exit $rc)" >> "$LOG"
    erros+=("$1: $(echo "$out" | grep -v '^[[:space:]]*$' | tail -n 1 | cut -c1-150)")
  fi
}

run "${NOME_SOMTODAY:-Somtoday}" somtoday_agenda.py
run "${NOME_MAGISTER:-Magister}" magister_agenda.py

if [ ${#erros[@]} -gt 0 ]; then
  msg="Atenção: falhou a sincronização da agenda da escola."
  for e in "${erros[@]}"; do msg="$msg $e."; done
  $PY notify_ha.py "$msg" >> "$LOG" 2>&1 || echo "!! notificação pelo Home Assistant falhou" >> "$LOG"
  exit 1
fi
exit 0
