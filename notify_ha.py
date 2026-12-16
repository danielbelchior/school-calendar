#!/usr/bin/env python3
"""
notify_ha.py - envia uma notificação pelo script.notificacao_centralizada do Home Assistant.

Uso:
  notify_ha.py "mensagem"
  notify_ha.py --check        # só testa a ligação ao HA (não envia nada)

O token vem de /root/scripts/ha/ha.py (variável ha_token).
"""
import sys

sys.path.insert(0, "/root/scripts/ha")

import requests  # noqa: E402
from ha import ha_token  # noqa: E402

HA_URL = "http://192.168.1.20:8123"
HEADERS = {"Authorization": f"Bearer {ha_token}", "Content-Type": "application/json"}


def notify(message: str) -> None:
    payload = {
        "notify_alexa": False,
        "notify_app": True,
        "notify_telegram": True,
        "notify_iphone_daniel": True,
        "notify_iphone_silvia": False,
        "alexa_entitites": [],
        "message": message,
    }
    r = requests.post(f"{HA_URL}/api/services/script/notificacao_centralizada",
                      headers=HEADERS, json=payload, timeout=30)
    r.raise_for_status()
    print(f"Notificação enviada: {message}")


def check() -> None:
    r = requests.get(f"{HA_URL}/api/", headers=HEADERS, timeout=10)
    r.raise_for_status()
    s = requests.get(f"{HA_URL}/api/states/script.notificacao_centralizada", headers=HEADERS, timeout=10)
    print(f"HA: {r.json().get('message')} | script.notificacao_centralizada: HTTP {s.status_code}")


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        check()
    else:
        notify(" ".join(sys.argv[1:]).strip() or "Atenção: erro na sincronização da agenda da escola.")
