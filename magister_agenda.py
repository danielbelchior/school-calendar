#!/usr/bin/env python3
"""
magister_agenda.py - faz login no Magister (API não-oficial) e sincroniza o rooster
de um aluno com um calendário do Google. Usa a sincronização do somtoday_agenda.py.

Variáveis (no var.env):
  MAGISTER_SCHOOL=minhaescola            # ou minhaescola.magister.net
  MAGISTER_USER=meu_usuario              # conta de pai ou de aluno (com senha, sem passkey)
  MAGISTER_PASS=...
  MAGISTER_CHILD=Nome                    # só necessário se a conta de pai tiver vários filhos
  MAGISTER_CALENDAR_ID=...@group.calendar.google.com
  MAGISTER_WEEKS=4                       # opcional (padrão 4: semana atual + 3)
  MAGISTER_LABEL=Nome                    # opcional, acrescenta "(Nome)" ao título

Uso:
  python magister_agenda.py                   # mostra o rooster no terminal
  python magister_agenda.py --sync --dry-run  # mostra o que mudaria no Google
  python magister_agenda.py --sync
  python magister_agenda.py --dump raw.json   # salva o JSON bruto das afspraken (debug)

Login baseado em github.com/bassduh/magister-school-integration (fluxo de "challenges"
do accounts.magister.net). Passkey, 2FA por hardware e SSO da escola não são suportados.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import os
import re
import secrets
import sys
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

from zoneinfo import ZoneInfo

import requests

import somtoday_agenda as st  # Google Calendar: google_service, sync_events, sync_window, _ev_hash

ACCOUNTS = "https://accounts.magister.net"
UA = st.UA
SRC = "magister"
TZINFO = ZoneInfo(st.TZ)

STATUS = {0: "", 1: "Geroosterd automatisch", 2: "Geroosterd handmatig", 3: "Gewijzigd",
          4: "Vervallen handmatig", 5: "Vervallen automatisch", 6: "In gebruik", 7: "Afgesloten",
          8: "Ingezet", 9: "Verplaatst", 10: "Gewijzigd en verplaatst"}
CANCELLED = {4, 5}
INFOTYPE = {0: "", 1: "Huiswerk", 2: "Proefwerk", 3: "Tentamen", 4: "Schriftelijke overhoring",
            5: "Mondelinge overhoring", 6: "Informatie", 7: "Aantekening"}
TEST_TYPES = {2, 3, 4, 5}


class LoginError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# Login
# --------------------------------------------------------------------------- #
class Magister:
    def __init__(self, school: str):
        self.host = school if "." in school else f"{school}.magister.net"
        self.s = requests.Session()
        self.s.headers.update({"User-Agent": UA})
        self.token: str | None = None

    # -- helpers ----------------------------------------------------------- #
    def _oidc_config(self) -> dict:
        cfg = {
            "client_id": f"M6-{self.host}",
            "redirect_uri": f"https://{self.host}/oidc/redirect_callback.html",
            "response_type": "id_token token",
            "acr_values": f"tenant:{self.host}",
        }
        try:
            js = self.s.get(f"https://{self.host}/oidc_config.js", timeout=30).text
            js = js.replace("' + window.location.hostname + '", self.host) \
                   .replace("' + window.location.hostname", self.host + "'").replace("' + '", "")
            for key in cfg:
                if m := re.search(rf"\b{key}\s*:\s*'([^']*)'", js):
                    cfg[key] = m.group(1)
        except requests.RequestException:
            pass
        return cfg

    def _authcode(self, login_html: str) -> str:
        if m := re.search(r"js/account-\w+\.js", login_html):
            js = self.s.get(f"{ACCOUNTS}/{m.group(0)}", timeout=30).text
            if m := re.search(r'\(\w=\["([0-9a-f",]+?)"\],\["([0-9",]+)"\]\.map', js):
                codes = m.group(1).split('","')
                return "".join(codes[int(i)] for i in m.group(2).split('","'))
        return os.environ.get("MAGISTER_AUTHCODE", "0" * 32)

    def _post(self, path: str, body: dict) -> dict:
        xsrf = self.s.cookies.get("XSRF-TOKEN", domain="accounts.magister.net") \
            or self.s.cookies.get("XSRF-TOKEN")
        r = self.s.post(f"{ACCOUNTS}{path}", json=body, timeout=30,
                        headers={"X-XSRF-TOKEN": xsrf or "", "Origin": ACCOUNTS})
        if r.status_code == 429:
            raise LoginError("Magister: limite de pedidos (HTTP 429); tente mais tarde.")
        try:
            return r.json()
        except ValueError:
            raise LoginError(f"Magister {path}: HTTP {r.status_code}, resposta não-JSON: {r.text[:200]!r}")

    # -- fluxo ------------------------------------------------------------- #
    def login(self, username: str, password: str) -> str:
        cfg = self._oidc_config()
        params = {**cfg, "scope": "openid profile", "state": secrets.token_hex(16),
                  "nonce": secrets.token_hex(16)}
        r = self.s.get(f"{ACCOUNTS}/connect/authorize?{urlencode(params)}", timeout=30)
        q = parse_qs(urlparse(r.url).query)
        if "sessionId" not in q:
            raise LoginError(f"Não cheguei à página de login do Magister (URL final: {r.url[:120]})")
        d = {"sessionId": q["sessionId"][0], "returnUrl": q["returnUrl"][0],
             "authCode": self._authcode(r.text)}

        def resolve(resp: dict) -> dict:
            for _ in range(6):
                action = resp.get("action")
                if action == "pairfidopromo":
                    resp = self._post("/challenges/skip-pair-fido-promo",
                                      {**d, "reason": "non-user-verifying-platform-authenticator",
                                       "userVerifyingPlatformAuthenticator": None})
                elif action == "userselector":
                    users = [u for u in resp.get("users") or [] if isinstance(u, dict)]
                    pick = next((u for u in users if str(u.get("username", "")).lower()
                                 == username.lower()), users[0] if users else None)
                    if not pick:
                        raise LoginError("Magister pediu para escolher a conta, mas não devolveu nenhuma.")
                    resp = self._post("/challenges/select-user",
                                      {"sessionId": d["sessionId"], "returnUrl": d["returnUrl"],
                                       "authCode": d["authCode"], "userId": pick.get("id")})
                else:
                    return resp
            return resp

        self._post("/challenges/current", d)
        d["username"] = username
        resp = resolve(self._post("/challenges/username", d))
        if resp.get("error"):
            raise LoginError(f"Usuário recusado: {resp['error']}")

        d.update(password=password, userSkippedFido=True, userWantsToPairSoftToken=False)
        resp = resolve(self._post("/challenges/password", d))
        if resp.get("action") == "changepassword":
            raise LoginError("O Magister quer que mude a senha. Faça isso no site e atualize o var.env.")
        if not resp.get("redirectURL"):
            what = resp.get("error") or (f"passo '{resp['action']}' não suportado" if resp.get("action")
                                         else json.dumps(resp)[:200])
            raise LoginError(f"Login no Magister falhou: {what}")

        # Segue os redirects à mão até o redirect_callback.html#access_token=...
        url = urljoin(ACCOUNTS, resp["redirectURL"])
        for _ in range(10):
            r = self.s.get(url, allow_redirects=False, timeout=30)
            loc = r.headers.get("Location")
            if not loc:
                break
            url = urljoin(url, loc)
            frag = parse_qs(urlparse(url).fragment)
            if "access_token" in frag:
                self.token = frag["access_token"][0]
                self.s.headers["Authorization"] = f"Bearer {self.token}"
                return self.token
        raise LoginError("Login aceito, mas não recebi o access_token no redirect final.")

    # -- API --------------------------------------------------------------- #
    def api(self, path: str, params=None) -> dict:
        r = self.s.get(f"https://{self.host}/api/{path}", params=params, timeout=30,
                       headers={"Accept": "application/json"})
        if r.status_code == 429:
            raise RuntimeError("Magister: limite de pedidos (HTTP 429).")
        if r.status_code in (401, 403) and "json" not in r.headers.get("Content-Type", ""):
            raise LoginError(f"Magister recusou o token (HTTP {r.status_code}).")
        try:
            return r.json()
        except ValueError:
            raise RuntimeError(f"Magister /api/{path}: HTTP {r.status_code}, resposta: {r.text[:200]!r}")

    def students(self) -> list[dict]:
        me = self.api("account").get("Persoon") or {}
        if not me.get("Id"):
            raise RuntimeError("Resposta de /api/account sem Persoon.Id.")
        k = self.api(f"personen/{me['Id']}/kinderen")
        if k.get("Fouttype") == "OnvoldoendePrivileges":   # conta de aluno
            return [me]
        return k.get("Items") or []

    def afspraken(self, person_id: int, start: dt.date, end: dt.date) -> list[dict]:
        return self.api(f"personen/{person_id}/afspraken",
                        {"van": start.isoformat(), "tot": end.isoformat()}).get("Items") or []


# --------------------------------------------------------------------------- #
# Conversão para eventos do Google
# --------------------------------------------------------------------------- #
def _utc(ts: str | None) -> dt.datetime | None:
    """'2026-12-02T08:00:00.0000000Z' -> datetime UTC."""
    if not ts:
        return None
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", ts)
    return dt.datetime.fromisoformat(m.group(1)).replace(tzinfo=dt.timezone.utc) if m else None


def _strip_html(t: str | None) -> str:
    t = re.sub(r"<\s*(br|/p|/li|/div)\s*/?>", "\n", t or "", flags=re.I)
    t = html.unescape(re.sub(r"<[^>]+>", "", t))
    return re.sub(r"\n\s*\n+", "\n", t).strip()


def _names(item: dict, single: str, plural: str, field: str = "Naam") -> list[str]:
    out = []
    if isinstance(item.get(single), dict):
        out.append(item[single].get(field))
    out += [x.get(field) for x in item.get(plural) or [] if isinstance(x, dict)]
    return [x for x in dict.fromkeys(out) if x]


def _is_background(item: dict) -> bool:
    """Reservas repetidas 'elke werkdag' (ex.: Studie na school) não interessam na agenda."""
    rep = item.get("Herhaling") or {}
    return bool((rep.get("Dagelijks") or {}).get("IsElkeWerkdag")) if isinstance(rep, dict) else False


def desired_events(items: list[dict], who: str = "") -> dict[str, dict]:
    out: dict[str, dict] = {}
    for a in items:
        if _is_background(a):
            continue
        b, e = _utc(a.get("Start")), _utc(a.get("Einde") or a.get("Eind"))
        if not b:
            continue
        status, info = a.get("Status") or 0, a.get("InfoType") or 0
        cancelled = status in CANCELLED
        vakken = _names(a, "Vak", "Vakken")
        docenten = _names(a, "Docent", "Docenten", "Docentcode") or _names(a, "Docent", "Docenten")
        lokalen = list(dict.fromkeys(filter(None, [a.get("Lokatie")] + _names(a, "Lokaal", "Lokalen"))))

        prefix = "❌ " if cancelled else "⚠️ " if info in TEST_TYPES else "📝 " if info == 1 else ""
        base = ", ".join(vakken) or a.get("Omschrijving") or "Afspraak"
        title = f"{base} ({who})" if who else base

        loc = lambda x: x.astimezone(TZINFO).strftime("%H:%M")
        van, tot = a.get("LesuurVan"), a.get("LesuurTotMet")
        uur_txt = "" if not van else f"{van}e uur · " if not tot or tot == van else f"{van}e-{tot}e uur · "
        desc = [] if a.get("DuurtHeleDag") else [f"{uur_txt}{loc(b)}-{loc(e) if e else '?'}"]
        if a.get("Omschrijving") and a.get("Omschrijving") != base:
            desc.append(a["Omschrijving"])
        if docenten:
            desc.append("Docent: " + ", ".join(docenten))
        if status in (3, 9, 10) or cancelled:
            desc.append(f"Status: {STATUS.get(status, status)}" + (" — AULA CANCELADA" if cancelled else ""))
        if info:
            desc.append(f"\n[{INFOTYPE.get(info, info).upper()}]" + (" ✔ afgerond" if a.get("Afgerond") else ""))
        if a.get("Inhoud"):
            desc.append(_strip_html(a["Inhoud"]))
        if a.get("Opmerking"):
            desc.append(_strip_html(a["Opmerking"]))

        ev = {
            "summary": prefix + title,
            "location": ", ".join(lokalen),
            "description": "\n".join(desc).strip(),
            "transparency": "transparent" if cancelled else "opaque",
            "reminders": {"useDefault": False, "overrides": []},
        }
        if a.get("DuurtHeleDag"):
            d0 = b.astimezone(TZINFO).date()
            d1 = max((e.astimezone(TZINFO).date() if e else d0), d0 + dt.timedelta(days=1))
            ev["start"], ev["end"] = {"date": d0.isoformat()}, {"date": d1.isoformat()}
        else:
            ev["start"] = {"dateTime": b.isoformat(), "timeZone": st.TZ}
            ev["end"] = {"dateTime": (e or b).isoformat(), "timeZone": st.TZ}
        if cancelled:
            ev["colorId"] = "8"
        elif info in TEST_TYPES:
            ev["colorId"] = "11"

        key = f"mag-{a.get('Id') or hashlib.sha1((a.get('Start', '') + title).encode()).hexdigest()[:12]}"
        ev["extendedProperties"] = {"private": {"source": SRC, "somtoday_key": key, "hash": st._ev_hash(ev)}}
        out[key] = ev
    return out


def print_items(name: str, items: list[dict]) -> None:
    weekdays = ["seg", "ter", "qua", "qui", "sex", "sáb", "dom"]
    print(f"\nAgenda de {name}\n" + "=" * 40)
    last = None
    for a in sorted(items, key=lambda x: x.get("Start") or ""):
        b, e = _utc(a.get("Start")), _utc(a.get("Einde"))
        if not b or _is_background(a):
            continue
        d = b.astimezone(TZINFO)
        if d.date() != last:
            last = d.date()
            print(f"\n{weekdays[d.weekday()]} {d:%d/%m}")
        st_ = a.get("Status") or 0
        info = a.get("InfoType") or 0
        mark = "❌" if st_ in CANCELLED else "⚠️" if info in TEST_TYPES else "📝" if info == 1 else "  "
        vak = ", ".join(_names(a, "Vak", "Vakken")) or a.get("Omschrijving") or ""
        uur = f"{a['LesuurVan']}e " if a.get("LesuurVan") else ""
        if a.get("DuurtHeleDag"):
            print(f"  {mark} (dia todo)    {vak}")
        else:
            print(f"  {mark} {d:%H:%M}-{e.astimezone(TZINFO):%H:%M}  {uur}{vak}  ({a.get('Lokatie') or ''})"
                  if e else f"  {mark} {d:%H:%M}  {vak}")


# --------------------------------------------------------------------------- #
def main() -> None:
    p = argparse.ArgumentParser(description="Agenda do Magister → terminal / Google Calendar")
    p.add_argument("--school", default=os.environ.get("MAGISTER_SCHOOL"))
    p.add_argument("--user", default=os.environ.get("MAGISTER_USER"))
    p.add_argument("--child", default=os.environ.get("MAGISTER_CHILD"), help="nome do filho")
    p.add_argument("--weeks", type=int, default=int(os.environ.get("MAGISTER_WEEKS", 4)))
    p.add_argument("--calendar", default=os.environ.get("MAGISTER_CALENDAR_ID"))
    p.add_argument("--sync", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--dump", metavar="ARQ")
    args = p.parse_args()

    if not args.school or not args.user:
        raise SystemExit("Defina MAGISTER_SCHOOL e MAGISTER_USER (e MAGISTER_PASS) no var.env.")
    pw = os.environ.get("MAGISTER_PASS")
    if not pw:
        if not sys.stdin.isatty():
            raise LoginError("MAGISTER_PASS não definido no var.env.")
        import getpass
        pw = getpass.getpass("Senha Magister: ")

    mg = Magister(args.school)
    mg.login(args.user, pw)

    kids = mg.students()
    if args.child:
        kids = [k for k in kids if args.child.lower() in
                f"{k.get('Roepnaam', '')} {k.get('Achternaam', '')}".lower()]
    if len(kids) != 1:
        names = ", ".join(k.get("Roepnaam", "?") for k in mg.students())
        raise SystemExit(f"Encontrei {len(kids)} aluno(s) com esse filtro. Disponíveis: {names}. "
                         "Use MAGISTER_CHILD.")
    kid = kids[0]

    start, end = st.sync_window(weeks=args.weeks)
    items = mg.afspraken(kid["Id"], start, end)
    if args.dump:
        with open(args.dump, "w") as f:
            json.dump(items, f, indent=2, ensure_ascii=False)

    if args.sync:
        if not args.calendar:
            raise SystemExit("Defina MAGISTER_CALENDAR_ID (ou --calendar).")
        st.sync_events(desired_events(items, os.environ.get("MAGISTER_LABEL", "")), args.calendar,
                       start, end, src=SRC, origin="Magister", dry_run=args.dry_run)
    else:
        print_items(kid.get("Roepnaam", "aluno"), items)


if __name__ == "__main__":
    try:
        main()
    except (LoginError, st.LoginError) as e:
        raise SystemExit(f"Erro de login: {e}")
