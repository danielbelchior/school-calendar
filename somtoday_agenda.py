#!/usr/bin/env python3
"""
somtoday_agenda.py - faz login no Somtoday e mostra a agenda (rooster + huiswerk).

Uso:
  pip install requests

  # 1a vez (login automático com usuário/senha do Somtoday):
  export SOMTODAY_SCHOOL="Nome da escola" SOMTODAY_USER="..." SOMTODAY_PASS="..."
  python somtoday_agenda.py

  # Se a escola usar SSO (Microsoft/Entree) ou o login automático falhar:
  python somtoday_agenda.py --manual

  # Depois disso, o refresh_token fica salvo e basta:
  python somtoday_agenda.py --days 7
  python somtoday_agenda.py --days 14 --json > agenda.json

  # Sincronizar com o Google Calendar (semana atual + 3 seguintes):
  pip install google-api-python-client google-auth-oauthlib
  python somtoday_agenda.py --google-auth            # 1x: autoriza no navegador
  export GOOGLE_CALENDAR_ID="...@group.calendar.google.com"
  python somtoday_agenda.py --sync [--dry-run]

Baseado na API não-oficial documentada em github.com/elisaado/somtoday-api-docs.
O fluxo de login imita o app "Somtoday Leerling"; se a Topicus mudar as
páginas de login, o modo --manual continua funcionando.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import secrets
import string
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

import requests

AUTH_BASE = "https://inloggen.somtoday.nl"
AUTHORIZE_URL = f"{AUTH_BASE}/oauth2/authorize"
TOKEN_URL = f"{AUTH_BASE}/oauth2/token"
CLIENT_ID = "somtoday-leerling-native"
REDIRECT_URI = "somtoday://nl.topicus.somtoday.leerling/oauth/callback"
ORGS_URL = "https://servers.somtoday.nl/organisaties.json"

TOKEN_FILE = Path(os.environ.get("SOMTODAY_TOKEN_FILE",
                                  Path(__file__).resolve().parent / "somtoday_token.json"))
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131 Safari/537.36"

USER_FIELD = "usernameFieldPanel:usernameFieldPanel_body:usernameField"
PASS_FIELD = "passwordFieldPanel:passwordFieldPanel_body:passwordField"


class LoginError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# Escola / PKCE
# --------------------------------------------------------------------------- #
def find_school(query: str) -> dict:
    r = requests.get(ORGS_URL, headers={"User-Agent": UA, "Accept": "application/json"}, timeout=30)
    try:
        data = r.json()
    except ValueError:
        raise SystemExit(
            f"A lista de escolas ({ORGS_URL}) não devolveu JSON: HTTP {r.status_code}, "
            f"Content-Type={r.headers.get('Content-Type')!r}\n"
            f"Início da resposta: {r.text[:300]!r}\n"
            "Alternativa: defina SOMTODAY_TENANT com o UUID da escola.")
    groups = data if isinstance(data, list) else [data]
    schools = []
    for g in groups:
        if "instellingen" in g:            # formato antigo: [{"instellingen": [{uuid, naam, plaats}]}]
            schools += g["instellingen"]
        elif "id" in g:                    # formato novo: [{id, label, value}]
            schools.append({"uuid": g["id"], "naam": g.get("label") or g.get("value", ""),
                            "plaats": g.get("label", "").rsplit(" - ", 1)[-1]})
    q = query.lower()
    hits = [s for s in schools if q in s.get("naam", "").lower()]
    if not hits:
        raise SystemExit(f"Nenhuma escola encontrada com '{query}'.")
    if len(hits) > 1:
        exact = [s for s in hits if s["naam"].lower() == q]
        if len(exact) == 1:
            return exact[0]
        print("Várias escolas encontradas; seja mais específico (ou use --tenant):", file=sys.stderr)
        for s in hits[:25]:
            print(f"  {s['naam']} ({s.get('plaats', '?')})  uuid={s['uuid']}", file=sys.stderr)
        raise SystemExit(1)
    return hits[0]


def pkce_pair() -> tuple[str, str]:
    alphabet = string.ascii_letters + string.digits
    verifier = "".join(secrets.choice(alphabet) for _ in range(128))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def authorize_url(tenant_uuid: str, challenge: str) -> str:
    params = {
        "redirect_uri": REDIRECT_URI,
        "client_id": CLIENT_ID,
        "state": secrets.token_hex(4),
        "response_type": "code",
        "scope": "openid",
        "tenant_uuid": tenant_uuid,
        "session": "no_session",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return f"{AUTHORIZE_URL}?{urlencode(params)}"


def _code_from_url(url: str) -> str | None:
    return parse_qs(urlparse(url).query).get("code", [None])[0]


# --------------------------------------------------------------------------- #
# Login automático (usuário + senha do Somtoday, sem SSO)
# --------------------------------------------------------------------------- #
def _follow(s: requests.Session, resp: requests.Response, max_hops: int = 10) -> str:
    """Segue redirects http(s) manualmente até cair no somtoday://...?code=..."""
    for _ in range(max_hops):
        loc = resp.headers.get("Location")
        if not loc:
            return resp.url
        loc = urljoin(resp.url, loc)
        if not loc.startswith("http") or _code_from_url(loc):
            return loc
        resp = s.get(loc, allow_redirects=False, timeout=30)
    return resp.headers.get("Location", resp.url)


def login_password(tenant_uuid: str, username: str, password: str) -> dict:
    verifier, challenge = pkce_pair()
    s = requests.Session()
    s.headers.update({"User-Agent": UA})
    origin = {"Origin": AUTH_BASE}

    # 1) authorize -> redirect para /?auth=...
    r = s.get(authorize_url(tenant_uuid, challenge), allow_redirects=False, timeout=30)
    loc = urljoin(AUTHORIZE_URL, r.headers.get("Location", ""))
    auth = parse_qs(urlparse(loc).query).get("auth", [None])[0]
    if not auth:
        raise LoginError(f"Não recebi o parâmetro 'auth' (status {r.status_code}, Location={loc!r}).")

    # 1.1) abre a página de login (pega JSESSIONID)
    s.get(f"{AUTH_BASE}/", params={"auth": auth}, allow_redirects=False, timeout=30)

    # 2) envia o usuário
    r = s.post(f"{AUTH_BASE}/?0-1.-panel-signInForm", params={"auth": auth},
               data={USER_FIELD: username, "loginLink": "x"},
               headers=origin, allow_redirects=False, timeout=30)
    loc = urljoin(AUTH_BASE, r.headers.get("Location", ""))
    if _code_from_url(loc):
        code = _code_from_url(loc)
    elif "auth=" in loc:
        # fluxo "usuário + senha na mesma tela"
        r = s.post(f"{AUTH_BASE}/?0-1.-panel-signInForm", params={"auth": auth},
                   data={USER_FIELD: username, PASS_FIELD: password, "loginLink": "x"},
                   headers=origin, allow_redirects=False, timeout=30)
        code = _code_from_url(_follow(s, r))
    else:
        # fluxo "usuário primeiro, depois senha"
        if loc and loc.startswith("http"):
            s.get(loc, allow_redirects=False, timeout=30)
        r = s.post(f"{AUTH_BASE}/login?2-1.-passwordForm", params={"auth": auth},
                   data={PASS_FIELD: password, "loginLink": "x"},
                   headers=origin, allow_redirects=False, timeout=30)
        code = _code_from_url(_follow(s, r))

    if not code:
        raise LoginError("Login automático não devolveu um 'code' (senha errada, SSO, ou a página de "
                         "login mudou). Tente com --manual.")
    return exchange_code(code, verifier, tenant_uuid)


# --------------------------------------------------------------------------- #
# Login manual (funciona também com SSO)
# --------------------------------------------------------------------------- #
def login_manual(tenant_uuid: str) -> dict:
    verifier, challenge = pkce_pair()
    print("\n1. Abra este link no navegador (de preferência numa janela anónima):\n")
    print("   " + authorize_url(tenant_uuid, challenge))
    print("\n2. Abra o DevTools (F12) > aba Console ANTES de concluir o login.")
    print("3. Faça login normalmente (SSO incluído). No fim, o navegador tenta abrir")
    print("   'somtoday://nl.topicus.somtoday.leerling/oauth/callback?code=...' e falha;")
    print("   o Console (ou a aba Network) mostra esse endereço.")
    raw = input("\n4. Cole aqui o endereço somtoday://... (ou só o code): ").strip()
    code = _code_from_url(raw) or raw
    return exchange_code(code, verifier, tenant_uuid)


# --------------------------------------------------------------------------- #
# Tokens
# --------------------------------------------------------------------------- #
def _store(tok: dict, tenant_uuid: str | None) -> dict:
    tok["tenant_uuid"] = tenant_uuid or tok.get("somtoday_tenant")
    tok["expires_at"] = dt.datetime.now().timestamp() + int(tok.get("expires_in", 3600)) - 60
    TOKEN_FILE.write_text(json.dumps(tok, indent=2))
    try:
        TOKEN_FILE.chmod(0o600)
    except OSError:
        pass
    return tok


def exchange_code(code: str, verifier: str, tenant_uuid: str) -> dict:
    r = requests.post(TOKEN_URL, data={
        "grant_type": "authorization_code",
        "session": "no_session",
        "scope": "openid",
        "client_id": CLIENT_ID,
        "tenant_uuid": tenant_uuid,
        "redirect_uri": REDIRECT_URI,
        "code": code,
        "code_verifier": verifier,
    }, headers={"User-Agent": UA}, timeout=30)
    if r.status_code != 200:
        raise LoginError(f"Troca do code falhou: {r.status_code} {r.text[:300]}")
    return _store(r.json(), tenant_uuid)


def refresh(tok: dict) -> dict:
    r = requests.post(TOKEN_URL, data={
        "grant_type": "refresh_token",
        "refresh_token": tok["refresh_token"],
        "client_id": CLIENT_ID,
        "scope": "openid",
    }, headers={"User-Agent": UA}, timeout=30)
    if r.status_code != 200:
        raise LoginError(f"Refresh falhou ({r.status_code}); faça login de novo.")
    new = r.json()
    new.setdefault("refresh_token", tok["refresh_token"])
    if tok.get("username"):
        new["username"] = tok["username"]
    return _store(new, tok.get("tenant_uuid"))


def get_token(args, force_login: bool = False) -> dict:
    tok = json.loads(TOKEN_FILE.read_text()) if TOKEN_FILE.exists() else None
    if tok and not args.login and not args.manual and not force_login:
        if dt.datetime.now().timestamp() < tok.get("expires_at", 0):
            return tok
        try:
            return refresh(tok)
        except LoginError as e:
            print(f"[aviso] {e}", file=sys.stderr)

    tenant = args.tenant or (find_school(args.school)["uuid"] if args.school else None) \
        or (tok or {}).get("tenant_uuid")
    if not tenant:
        raise SystemExit("Defina SOMTODAY_SCHOOL (ou use --school / --tenant) no primeiro login.")

    if args.manual:
        return login_manual(tenant)
    user = args.user or os.environ.get("SOMTODAY_USER") or (tok or {}).get("username")
    pw = os.environ.get("SOMTODAY_PASS")
    if (not user or not pw) and not sys.stdin.isatty():
        raise LoginError("Sessão Somtoday expirada e sem SOMTODAY_USER/SOMTODAY_PASS no var.env. "
                         "Rode o script à mão uma vez para fazer login de novo.")
    if not user or not pw:
        import getpass
        user = user or input("Usuário Somtoday: ")
        pw = pw or getpass.getpass("Senha Somtoday: ")
    tok = login_password(tenant, user, pw)
    tok["username"] = user           # para o re-login automático saber a conta
    TOKEN_FILE.write_text(json.dumps(tok, indent=2))
    return tok


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
class Somtoday:
    def __init__(self, tok: dict, reauth=None):
        self.reauth = reauth   # função que devolve um token novo (refresh ou login)
        self.s = requests.Session()
        self.s.headers.update({"Accept": "application/json", "User-Agent": UA})
        self._set_token(tok)

    def _set_token(self, tok: dict) -> None:
        self.base = tok["somtoday_api_url"].rstrip("/")
        self.s.headers["Authorization"] = f"Bearer {tok['access_token']}"

    def _req(self, path: str, params=None, rng: str | None = None) -> requests.Response:
        headers = {"Range": rng} if rng else {}
        r = self.s.get(f"{self.base}{path}", params=params, headers=headers, timeout=30)
        if r.status_code in (401, 403) and self.reauth:
            print(f"[aviso] HTTP {r.status_code} do Somtoday; a autenticar de novo...", file=sys.stderr)
            self._set_token(self.reauth())
            self.reauth = None  # só uma tentativa por execução
            r = self.s.get(f"{self.base}{path}", params=params, headers=headers, timeout=30)
        r.raise_for_status()
        return r

    def get(self, path: str, params=None) -> list:
        return self._req(path, params).json().get("items", [])

    def get_all(self, path: str, params=None, page: int = 100) -> list:
        """Pagina com o header Range (items=0-99, 100-199, ...) se o servidor suportar."""
        out, seen, start = [], set(), 0
        for _ in range(50):  # limite de segurança: 5000 itens
            r = self._req(path, params, rng=f"items={start}-{start + page - 1}")
            items = r.json().get("items", [])
            new = []
            for it in items:
                key = json.dumps((it.get("links") or [{}])[0].get("id")) if it.get("links") else json.dumps(it, sort_keys=True)
                if key not in seen:
                    seen.add(key)
                    new.append(it)
            out += new
            # para se: servidor ignorou o Range, última página, ou a página só repetiu itens
            if "Content-Range" not in r.headers or len(items) < page or not new:
                return out
            start += page
        print(f"[aviso] {path}: paginação interrompida após 50 páginas", file=sys.stderr)
        return out

    def leerlingen(self) -> list:
        return self.get("/rest/v1/leerlingen")

    def afspraken(self, start: dt.date, end: dt.date) -> list:
        params = [("sort", "asc-id"), ("additional", "vak"), ("additional", "docentAfkortingen"),
                  ("begindatum", start.isoformat()), ("einddatum", end.isoformat())]
        self.raw_afspraken = self.get_all("/rest/v1/afspraken", params)
        return self.raw_afspraken

    def huiswerk(self, start: dt.date, leerling_id: int) -> list:
        params = [("begintNaOfOp", start.isoformat()),
                  ("geenDifferentiatieOfGedifferentieerdVoorLeerling", leerling_id),
                  ("additional", "swigemaaktVinkjes"), ("additional", "lesgroep")]
        items = []
        for ep in ("studiewijzeritemafspraaktoekenningen", "studiewijzeritemdagtoekenningen"):
            try:
                items += self.get_all(f"/rest/v1/{ep}", params)
            except requests.HTTPError as e:
                print(f"[aviso] {ep}: {e}", file=sys.stderr)
        return items


# --------------------------------------------------------------------------- #
# Formatação
# --------------------------------------------------------------------------- #
def _dt(s: str | None) -> dt.datetime | None:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


CANCEL_WORDS = ("vervallen", "vervalt", "uitval", "geannuleerd", "cancelled", "canceled")


def _is_cancelled(a: dict) -> bool:
    """A API não documenta um campo de cancelamento; tentamos os sinais mais prováveis.
    (Use --dump para ver o JSON bruto de uma aula cancelada e afinar isto.)"""
    status = str(a.get("afspraakStatus") or a.get("status") or "").upper()
    if status and status not in ("ACTIEF", "ACTIVE", "GEPLAND"):
        return True
    if a.get("vervallen") or a.get("uitval") or a.get("isVervallen"):
        return True
    txt = f"{a.get('titel', '')} {a.get('omschrijving', '')}".lower()
    return any(w in txt for w in CANCEL_WORDS)


def build_agenda(api: Somtoday, leerling: dict, start: dt.date, end: dt.date) -> dict:
    days: dict[str, dict] = defaultdict(lambda: {"lessen": [], "huiswerk": []})

    for a in api.afspraken(start, end):
        b, e = _dt(a.get("beginDatumTijd")), _dt(a.get("eindDatumTijd"))
        if not b:
            continue
        extra = a.get("additionalObjects", {})
        vak = (extra.get("vak") or {}).get("naam")
        days[b.date().isoformat()]["lessen"].append({
            "id": str((a.get("links") or [{}])[0].get("id") or f"{a.get('beginDatumTijd')}|{a.get('titel')}"),
            "begin_iso": b.isoformat(),
            "eind_iso": e.isoformat() if e else None,
            "vervallen": _is_cancelled(a),
            "begin": b.strftime("%H:%M"),
            "eind": e.strftime("%H:%M") if e else None,
            "uur": a.get("beginLesuur"),
            "vak": vak or a.get("titel"),
            "titel": a.get("titel"),
            "locatie": a.get("locatie"),
            "docent": extra.get("docentAfkortingen"),
            "type": (a.get("afspraakType") or {}).get("naam"),
            "omschrijving": a.get("omschrijving"),
        })

    for h in api.huiswerk(start, leerling["links"][0]["id"]):
        d = _dt(h.get("datumTijd"))
        if not d or not (start <= d.date() <= end):
            continue
        item = h.get("studiewijzerItem") or {}
        vak = (((h.get("lesgroep") or {}).get("vak")) or {}).get("naam")
        vinkjes = (h.get("additionalObjects", {}).get("swigemaaktVinkjes") or {}).get("items") or []
        days[d.date().isoformat()]["huiswerk"].append({
            "id": str((h.get("links") or [{}])[0].get("id") or ""),
            "datum_iso": d.isoformat(),
            "vak": vak,
            "type": item.get("huiswerkType"),
            "onderwerp": item.get("onderwerp"),
            "omschrijving": item.get("omschrijving"),
            "gemaakt": bool(vinkjes and vinkjes[0].get("gemaakt")),
        })

    for v in days.values():
        v["lessen"].sort(key=lambda x: x["begin"])
    return dict(sorted(days.items()))


def print_agenda(name: str, agenda: dict) -> None:
    import html, re
    strip = lambda t: re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", t or ""))).strip()
    weekdays = ["seg", "ter", "qua", "qui", "sex", "sáb", "dom"]
    print(f"\nAgenda de {name}\n" + "=" * 40)
    if not agenda:
        print("(nada no período)")
    for day, v in agenda.items():
        d = dt.date.fromisoformat(day)
        print(f"\n{weekdays[d.weekday()]} {d:%d/%m}")
        for l in v["lessen"]:
            uur = f"{l['uur']}e " if l["uur"] else ""
            extra = " · ".join(x for x in [l["locatie"], ", ".join(l["docent"] or [])] if x)
            print(f"  {l['begin']}-{l['eind'] or '?'}  {uur}{l['vak'] or ''}" + (f"  ({extra})" if extra else ""))
        for h in v["huiswerk"]:
            tag = {"TOETS": "TOETS", "GROTE_TOETS": "GROTE TOETS"}.get(h["type"], "huiswerk")
            check = "✔" if h["gemaakt"] else "•"
            txt = strip(h["onderwerp"]) or strip(h["omschrijving"])
            print(f"  {check} [{tag}] {h['vak'] or ''}: {txt[:150]}")


# --------------------------------------------------------------------------- #
# Google Calendar
# --------------------------------------------------------------------------- #
HERE = Path(__file__).resolve().parent
GOOGLE_CREDS = Path(os.environ.get("GOOGLE_CREDENTIALS_FILE", HERE / "google_credentials.json"))
GOOGLE_TOKEN = Path(os.environ.get("GOOGLE_TOKEN_FILE", HERE / "google_token.json"))
GOOGLE_SCOPES = ["https://www.googleapis.com/auth/calendar"]
TZ = "Europe/Amsterdam"
SRC = "somtoday"
SYNC_KEYS = ("summary", "location", "description", "start", "end", "colorId", "transparency")


def google_service(interactive: bool = False):
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    from googleapiclient.discovery import build

    creds = Credentials.from_authorized_user_file(str(GOOGLE_TOKEN), GOOGLE_SCOPES) \
        if GOOGLE_TOKEN.exists() else None
    if creds and creds.expired and creds.refresh_token:
        try:
            creds.refresh(Request())
        except Exception as e:  # refresh token revogado/expirado
            print(f"[aviso] refresh do Google falhou: {e}", file=sys.stderr)
            creds = None
    if not creds or not creds.valid:
        if not interactive:
            raise LoginError("Sem autorização do Google válida. Rode: python somtoday_agenda.py --google-auth")
        from google_auth_oauthlib.flow import InstalledAppFlow
        if not GOOGLE_CREDS.exists():
            raise SystemExit(f"Falta {GOOGLE_CREDS} (OAuth client 'Desktop app' do Google Cloud).")
        creds = InstalledAppFlow.from_client_secrets_file(str(GOOGLE_CREDS), GOOGLE_SCOPES) \
            .run_local_server(port=0)
    GOOGLE_TOKEN.write_text(creds.to_json())
    try:
        GOOGLE_TOKEN.chmod(0o600)
    except OSError:
        pass
    return build("calendar", "v3", credentials=creds, cache_discovery=False)


def sync_window(today: dt.date | None = None, weeks: int = 4) -> tuple[dt.date, dt.date]:
    """Segunda-feira da semana atual até o domingo da última semana."""
    today = today or dt.date.today()
    monday = today - dt.timedelta(days=today.weekday())
    return monday, monday + dt.timedelta(days=7 * weeks - 1)


def _strip_html(t: str | None) -> str:
    import html, re
    t = re.sub(r"<\s*(br|/p|/li)\s*/?>", "\n", t or "", flags=re.I)
    t = html.unescape(re.sub(r"<[^>]+>", "", t))
    return re.sub(r"\n\s*\n+", "\n", t).strip()


def desired_events(agenda: dict, who: str = "") -> dict[str, dict]:
    """Converte a agenda do Somtoday em eventos do Google, indexados por uma chave estável."""
    out: dict[str, dict] = {}
    for day, v in agenda.items():
        lessons_by_start = {l["begin_iso"]: l for l in v["lessen"]}
        hw_for_lesson: dict[str, list] = defaultdict(list)
        loose_hw = []
        for h in v["huiswerk"]:
            if h["datum_iso"] in lessons_by_start:
                hw_for_lesson[h["datum_iso"]].append(h)
            else:
                loose_hw.append(h)

        for l in v["lessen"]:
            hws = hw_for_lesson.get(l["begin_iso"], [])
            types = {h["type"] for h in hws}
            prefix = "❌ " if l["vervallen"] else "⚠️ " if types & {"TOETS", "GROTE_TOETS"} else \
                     "📝 " if hws else ""
            uur = f"{l['uur']}e uur · " if l["uur"] else ""
            desc = [f"{uur}{l['begin']}-{l['eind'] or '?'}"]
            if l["docent"]:
                desc.append("Docent: " + ", ".join(l["docent"]))
            if l["vervallen"]:
                desc.append("LES VERVALT / AULA CANCELADA")
            if l["omschrijving"]:
                desc.append(_strip_html(l["omschrijving"]))
            for h in hws:
                tag = {"TOETS": "TOETS", "GROTE_TOETS": "GROTE TOETS"}.get(h["type"], "Huiswerk")
                desc.append(f"\n[{tag}] {_strip_html(h['onderwerp'])}\n{_strip_html(h['omschrijving'])}".rstrip())
            ev = {
                "summary": f"{prefix}{l['vak'] or l['titel'] or 'Les'}",
                "location": l["locatie"] or "",
                "description": "\n".join(desc).strip(),
                "start": {"dateTime": l["begin_iso"], "timeZone": TZ},
                "end": {"dateTime": l["eind_iso"] or l["begin_iso"], "timeZone": TZ},
                "transparency": "transparent" if l["vervallen"] else "opaque",
            }
            if l["vervallen"]:
                ev["colorId"] = "8"   # cinza
            elif types & {"TOETS", "GROTE_TOETS"}:
                ev["colorId"] = "11"  # vermelho
            out[f"les-{l['id']}"] = ev

        nxt = (dt.date.fromisoformat(day) + dt.timedelta(days=1)).isoformat()
        for h in loose_hw:
            tag = {"TOETS": "Toets", "GROTE_TOETS": "Grote toets"}.get(h["type"], "Huiswerk")
            ev = {
                "summary": f"{'⚠️' if h['type'] in ('TOETS', 'GROTE_TOETS') else '📝'} {tag} {h['vak'] or ''}".strip(),
                "location": "",
                "description": f"{_strip_html(h['onderwerp'])}\n{_strip_html(h['omschrijving'])}".strip(),
                "start": {"date": day},
                "end": {"date": nxt},
                "transparency": "transparent",
            }
            out[f"hw-{h['id'] or day + (h['onderwerp'] or '')[:40]}"] = ev

    for key, ev in out.items():
        if who:
            ev["summary"] = f"{ev['summary']} ({who})"
        ev["reminders"] = {"useDefault": False, "overrides": []}
        ev["extendedProperties"] = {"private": {"source": SRC, "somtoday_key": key,
                                                "hash": _ev_hash(ev)}}
    return out


def _ev_hash(ev: dict) -> str:
    payload = json.dumps({k: ev.get(k) for k in SYNC_KEYS}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha1(payload.encode()).hexdigest()[:16]


def plan_sync(desired: dict[str, dict], existing: list[dict]):
    """Devolve (criar, atualizar, apagar). Eventos duplicados no Google também são apagados."""
    by_key: dict[str, dict] = {}
    delete = []
    for ev in existing:
        key = ev.get("extendedProperties", {}).get("private", {}).get("somtoday_key")
        if not key or key not in desired or key in by_key:
            delete.append(ev)
        else:
            by_key[key] = ev
    create = [(k, ev) for k, ev in desired.items() if k not in by_key]
    update = [(by_key[k], ev) for k, ev in desired.items()
              if k in by_key and by_key[k]["extendedProperties"]["private"].get("hash")
              != ev["extendedProperties"]["private"]["hash"]]
    return create, update, delete


def _label(ev: dict) -> str:
    s = ev.get("start", {})
    when = (s.get("dateTime") or s.get("date") or "")[:16].replace("T", " ")
    return f"{when}  {ev.get('summary', '')}"


def sync_google(agenda: dict, calendar_id: str, start: dt.date, end: dt.date,
                who: str = "", dry_run: bool = False) -> dict:
    return sync_events(desired_events(agenda, who), calendar_id, start, end,
                       src=SRC, origin="Somtoday", dry_run=dry_run)


def sync_events(desired: dict[str, dict], calendar_id: str, start: dt.date, end: dt.date,
                src: str = SRC, origin: str = "Somtoday", dry_run: bool = False) -> dict:
    """Sincroniza um dicionário {chave: evento} com o calendário (genérico, usado também pelo Magister).
    Cada evento precisa de extendedProperties.private = {source, somtoday_key, hash}."""
    svc = google_service()
    existing, token = [], None
    t_min = dt.datetime.combine(start, dt.time.min).astimezone().isoformat()
    t_max = dt.datetime.combine(end + dt.timedelta(days=1), dt.time.min).astimezone().isoformat()
    while True:
        resp = svc.events().list(calendarId=calendar_id, timeMin=t_min, timeMax=t_max,
                                 privateExtendedProperty=f"source={src}", singleEvents=True,
                                 showDeleted=False, maxResults=2500, pageToken=token).execute()
        existing += resp.get("items", [])
        token = resp.get("nextPageToken")
        if not token:
            break

    if not desired and existing:
        raise RuntimeError(f"O {origin} devolveu 0 itens mas o Google tem eventos; "
                           "não vou apagar tudo por precaução (falha temporária?).")
    create, update, delete = plan_sync(desired, existing)
    ts = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    print(f"[{ts}] {start} → {end}: {len(desired)} itens no {origin}, {len(existing)} no Google | "
          f"+{len(create)} ~{len(update)} -{len(delete)}{' (dry-run)' if dry_run else ''}")
    for _, ev in create:
        print(f"  + {_label(ev)}")
    for old, ev in update:
        print(f"  ~ {_label(old)}  →  {_label(ev)}" if _label(old) != _label(ev) else f"  ~ {_label(ev)}")
    for ev in delete:
        print(f"  - {_label(ev)}")

    if not dry_run:
        for _, ev in create:
            svc.events().insert(calendarId=calendar_id, body=ev).execute()
        for old, ev in update:
            svc.events().update(calendarId=calendar_id, eventId=old["id"], body=ev).execute()
        for ev in delete:
            svc.events().delete(calendarId=calendar_id, eventId=ev["id"]).execute()
    return {"create": len(create), "update": len(update), "delete": len(delete)}


def notify_mac(title: str, msg: str) -> None:
    """Notificação no macOS (silenciosa em outros sistemas)."""
    import shutil, subprocess
    if shutil.which("osascript"):
        msg = msg.replace('"', "'")[:200]
        subprocess.run(["osascript", "-e", f'display notification "{msg}" with title "{title}"'],
                       check=False)


# --------------------------------------------------------------------------- #
def main() -> None:
    p = argparse.ArgumentParser(description="Busca a agenda do Somtoday.")
    p.add_argument("--school", default=os.environ.get("SOMTODAY_SCHOOL"),
                   help="nome (ou parte) da escola, para o 1º login (padrão: env SOMTODAY_SCHOOL)")
    p.add_argument("--tenant", default=os.environ.get("SOMTODAY_TENANT"),
                   help="UUID da escola (alternativa a --school; padrão: env SOMTODAY_TENANT)")
    p.add_argument("--user", help="usuário Somtoday (ou env SOMTODAY_USER)")
    p.add_argument("--manual", action="store_true", help="login pelo navegador (SSO)")
    p.add_argument("--login", action="store_true", help="força novo login")
    p.add_argument("--start", type=dt.date.fromisoformat, default=dt.date.today(), help="AAAA-MM-DD")
    p.add_argument("--days", type=int, default=7, help="quantos dias (padrão 7)")
    p.add_argument("--leerling", help="nome do aluno, se a conta tiver mais de um")
    p.add_argument("--json", action="store_true", help="saída em JSON")
    p.add_argument("--sync", action="store_true", help="sincroniza com o Google Calendar")
    p.add_argument("--weeks", type=int, default=int(os.environ.get("SOMTODAY_WEEKS", 4)),
                   help="semanas a sincronizar (padrão 4: atual + 3; env SOMTODAY_WEEKS)")
    p.add_argument("--calendar", default=os.environ.get("GOOGLE_CALENDAR_ID"),
                   help="ID do calendário Google (padrão: env GOOGLE_CALENDAR_ID)")
    p.add_argument("--dry-run", action="store_true", help="com --sync: só mostra o que mudaria")
    p.add_argument("--google-auth", action="store_true", help="autoriza o acesso ao Google Calendar")
    p.add_argument("--dump", metavar="ARQ", help="salva o JSON bruto das afspraken (debug)")
    args = p.parse_args()

    if args.google_auth:
        svc = google_service(interactive=True)
        print("Google autorizado. Calendários disponíveis:")
        for c in svc.calendarList().list().execute().get("items", []):
            print(f"  {c['id']}  —  {c.get('summary')}")
        return
    if args.sync:
        if not args.calendar:
            raise SystemExit("Defina GOOGLE_CALENDAR_ID (ou --calendar). Use --google-auth para ver os IDs.")
        args.start, end_sync = sync_window(weeks=args.weeks)
        args.days = (end_sync - args.start).days + 1

    def reauth() -> dict:
        tok = json.loads(TOKEN_FILE.read_text()) if TOKEN_FILE.exists() else None
        if tok and tok.get("refresh_token"):
            try:
                return refresh(tok)
            except LoginError as e:
                print(f"[aviso] {e}", file=sys.stderr)
        return get_token(args, force_login=True)

    api = Somtoday(get_token(args), reauth=reauth)
    leerlingen = api.leerlingen()
    if not leerlingen:
        raise SystemExit("A conta não devolveu nenhum aluno.")
    if args.leerling:
        leerlingen = [l for l in leerlingen if args.leerling.lower() in
                      f"{l.get('roepnaam', '')} {l.get('achternaam', '')}".lower()] or leerlingen
    leerling = leerlingen[0]

    end = args.start + dt.timedelta(days=args.days - 1)
    agenda = build_agenda(api, leerling, args.start, end)
    if args.dump:
        Path(args.dump).write_text(json.dumps(getattr(api, "raw_afspraken", []), indent=2, ensure_ascii=False))
    if args.sync:
        sync_google(agenda, args.calendar, args.start, end,
                    who=os.environ.get("SOMTODAY_LABEL", ""), dry_run=args.dry_run)
        return
    if args.json:
        json.dump(agenda, sys.stdout, indent=2, ensure_ascii=False)
        print()
    else:
        print_agenda(leerling.get("roepnaam", "aluno"), agenda)


if __name__ == "__main__":
    try:
        main()
    except LoginError as e:
        if "--sync" in sys.argv:
            notify_mac("Somtoday → Google", str(e))
        raise SystemExit(f"Erro de login: {e}")
    except Exception as e:
        if "--sync" in sys.argv:
            notify_mac("Somtoday → Google falhou", f"{type(e).__name__}: {e}")
        raise
