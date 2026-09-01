#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
server.py — console web local para criar uma regra de firewall e aplicá-la à frota.

    python3 server.py --open

Segurança:
  - escuta apenas em 127.0.0.1;
  - acesso protegido por uma chave de sessão gerada a cada subida e impressa no terminal;
  - Host e Origin validados (proteção contra DNS rebinding);
  - o token fica só na memória do processo: não vai para disco, para o log nem para o
    navegador (a interface recebe apenas os 4 últimos caracteres).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.cookies
import json
import os
import secrets
import threading
import time
import traceback
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

import azion
import catalog
import engine

BASE_DIR = Path(__file__).resolve().parent
UI_DIR = BASE_DIR / "ui"
HISTORY_DIR = Path(
    os.environ.get("AZION_RULE_BUILDER_HOME", Path.home() / ".azion-rule-builder")
) / "history"
HISTORY_DIR.mkdir(parents=True, exist_ok=True)

SESSION_KEY = secrets.token_urlsafe(24)
COOKIE_NAME = "arb_session"
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "[::1]"}

CONFIG: Dict[str, Any] = {
    "client": None,
    "api_version": azion.DEFAULT_API_VERSION,
    "base_url": azion.default_base_url(azion.DEFAULT_API_VERSION),
    "concurrency": 4,
    "verbose": False,
    "token_hint": None,
    # base_url escolhida na linha de comando (o mock, por exemplo). Quando fixada, trocar
    # de versão pela tela não pode sobrescrever a escolha do usuário.
    "base_url_pinned": False,
}
CONFIG_LOCK = threading.Lock()

JOBS: Dict[str, Dict[str, Any]] = {}
JOBS_LOCK = threading.Lock()

FIREWALL_CACHE: Dict[str, Any] = {"data": None, "at": 0.0}
NETWORK_LIST_CACHE: Dict[str, Any] = {"data": None, "at": 0.0}
CACHE_TTL = 60.0


# --------------------------------------------------------------------------------------
# Token
# --------------------------------------------------------------------------------------


def drop_caches() -> None:
    FIREWALL_CACHE.update({"data": None, "at": 0.0})
    NETWORK_LIST_CACHE.update({"data": None, "at": 0.0})


def set_token(
    token: str, base_url: Optional[str] = None, api_version: Optional[str] = None
) -> None:
    version = azion.normalize_api_version(api_version or CONFIG["api_version"])
    url = base_url or CONFIG["base_url"]
    with CONFIG_LOCK:
        CONFIG["client"] = azion.make_client(
            token=token, api_version=version, base_url=url, verbose=CONFIG["verbose"]
        )
        CONFIG["api_version"] = version
        CONFIG["base_url"] = url
        CONFIG["token_hint"] = ("…" + token[-4:]) if len(token) > 4 else "…"
    drop_caches()


def clear_token() -> None:
    with CONFIG_LOCK:
        CONFIG["client"] = None
        CONFIG["token_hint"] = None
    drop_caches()


def set_api_version(api_version: str) -> None:
    """Troca a versão da API em uso, reaproveitando o token que já está na memória.

    A base_url acompanha a versão, a menos que tenha sido fixada na linha de comando.
    A frota e as Network Lists em cache são descartadas: elas vêm de outra API agora.
    """
    version = azion.normalize_api_version(api_version)
    with CONFIG_LOCK:
        if version == CONFIG["api_version"]:
            return
        client = CONFIG["client"]
        url = CONFIG["base_url"] if CONFIG["base_url_pinned"] else azion.default_base_url(version)
        CONFIG["api_version"] = version
        CONFIG["base_url"] = url
        if client is not None:
            CONFIG["client"] = azion.make_client(
                token=client.token, api_version=version, base_url=url,
                verbose=CONFIG["verbose"],
            )
    drop_caches()


def jobs_running() -> bool:
    with JOBS_LOCK:
        return any(j["status"] in ("queued", "running") for j in JOBS.values())


def fetch_firewalls(client: azion.AzionClient, force: bool = False) -> List[dict]:
    now = time.time()
    if not force and FIREWALL_CACHE["data"] is not None and now - FIREWALL_CACHE["at"] < CACHE_TTL:
        return FIREWALL_CACHE["data"]
    data = client.list_firewalls()
    FIREWALL_CACHE.update({"data": data, "at": now})
    return data


def fetch_network_lists(client: azion.AzionClient, force: bool = False) -> List[dict]:
    now = time.time()
    if (not force and NETWORK_LIST_CACHE["data"] is not None
            and now - NETWORK_LIST_CACHE["at"] < CACHE_TTL):
        return NETWORK_LIST_CACHE["data"]
    data = client.list_network_lists()
    NETWORK_LIST_CACHE.update({"data": data, "at": now})
    return data


# --------------------------------------------------------------------------------------
# Jobs
# --------------------------------------------------------------------------------------


def new_job(kind: str, params: dict) -> Dict[str, Any]:
    job = {
        "id": secrets.token_hex(8),
        "kind": kind,          # "plan" | "apply"
        "params": params,      # NUNCA contém o token
        "status": "queued",
        "total": 0,
        "done": 0,
        "phase": "preparando",
        # a versão de API fica gravada no histórico: a mesma regra vira um corpo diferente
        # na v3 e na v4, e sem isso o registro não diz o que de fato foi enviado
        "api_version": CONFIG["api_version"],
        "base_url": CONFIG["base_url"],
        "rule": None,
        "wire": None,
        "description": "",
        "plans": [],
        "results": [],
        "summary": {},
        "error": None,
        "log": [],
        "started_at": time.time(),
        "finished_at": None,
    }
    with JOBS_LOCK:
        JOBS[job["id"]] = job
    return job


def log(job: dict, message: str) -> None:
    job["log"].append({"t": time.strftime("%H:%M:%S"), "m": message})
    del job["log"][:-400]


def run_job(job: dict) -> None:
    client: Optional[azion.AzionClient] = CONFIG["client"]
    if client is None:
        job.update(status="error", error="token não configurado", finished_at=time.time())
        return

    params = job["params"]
    remove = bool(params.get("remove"))
    update_only = bool(params.get("update_only"))
    try:
        job["status"] = "running"
        job["phase"] = "montando a regra"

        rule = engine.build_rule(params["rule_spec"])
        job["rule"] = rule
        job["wire"] = azion.rule_to_wire(rule, client.api_version)
        job["description"] = engine.describe_rule(rule)
        log(job, f"API {client.api_version} — {job['description']}")

        job["phase"] = "carregando frota"
        firewalls = fetch_firewalls(client)
        by_id = {str(f.get("id")): f for f in firewalls}

        wanted = [str(i) for i in (params.get("target_ids") or [])]
        targets = [by_id[i] for i in wanted if i in by_id]
        if not targets:
            raise engine.ValidationError("nenhum firewall alvo selecionado")

        job["total"] = len(targets)
        job["phase"] = "simulando"
        log(job, f"{len(targets)} firewall(s) alvo")

        lock = threading.Lock()

        def do_plan(fw: dict) -> dict:
            plan = engine.plan_for_firewall(client, fw, rule, remove=remove, update_only=update_only)
            with lock:
                job["done"] += 1
                log(job, f"#{plan['firewall_id']} {plan['firewall_name']}: "
                         f"{plan['action']} — {plan['reason'] or plan.get('error') or ''}")
            return plan

        with concurrent.futures.ThreadPoolExecutor(max_workers=CONFIG["concurrency"]) as pool:
            plans = list(pool.map(do_plan, targets))

        plans.sort(key=lambda p: str(p["firewall_name"] or "").lower())
        job["plans"] = plans
        job["summary"] = engine.summarize(plans)

        if job["kind"] == "plan":
            job["status"] = "done"
            job["phase"] = "simulação concluída (nada foi escrito)"
            log(job, "plan concluído — nenhuma escrita foi feita")
            return

        # ---- apply
        writable = [p for p in plans if p["action"] in ("CREATE", "UPDATE", "DELETE")]
        job["done"] = 0
        job["total"] = len(writable)
        job["phase"] = "aplicando"
        log(job, f"aplicando em {len(writable)} firewall(s)")

        def do_apply(plan: dict) -> dict:
            out = engine.apply_plan(client, plan, rule)
            with lock:
                job["done"] += 1
                log(job, f"#{out['firewall_id']} {out['firewall_name']}: "
                         f"{out['action']} {out['status']}"
                         + (f" — {out['error']}" if out["error"] else ""))
            return out

        with concurrent.futures.ThreadPoolExecutor(max_workers=CONFIG["concurrency"]) as pool:
            results = list(pool.map(do_apply, writable))

        job["results"] = results
        failed = sum(1 for r in results if r["status"] == "error")
        job["summary"]["APPLIED_OK"] = sum(1 for r in results if r["status"] == "ok")
        job["summary"]["APPLIED_ERROR"] = failed

        # Confere relendo. A API pode responder 201 e mesmo assim ter ignorado campos
        # que não reconhece; sem esta releitura, isso passa despercebido.
        job["phase"] = "conferindo o que foi gravado"
        job["done"] = 0
        gravados = [p for p in plans
                    if any(r["firewall_id"] == p["firewall_id"] and r["status"] == "ok"
                           for r in results)]
        job["total"] = len(gravados)

        def do_verify(plan: dict) -> dict:
            out = engine.verify_applied(client, plan, rule, removed=remove)
            with lock:
                job["done"] += 1
                if not out["ok"]:
                    log(job, f"#{out['firewall_id']} {out['firewall_name']}: "
                             f"DIVERGÊNCIA — {out['problem']}")
            return out

        with concurrent.futures.ThreadPoolExecutor(max_workers=CONFIG["concurrency"]) as pool:
            checks = list(pool.map(do_verify, gravados))

        job["verification"] = checks
        divergentes = [c for c in checks if not c["ok"]]
        job["summary"]["VERIFIED_OK"] = len(checks) - len(divergentes)
        if divergentes:
            job["summary"]["MISMATCH"] = len(divergentes)
            log(job, f"ATENÇÃO: {len(divergentes)} firewall(s) gravaram diferente do enviado")

        job["status"] = "done" if (failed == 0 and not divergentes) else "partial"
        job["phase"] = ("concluído e conferido" if (failed == 0 and not divergentes)
                        else "concluído COM DIVERGÊNCIA — confira o log")
        FIREWALL_CACHE["at"] = 0.0

    except (engine.ValidationError, azion.TranslationError) as exc:
        job["status"] = "error"
        job["phase"] = "regra inválida"
        job["error"] = str(exc)
        log(job, str(exc))
    except Exception as exc:  # noqa: BLE001
        job["status"] = "error"
        job["phase"] = "erro"
        job["error"] = f"{type(exc).__name__}: {exc}"
        log(job, job["error"])
        traceback.print_exc()
    finally:
        job["finished_at"] = time.time()
        if job["kind"] == "apply":
            persist(job)


def persist(job: dict) -> None:
    """Grava o apply em disco — trilha de auditoria local. `plan` não é gravado."""
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(job["started_at"]))
    path = HISTORY_DIR / f"{stamp}-{job['id']}.json"
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(job, fh, indent=2, ensure_ascii=False)
    except OSError as exc:
        log(job, f"falha ao gravar histórico: {exc}")


def history_index() -> List[dict]:
    items = []
    for path in sorted(HISTORY_DIR.glob("*.json"), reverse=True)[:100]:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                job = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        items.append({
            "file": path.name,
            "id": job.get("id"),
            "description": job.get("description"),
            "summary": job.get("summary"),
            "status": job.get("status"),
            "api_version": job.get("api_version"),
            "started_at": job.get("started_at"),
            "remove": bool((job.get("params") or {}).get("remove")),
            "update_only": bool((job.get("params") or {}).get("update_only")),
        })
    return items


# --------------------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    server_version = "azion-rule-builder"

    def log_message(self, fmt, *args):
        if CONFIG["verbose"]:
            super().log_message(fmt, *args)

    # -- helpers ------------------------------------------------------------------------

    def _json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
        return host in ALLOWED_HOSTS

    def _authorized(self) -> bool:
        raw = self.headers.get("Cookie")
        if not raw:
            return False
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(raw)
        except http.cookies.CookieError:
            return False
        morsel = jar.get(COOKIE_NAME)
        return bool(morsel and secrets.compare_digest(morsel.value, SESSION_KEY))

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length))
        except json.JSONDecodeError:
            return {}

    def _need_token(self) -> bool:
        return CONFIG["client"] is None

    # -- GET ----------------------------------------------------------------------------

    def do_GET(self):  # noqa: N802
        if not self._host_ok():
            return self._json(403, {"error": "host não permitido"})
        parsed = urllib.parse.urlparse(self.path)
        path, query = parsed.path, urllib.parse.parse_qs(parsed.query)

        if path == "/":
            key = (query.get("k") or [""])[0]
            if key and secrets.compare_digest(key, SESSION_KEY):
                self.send_response(302)
                self.send_header(
                    "Set-Cookie",
                    f"{COOKIE_NAME}={SESSION_KEY}; Path=/; HttpOnly; SameSite=Strict",
                )
                self.send_header("Location", "/")
                self.end_headers()
                return
            if not self._authorized():
                return self._json(401, {"error": "abra a URL com a chave impressa no terminal"})
            return self._serve_ui()

        if not self._authorized():
            return self._json(401, {"error": "não autorizado"})

        if path == "/api/state":
            return self._json(200, {
                "base_url": CONFIG["base_url"],
                "base_url_pinned": CONFIG["base_url_pinned"],
                "concurrency": CONFIG["concurrency"],
                "api_version": CONFIG["api_version"],
                "api_versions": list(azion.API_VERSIONS),
                "history_dir": str(HISTORY_DIR),
                "token_set": not self._need_token(),
                "token_hint": CONFIG["token_hint"],
                "catalog": catalog.as_json(),
            })

        if path == "/api/firewalls":
            if self._need_token():
                return self._json(428, {"error": "token não configurado", "need_token": True})
            force = (query.get("refresh") or ["0"])[0] == "1"
            try:
                return self._json(200, {"firewalls": fetch_firewalls(CONFIG["client"], force)})
            except azion.ApiError as exc:
                return self._json(502, {"error": str(exc)})

        if path == "/api/network-lists":
            if self._need_token():
                return self._json(428, {"error": "token não configurado", "need_token": True})
            force = (query.get("refresh") or ["0"])[0] == "1"
            try:
                return self._json(200, {"network_lists": fetch_network_lists(CONFIG["client"], force)})
            except azion.ApiError as exc:
                return self._json(502, {"error": str(exc)})

        if path.startswith("/api/jobs/"):
            job_id = path.split("/")[3]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
            if not job:
                return self._json(404, {"error": "job não encontrado"})
            return self._json(200, job)

        if path == "/api/history":
            return self._json(200, {"items": history_index()})

        if path.startswith("/api/history/"):
            name = os.path.basename(path.split("/", 3)[3])
            target = HISTORY_DIR / name
            if not target.exists() or target.parent != HISTORY_DIR:
                return self._json(404, {"error": "registro não encontrado"})
            with open(target, "r", encoding="utf-8") as fh:
                return self._json(200, json.load(fh))

        return self._json(404, {"error": "rota não encontrada"})

    def _serve_ui(self) -> None:
        path = UI_DIR / "index.html"
        if not path.exists():
            return self._json(500, {"error": "ui/index.html não encontrado"})
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)

    # -- POST ---------------------------------------------------------------------------

    def do_POST(self):  # noqa: N802
        if not self._host_ok():
            return self._json(403, {"error": "host não permitido"})
        origin = self.headers.get("Origin")
        if origin and urllib.parse.urlparse(origin).hostname not in ALLOWED_HOSTS:
            return self._json(403, {"error": "origem não permitida"})
        if not self._authorized():
            return self._json(401, {"error": "não autorizado"})

        path = urllib.parse.urlparse(self.path).path
        body = self._body()

        if path == "/api/token":
            return self._handle_token(body)

        if path == "/api/api-version":
            if jobs_running():
                return self._json(409, {"error": "há job em execução; aguarde"})
            try:
                set_api_version(str(body.get("api_version") or ""))
            except ValueError as exc:
                return self._json(400, {"error": str(exc)})
            return self._json(200, {
                "api_version": CONFIG["api_version"],
                "base_url": CONFIG["base_url"],
                "token_set": not self._need_token(),
            })

        if path == "/api/preview":
            # monta a regra e devolve o JSON, sem tocar na API. Alimenta o painel
            # "JSON que será enviado" da interface — por isso o corpo é traduzido para a
            # versão de API selecionada: é esse o JSON que sai daqui.
            try:
                rule = engine.build_rule(body.get("rule_spec") or {})
                wire = azion.rule_to_wire(rule, CONFIG["api_version"])
            except engine.ValidationError as exc:
                return self._json(400, {"error": str(exc)})
            except azion.TranslationError as exc:
                return self._json(400, {"error": str(exc)})
            return self._json(200, {
                "rule": wire,
                "api_version": CONFIG["api_version"],
                "description": engine.describe_rule(rule),
                "required_modules": catalog.required_modules(rule),
            })

        if path in ("/api/plan", "/api/apply"):
            if self._need_token():
                return self._json(428, {"error": "token não configurado", "need_token": True})
            kind = "plan" if path.endswith("plan") else "apply"
            if kind == "apply" and body.get("confirm") != "APLICAR":
                return self._json(400, {"error": "confirmação ausente"})
            if body.get("remove") and body.get("update_only"):
                return self._json(400, {"error": "modo remoção e modo alteração são exclusivos"})
            try:
                # valida a regra E a tradução para a versão em uso, antes de abrir o job:
                # descobrir que o behavior não tem equivalente na v4 no meio de um apply
                # em 80 firewalls é tarde demais
                azion.rule_to_wire(
                    engine.build_rule(body.get("rule_spec") or {}), CONFIG["api_version"]
                )
            except (engine.ValidationError, azion.TranslationError) as exc:
                return self._json(400, {"error": str(exc)})

            job = new_job(kind, {
                "rule_spec": body.get("rule_spec") or {},
                "target_ids": body.get("target_ids") or [],
                "remove": bool(body.get("remove")),
                "update_only": bool(body.get("update_only")),
            })
            threading.Thread(target=run_job, args=(job,), daemon=True).start()
            return self._json(202, {"job_id": job["id"]})

        if path == "/api/settings":
            try:
                value = int(body.get("concurrency", CONFIG["concurrency"]))
            except (TypeError, ValueError):
                return self._json(400, {"error": "concorrência inválida"})
            CONFIG["concurrency"] = max(1, min(16, value))
            return self._json(200, {"concurrency": CONFIG["concurrency"]})

        return self._json(404, {"error": "rota não encontrada"})

    def _handle_token(self, body: dict):
        if body.get("action") == "clear":
            if jobs_running():
                return self._json(409, {"error": "há job em execução; aguarde"})
            clear_token()
            return self._json(200, {"token_set": False, "token_hint": None})

        token = str(body.get("token") or "").strip()
        if not token:
            return self._json(400, {"error": "token vazio"})
        if jobs_running():
            return self._json(409, {"error": "há job em execução; aguarde"})

        # valida antes de adotar: um token ruim não pode derrubar um que já funciona
        probe = azion.make_client(
            token=token, api_version=CONFIG["api_version"],
            base_url=CONFIG["base_url"], verbose=CONFIG["verbose"],
        )
        try:
            probe.list_firewalls()
        except azion.ApiError as exc:
            if exc.status in (401, 403):
                return self._json(401, {"error": "token recusado pela API (401/403)"})
            return self._json(502, {"error": f"não foi possível validar o token: {exc}"})

        set_token(token, base_url=CONFIG["base_url"])
        return self._json(200, {"token_set": True, "token_hint": CONFIG["token_hint"]})


# --------------------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Cria uma regra de Edge Firewall e aplica na frota inteira"
    )
    parser.add_argument("--port", type=int, default=8801)
    parser.add_argument("--host", default="127.0.0.1", help="não exponha em 0.0.0.0")
    parser.add_argument("--api-version", choices=list(azion.API_VERSIONS),
                        default=azion.DEFAULT_API_VERSION,
                        help="versão da API da Azion (padrão: v4). Dá para trocar na tela.")
    parser.add_argument("--base-url", default=None,
                        help="sobrescreve a base URL da versão escolhida (ex.: o mock). "
                             "Quando informada, fica fixa mesmo se a versão mudar na tela.")
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--open", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    CONFIG["api_version"] = args.api_version
    CONFIG["base_url"] = args.base_url or azion.default_base_url(args.api_version)
    CONFIG["base_url_pinned"] = args.base_url is not None
    CONFIG["concurrency"] = max(1, min(16, args.concurrency))
    CONFIG["verbose"] = args.verbose

    token = os.environ.get("AZION_TOKEN")
    if token:
        set_token(token, base_url=CONFIG["base_url"], api_version=args.api_version)
        token_line = f"  token: {CONFIG['token_hint']} (via AZION_TOKEN)"
    else:
        token_line = "  token: ausente — informe na tela"

    url = f"http://{args.host}:{args.port}/?k={SESSION_KEY}"
    print("\n  Azion Rule Builder — console local")
    print(f"  API {CONFIG['api_version']}: {CONFIG['base_url']}"
          + ("  (deprecada)" if CONFIG["api_version"] == "v3" else "")
          + ("  [fixa]" if CONFIG["base_url_pinned"] else ""))
    print(token_line)
    print(f"  histórico: {HISTORY_DIR}")
    print("\n  Abra no navegador:\n")
    print(f"    {url}\n")
    print("  (a chave muda a cada reinício; Ctrl+C para encerrar)\n")

    if args.open:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nencerrando…")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
