from __future__ import annotations

import ipaddress
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated
from urllib.parse import parse_qs

import asyncio
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from app.auth import (
    admin_token_matches,
    auth_configured,
    auth_enabled,
    clear_session_cookie,
    request_is_authenticated,
    require_authenticated,
    set_session_cookie,
)
from app.collector import TrafficCollector
from app.config import AppConfig, load_config
from app.database import Database
from app.logging_setup import setup_logging, shutdown_logging
from app.nftables import NftablesManager
from app.system_stats import current_connections, file_size_info, log_file_info


BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


class BlockRequest(BaseModel):
    ips: list[str] = Field(min_length=1)
    reason: str | None = None
    expires_at: int | None = None


def load_runtime_config() -> AppConfig:
    return load_config(os.environ.get("NETSTATS_CONFIG", "config.yaml"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    config = load_runtime_config()
    setup_logging(config.logging)

    db = Database(config.database.path)
    db.initialize()
    nft = NftablesManager(config.nftables)
    collector = TrafficCollector(config, db, nft)

    app.state.config = config
    app.state.db = db
    app.state.nft = nft
    app.state.collector = collector

    task = asyncio.create_task(collector.run())
    try:
        yield
    finally:
        collector.stop()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        shutdown_logging()


app = FastAPI(title="Network Stats", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


def get_config(request: Request) -> AppConfig:
    return request.app.state.config


def get_db(request: Request) -> Database:
    return request.app.state.db


def get_nft(request: Request) -> NftablesManager:
    return request.app.state.nft


def require_admin(
    request: Request,
    x_admin_token: Annotated[str | None, Header()] = None,
    authorization: Annotated[str | None, Header()] = None,
) -> None:
    config = get_config(request)
    require_authenticated(
        request,
        config,
        x_admin_token=x_admin_token,
        authorization=authorization,
    )


@app.get("/", response_class=HTMLResponse)
async def index(request: Request, config: Annotated[AppConfig, Depends(get_config)]):
    if auth_enabled(config) and not request_is_authenticated(request, config):
        return RedirectResponse("/login", status_code=303)

    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "default_top_k": config.web.default_top_k,
            "default_minutes": config.web.default_minutes,
            "refresh_seconds": config.web.refresh_seconds,
            "auth_enabled": auth_enabled(config),
        },
    )


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, config: Annotated[AppConfig, Depends(get_config)]):
    if not auth_enabled(config):
        return RedirectResponse("/", status_code=303)
    if request_is_authenticated(request, config):
        return RedirectResponse("/", status_code=303)

    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "configured": auth_configured(config),
            "error": None,
        },
        status_code=200 if auth_configured(config) else 503,
    )


@app.post("/login", response_class=HTMLResponse)
async def login(request: Request, config: Annotated[AppConfig, Depends(get_config)]):
    if not auth_enabled(config):
        return RedirectResponse("/", status_code=303)
    if not auth_configured(config):
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "configured": False,
                "error": "auth.admin_token 为空，请先在 config.yaml 中设置一个长随机值。",
            },
            status_code=503,
        )

    fields = parse_qs((await request.body()).decode("utf-8"), keep_blank_values=True)
    token = fields.get("token", [""])[0]
    if not admin_token_matches(config, token):
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "configured": True,
                "error": "登录口令不正确。",
            },
            status_code=401,
        )

    response = RedirectResponse("/", status_code=303)
    set_session_cookie(response, config)
    return response


@app.post("/logout")
async def logout(config: Annotated[AppConfig, Depends(get_config)]):
    response = RedirectResponse("/login", status_code=303)
    clear_session_cookie(response, config)
    return response


@app.get("/api/health")
async def health() -> dict:
    return {"ok": True, "time": int(time.time())}


@app.get("/api/status")
async def status(
    request: Request,
    config: Annotated[AppConfig, Depends(get_config)],
    db: Annotated[Database, Depends(get_db)],
    _: Annotated[None, Depends(require_admin)],
) -> dict:
    collector = request.app.state.collector
    return {
        "time": int(time.time()),
        "connections": current_connections(),
        "log_file": log_file_info(config.logging.file),
        "database_file": file_size_info(config.database.path),
        "totals": db.totals(),
        "collector": collector.status,
        "nftables": {
            "enabled": config.nftables.enabled,
            "available": request.app.state.nft.available(),
            "table": config.nftables.table,
        },
    }


@app.get("/api/top")
async def top_ips(
    db: Annotated[Database, Depends(get_db)],
    _: Annotated[None, Depends(require_admin)],
    k: int = Query(20, ge=1, le=1000),
    minutes: int = Query(60, ge=1, le=43200),
    direction: str = Query("all", pattern="^(all|in|out)$"),
) -> dict:
    now = int(time.time())
    from_ts = now - minutes * 60
    rows = db.top_ips(from_ts=from_ts, to_ts=now + 1, limit=k, direction=direction)
    return {
        "from": from_ts,
        "to": now,
        "k": k,
        "minutes": minutes,
        "direction": direction,
        "items": rows,
    }


@app.get("/api/blocks")
async def blocks(
    db: Annotated[Database, Depends(get_db)],
    _: Annotated[None, Depends(require_admin)],
) -> dict:
    return {"items": db.active_blocks()}


@app.post("/api/block")
async def block_ips(
    request: Request,
    payload: Annotated[BlockRequest, Body()],
    db: Annotated[Database, Depends(get_db)],
    nft: Annotated[NftablesManager, Depends(get_nft)],
    _: Annotated[None, Depends(require_admin)],
) -> dict:
    added: list[dict] = []
    for raw_ip in payload.ips:
        ip = _validate_block_ip(raw_ip, request.app.state.config)
        db.upsert_block(
            ip=str(ip),
            ip_version=ip.version,
            reason=payload.reason,
            expires_at=payload.expires_at,
            created_by="api",
        )
        result = nft.block_ips([str(ip)])[0]
        added.append({"ip": str(ip), "nftables": result.ok, "message": result.message})
    return {"items": added}


@app.delete("/api/block/{ip}")
async def unblock_ip(
    ip: str,
    db: Annotated[Database, Depends(get_db)],
    nft: Annotated[NftablesManager, Depends(get_nft)],
    _: Annotated[None, Depends(require_admin)],
) -> dict:
    address = ipaddress.ip_address(ip)
    db.disable_block(str(address))
    result = nft.unblock_ips([str(address)])[0]
    return {"ip": str(address), "nftables": result.ok, "message": result.message}


@app.post("/api/collector/run")
async def run_collector_once(
    request: Request,
    _: Annotated[None, Depends(require_admin)],
) -> dict:
    collector = request.app.state.collector
    rows = await asyncio.to_thread(collector.run_once)
    return {"rows": rows, "status": collector.status}


def _validate_block_ip(raw_ip: str, config: AppConfig) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"invalid IP: {raw_ip}") from exc

    if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        raise HTTPException(status_code=400, detail=f"refusing to block special IP: {ip}")

    for raw_cidr in config.nftables.trusted_cidrs:
        try:
            network = ipaddress.ip_network(raw_cidr, strict=False)
        except ValueError:
            continue
        if ip.version == network.version and ip in network:
            raise HTTPException(status_code=400, detail=f"refusing to block trusted IP: {ip}")
    return ip
