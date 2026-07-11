from __future__ import annotations

import ipaddress
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated
from urllib.parse import parse_qs

import asyncio
import inspect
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
from app.ip_metadata import metadata_for_ips
from app.logging_setup import setup_logging, shutdown_logging
from app.nftables import NftablesManager
from app.system_stats import current_connections, file_size_info, log_file_info


BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
_TEMPLATE_RESPONSE_PARAMS = inspect.signature(templates.TemplateResponse).parameters


class BlockRequest(BaseModel):
    ips: list[str] = Field(min_length=1)
    reason: str | None = None
    expires_at: int | None = None


class BudgetUpdateRequest(BaseModel):
    monthly_limit_gb: float = Field(ge=-1)


def render_template(
    request: Request,
    name: str,
    context: dict,
    *,
    status_code: int = 200,
) -> HTMLResponse:
    context = {"request": request, **context}
    if "request" in _TEMPLATE_RESPONSE_PARAMS:
        return templates.TemplateResponse(
            request=request,
            name=name,
            context=context,
            status_code=status_code,
        )
    return templates.TemplateResponse(name, context, status_code=status_code)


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

    return render_template(
        request,
        "index.html",
        {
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

    return render_template(
        request,
        "login.html",
        {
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
        return render_template(
            request,
            "login.html",
            {
                "configured": False,
                "error": "auth.admin_token 为空，请先在 config.yaml 中设置一个长随机值。",
            },
            status_code=503,
        )

    fields = parse_qs((await request.body()).decode("utf-8"), keep_blank_values=True)
    token = fields.get("token", [""])[0]
    if not admin_token_matches(config, token):
        return render_template(
            request,
            "login.html",
            {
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
        "budget": _budget_status(config, db),
        "collector": collector.status,
        "nftables": {
            "enabled": config.nftables.enabled,
            "available": request.app.state.nft.available(),
            "table": config.nftables.table,
        },
    }


@app.get("/api/top")
async def top_ips(
    config: Annotated[AppConfig, Depends(get_config)],
    db: Annotated[Database, Depends(get_db)],
    _: Annotated[None, Depends(require_admin)],
    k: int = Query(20, ge=1, le=1000),
    minutes: int = Query(60, ge=1, le=43200),
    direction: str = Query("all", pattern="^(all|in|out)$"),
    ip_version: str = Query("all", pattern="^(all|4|6)$"),
    filter: str = Query("", max_length=500),
) -> dict:
    now = int(time.time())
    from_ts = now - minutes * 60
    selected_ip_version = int(ip_version) if ip_version in {"4", "6"} else None
    if _filter_uses_metadata(filter):
        candidates = db.top_ips(
            from_ts=from_ts,
            to_ts=now + 1,
            limit=min(max(k * 5, 50), 1000),
            direction=direction,
            ip_version=selected_ip_version,
        )
        await asyncio.to_thread(
            metadata_for_ips,
            db,
            config.metadata,
            [str(row["ip"]) for row in candidates],
        )
    rows = db.top_ips(
        from_ts=from_ts,
        to_ts=now + 1,
        limit=k,
        direction=direction,
        ip_version=selected_ip_version,
        filter_expr=filter,
    )
    metadata = await asyncio.to_thread(
        metadata_for_ips,
        db,
        config.metadata,
        [str(row["ip"]) for row in rows],
    )
    for row in rows:
        row["metadata"] = metadata.get(str(row["ip"]), {})
    return {
        "from": from_ts,
        "to": now,
        "k": k,
        "minutes": minutes,
        "direction": direction,
        "ip_version": ip_version,
        "filter": filter,
        "items": rows,
    }


@app.get("/api/ports")
async def top_ports(
    config: Annotated[AppConfig, Depends(get_config)],
    db: Annotated[Database, Depends(get_db)],
    _: Annotated[None, Depends(require_admin)],
    k: int = Query(20, ge=1, le=1000),
    minutes: int = Query(60, ge=1, le=43200),
    direction: str = Query("all", pattern="^(all|in|out)$"),
    protocol: str = Query("all", pattern="^(all|tcp|udp)$"),
    peer: bool = Query(True),
) -> dict:
    now = int(time.time())
    from_ts = now - minutes * 60
    if peer:
        rows = db.top_port_peers(
            from_ts=from_ts,
            to_ts=now + 1,
            limit=k,
            direction=direction,
            protocol=protocol,
        )
        metadata = await asyncio.to_thread(
            metadata_for_ips,
            db,
            config.metadata,
            [str(row["peer_ip"]) for row in rows if row.get("peer_ip")],
        )
        for row in rows:
            row["metadata"] = metadata.get(str(row.get("peer_ip")), {})
    else:
        rows = db.top_ports(
            from_ts=from_ts,
            to_ts=now + 1,
            limit=k,
            direction=direction,
            protocol=protocol,
        )
    return {
        "from": from_ts,
        "to": now,
        "k": k,
        "minutes": minutes,
        "direction": direction,
        "protocol": protocol,
        "peer": peer,
        "items": rows,
    }


@app.get("/api/budget")
async def budget_status(
    config: Annotated[AppConfig, Depends(get_config)],
    db: Annotated[Database, Depends(get_db)],
    _: Annotated[None, Depends(require_admin)],
) -> dict:
    return _budget_status(config, db)


@app.put("/api/budget")
async def update_budget(
    payload: Annotated[BudgetUpdateRequest, Body()],
    config: Annotated[AppConfig, Depends(get_config)],
    db: Annotated[Database, Depends(get_db)],
    _: Annotated[None, Depends(require_admin)],
) -> dict:
    if payload.monthly_limit_gb < 0:
        limit_bytes = -1
    else:
        limit_bytes = int(payload.monthly_limit_gb * 1_000_000_000)
    db.set_setting("budget.monthly_limit_bytes", str(limit_bytes))
    return _budget_status(config, db)


@app.get("/api/blocks")
async def blocks(
    db: Annotated[Database, Depends(get_db)],
    _: Annotated[None, Depends(require_admin)],
) -> dict:
    return {"items": db.active_blocks()}


@app.get("/api/suspicious")
async def suspicious_events(
    db: Annotated[Database, Depends(get_db)],
    _: Annotated[None, Depends(require_admin)],
    limit: int = Query(50, ge=1, le=200),
) -> dict:
    return {"items": db.suspicious_events(limit=limit)}


@app.post("/api/suspicious/{event_id}/dismiss")
async def dismiss_suspicious_event(
    event_id: int,
    db: Annotated[Database, Depends(get_db)],
    _: Annotated[None, Depends(require_admin)],
) -> dict:
    dismissed = db.dismiss_suspicious_event(event_id)
    if not dismissed:
        raise HTTPException(status_code=404, detail="suspicious event not found")
    return {"ok": True}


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


def _filter_uses_metadata(filter_expr: str) -> bool:
    lowered = filter_expr.casefold()
    keys = (
        "host:",
        "hostname:",
        "主机:",
        "主机名:",
        "isp:",
        "org:",
        "asn:",
        "location:",
        "loc:",
        "country:",
        "region:",
        "city:",
        "归属:",
        "地区:",
    )
    return any(key in lowered for key in keys)


def _budget_status(config: AppConfig, db: Database) -> dict:
    usage = db.monthly_usage()
    raw_limit = db.get_setting("budget.monthly_limit_bytes")
    if raw_limit is None:
        limit = int(config.budget.monthly_limit_bytes)
        source = "config"
    else:
        try:
            limit = int(raw_limit)
        except ValueError:
            limit = int(config.budget.monthly_limit_bytes)
            source = "config"
        else:
            source = "database"
    total = int(usage["total_bytes"])
    unlimited = limit < 0
    ratio = total / limit if limit > 0 else 0.0
    level = "unlimited" if unlimited else "ok"
    if not unlimited and config.budget.enabled and ratio >= config.budget.protect_ratio:
        level = "protect"
    elif not unlimited and config.budget.enabled and ratio >= config.budget.critical_ratio:
        level = "critical"
    elif not unlimited and config.budget.enabled and ratio >= config.budget.warning_ratio:
        level = "warning"

    return {
        "enabled": config.budget.enabled,
        "auto_protect": config.budget.auto_protect,
        "month": usage["month"],
        "limit_bytes": limit,
        "limit_gb": -1 if unlimited else limit / 1_000_000_000,
        "limit_source": source,
        "unlimited": unlimited,
        "in_bytes": usage["in_bytes"],
        "out_bytes": usage["out_bytes"],
        "total_bytes": total,
        "ratio": ratio,
        "warning_ratio": config.budget.warning_ratio,
        "critical_ratio": config.budget.critical_ratio,
        "protect_ratio": config.budget.protect_ratio,
        "level": level,
        "protect_active": bool(
            not unlimited
            and config.budget.enabled
            and ratio >= config.budget.protect_ratio
        ),
        "updated_at": usage["updated_at"],
    }
