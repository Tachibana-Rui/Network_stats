from __future__ import annotations

import ipaddress
import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterable

from app.config import MetadataConfig
from app.database import Database


def metadata_for_ips(
    db: Database,
    config: MetadataConfig,
    ips: Iterable[str],
) -> dict[str, dict]:
    ip_list = list(dict.fromkeys(ips))
    if not ip_list:
        return {}

    now = int(time.time())
    cached = db.ip_metadata(ip_list)

    if config.enabled and config.max_resolve_per_request > 0:
        stale = [
            ip
            for ip in ip_list
            if not cached.get(ip) or int(cached[ip].get("expires_at") or 0) <= now
        ][: config.max_resolve_per_request]
        records = _resolve_many(stale, config, now)
        if records:
            db.upsert_ip_metadata(records)
            cached = db.ip_metadata(ip_list)

    return cached


def _resolve_many(ips: list[str], config: MetadataConfig, now: int) -> list[dict]:
    if not ips:
        return []

    max_workers = min(config.max_workers, len(ips))
    records: list[dict] = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_resolve_one, ip, config, now) for ip in ips]
        for future in as_completed(futures):
            records.append(future.result())
    return records


def _resolve_one(ip: str, config: MetadataConfig, now: int) -> dict:
    record = _empty_record(ip, now)
    try:
        address = ipaddress.ip_address(ip)
    except ValueError as exc:
        record.update(
            {
                "scope": "invalid",
                "location": "无效 IP",
                "error": str(exc),
                "expires_at": now + config.negative_ttl_seconds,
            }
        )
        return record

    record["hostname"] = _reverse_hostname(ip, config.hostname_timeout_seconds)
    scope, location, isp = _local_scope(address)
    record.update({"scope": scope, "location": location, "isp": isp})

    if scope != "public":
        record["expires_at"] = now + config.private_ttl_seconds
        return record

    try:
        geo = _fetch_geo(ip, config)
    except Exception as exc:
        record.update(
            {
                "error": _short_error(exc),
                "expires_at": now + config.negative_ttl_seconds,
            }
        )
        return record

    if not geo.get("success", False):
        record.update(
            {
                "error": str(geo.get("message") or "geo lookup failed"),
                "expires_at": now + config.negative_ttl_seconds,
                "source": "ipwho.is",
            }
        )
        return record

    connection = geo.get("connection") if isinstance(geo.get("connection"), dict) else {}
    country = _clean(geo.get("country"))
    region = _clean(geo.get("region"))
    city = _clean(geo.get("city"))
    location_parts = _dedupe([country, region, city])
    asn = connection.get("asn")

    record.update(
        {
            "location": " / ".join(location_parts) if location_parts else "公网",
            "country": country,
            "region": region,
            "city": city,
            "isp": _clean(connection.get("isp")) or _clean(connection.get("org")),
            "org": _clean(connection.get("org")),
            "asn": f"AS{asn}" if asn else "",
            "source": "ipwho.is",
            "expires_at": now + config.cache_ttl_seconds,
        }
    )
    return record


def _empty_record(ip: str, now: int) -> dict:
    return {
        "ip": ip,
        "hostname": "",
        "location": "",
        "country": "",
        "region": "",
        "city": "",
        "isp": "",
        "org": "",
        "asn": "",
        "scope": "",
        "source": "",
        "error": "",
        "updated_at": now,
        "expires_at": now,
    }


def _local_scope(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[str, str, str]:
    if address.is_loopback:
        return "loopback", "本机", "local"
    if address.is_link_local:
        return "link_local", "链路本地", "LAN"
    if address.is_multicast:
        return "multicast", "组播地址", "multicast"
    if address.is_unspecified:
        return "unspecified", "未指定地址", ""
    if address.is_reserved:
        return "reserved", "保留地址", ""
    if address.is_private:
        return "private", "私有网络", "LAN"
    return "public", "公网", ""


def _reverse_hostname(ip: str, timeout: float) -> str:
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        hostname, _, _ = socket.gethostbyaddr(ip)
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(old_timeout)
    hostname = hostname.rstrip(".")
    if hostname.endswith((".in-addr.arpa", ".ip6.arpa")):
        return ""
    return "" if hostname == ip else hostname


def _fetch_geo(ip: str, config: MetadataConfig) -> dict:
    quoted_ip = urllib.parse.quote(ip, safe="")
    url = config.geo_url_template.format(ip=quoted_ip)
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "network-stats/1.0",
        },
    )
    opener = None
    if config.http_proxy:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(
                {
                    "http": config.http_proxy,
                    "https": config.http_proxy,
                }
            )
        )

    if opener:
        response = opener.open(request, timeout=config.request_timeout_seconds)
    else:
        response = urllib.request.urlopen(request, timeout=config.request_timeout_seconds)

    with response:
        payload = response.read(64 * 1024)
    return json.loads(payload.decode("utf-8"))


def _clean(value: object) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _dedupe(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if not value:
            continue
        key = value.casefold()
        if key in seen:
            continue
        seen.add(key)
        result.append(value)
    return result


def _short_error(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}"
    if isinstance(exc, urllib.error.URLError):
        return str(exc.reason)
    return str(exc)[:200]
