"""Optional UDP and TCP syslog. NYX4R4_SYSLOG_SOURCES is a JSON IP-to-tenant-ID map."""
from __future__ import annotations

import asyncio
import json
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from . import pipeline
from .config import Settings
from .db import get_db
from .security import audit

MAX_BYTES = 8192
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
PRI = re.compile(r"<(0|[1-9][0-9]{0,2})>")
LEGACY = re.compile(r"([A-Za-z]{3}) ( [1-9]|[0-9]{1,2}) (\d\d):(\d\d):(\d\d) ([!-~]{1,255}) (.+)", re.ASCII | re.S)
STAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)", re.ASCII)
ELEMENT = re.compile(r'\[[!#-<>-\\^-~]{1,32}(?: [!#-<>-\\^-~]{1,32}="(?:[^"\\\]]|\\.)*")*\]', re.S)


def parse_message(packet: bytes, peer: str) -> dict | None:
    if not packet or len(packet) > MAX_BYTES or b"\0" in packet:
        return None
    try:
        text = packet.decode("utf-8")
        prefix = PRI.match(text)
        if not prefix or (priority := int(prefix[1])) > 191:
            return None
        body = text[prefix.end():]
        now = datetime.now(timezone.utc)
        if body.startswith("1 "):
            _, stamp, host, app, proc, msgid, rest = body.split(" ", 6)
            for value, limit in zip((host, app, proc, msgid), (255, 48, 128, 32)):
                if len(value) > limit or not re.fullmatch(r"[!-~]+", value):
                    return None
            if stamp != "-" and not STAMP.fullmatch(stamp):
                return None
            ts = now if stamp == "-" else datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            pos = 0
            if rest.startswith("-"):
                pos = 1
            else:
                while element := ELEMENT.match(rest, pos):
                    pos = element.end()
            if not pos or (pos < len(rest) and rest[pos] != " "):
                return None
            message = rest[pos + 1:].removeprefix("\ufeff")
        else:
            match = LEGACY.fullmatch(body)
            if not match:
                return None
            month, day, hour, minute, second, host, message = match.groups()
            ts = datetime(now.year, MONTHS.index(month) + 1, int(day), int(hour),
                          int(minute), int(second), tzinfo=timezone.utc)
            if ts > now + timedelta(days=1):
                ts = ts.replace(year=now.year - 1)
        level = priority % 8
        return {"ts": ts.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
                "event_type": "syslog", "severity": (10, 9, 8, 7, 5, 3, 2, 1)[level],
                "data": {"host": peer if host == "-" else host, "source_ip": peer,
                         "message": message, "facility": priority // 8, "syslog_severity": level}}
    except (ValueError, OverflowError):
        return None


def _ingest(tenant: str, payload: dict) -> None:
    if not get_db().one("SELECT id FROM tenants WHERE id=? AND status='active'", (tenant,)):
        pipeline.metrics.drop_syslog("inactive_tenant")
        return
    pipeline.ingest_event(tenant, "syslog", payload)


class Listener(asyncio.DatagramProtocol):
    def __init__(self, sources: dict[str, str], limit: int):
        if limit <= 0:
            raise ValueError("syslog queue limit must be positive")
        self.sources = sources
        self.queue: asyncio.Queue[tuple[str, str, bytes]] = asyncio.Queue(maxsize=limit)
        self.clients: dict[asyncio.StreamWriter, asyncio.Task] = {}
        pipeline.metrics.syslog_queue_capacity = limit
        self.closed = False

    def datagram_received(self, data, addr):
        if self.closed:
            return
        peer = str(ip_address(addr[0]))
        tenant = self.sources.get(peer)
        if tenant is None:
            pipeline.metrics.drop_syslog("unknown_source")
        elif len(data) > MAX_BYTES:
            pipeline.metrics.drop_syslog("oversize")
        else:
            try:
                self.queue.put_nowait((tenant, peer, data))
                pipeline.metrics.syslog_queue_depth = self.queue.qsize()
            except asyncio.QueueFull:
                pipeline.metrics.drop_syslog("queue_full")

    async def consume(self):
        while True:
            tenant, peer, data = await self.queue.get()
            pipeline.metrics.syslog_queue_depth = self.queue.qsize()
            try:
                payload = parse_message(data, peer)
                if payload is None:
                    pipeline.metrics.drop_syslog("malformed")
                else:
                    await asyncio.to_thread(_ingest, tenant, payload)
            except Exception:
                pipeline.metrics.drop_syslog("ingest_error")
            finally:
                self.queue.task_done()

    async def tcp(self, reader, writer):
        addr = writer.get_extra_info("peername")
        try:
            if self.closed or not addr:
                return
            if str(ip_address(addr[0])) not in self.sources:
                pipeline.metrics.drop_syslog("unknown_source")
                return
            if len(self.clients) >= 64:
                pipeline.metrics.drop_syslog("connections")
                return
            self.clients[writer] = asyncio.current_task()
            while not self.closed:
                packet = await asyncio.wait_for(_frame(reader), timeout=30)
                if packet is None:
                    break
                self.datagram_received(packet, addr)
        except (asyncio.LimitOverrunError, OverflowError):
            pipeline.metrics.drop_syslog("oversize")
        except (ValueError, asyncio.IncompleteReadError):
            if not self.closed:
                pipeline.metrics.drop_syslog("malformed")
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()
            self.clients.pop(writer, None)


async def _frame(reader):
    """RFC 6587 octet counting or LF/CRLF framing. Close on lost framing."""
    first = await reader.read(1)
    if not first:
        return None
    if first.isdigit():
        digits = first
        while (ch := await reader.readexactly(1)) != b" ":
            if not ch.isdigit():
                raise ValueError
            if len(digits) >= len(str(MAX_BYTES)):
                raise OverflowError
            digits += ch
        size = int(digits)
        if size > MAX_BYTES:
            raise OverflowError
        if digits.startswith(b"0"):
            raise ValueError
        return await reader.readexactly(size)
    if first == b"\n":
        return b""
    return (first + await reader.readuntil(b"\n"))[:-1].removesuffix(b"\r")


def _sources(pairs):
    result = {}
    for key, tenant in pairs:
        address = ip_address(key)
        if address.is_unspecified or address.is_multicast or getattr(address, "scope_id", None):
            raise ValueError("syslog requires unscoped unicast source addresses")
        peer = str(address)
        if peer in result or not isinstance(tenant, str) or not tenant.strip():
            raise ValueError("invalid or duplicate syslog mapping")
        result[peer] = tenant
    return result


def _audit_config(settings, sources):
    db = get_db()
    by_tenant = {}
    for ip, tenant in sources.items():
        by_tenant.setdefault(tenant, []).append(ip)
    previous = {r["tenant_id"]: json.loads(r["detail_json"]) for r in db.query(
        "SELECT tenant_id, detail_json FROM audit_events WHERE id IN "
        "(SELECT MAX(id) FROM audit_events WHERE action='syslog.config' GROUP BY tenant_id)")}
    for tenant in previous.keys() | by_tenant.keys():
        peers = sorted(by_tenant.get(tenant, []))
        detail = {"enabled": bool(peers)}
        if peers:
            detail.update(host=settings.syslog_host, port=settings.syslog_port,
                          queue_limit=settings.syslog_queue_limit, sources=peers)
        if previous.get(tenant) != detail:
            audit(tenant, "system", "syslog.config", detail=detail)


@asynccontextmanager
async def syslog_listener(settings: Settings):
    if not settings.syslog_enabled:
        _audit_config(settings, {})
        yield
        return
    host = ip_address(settings.syslog_host)
    if not host.is_loopback and not settings.allow_public_bind:
        raise ValueError("non-loopback syslog requires NYX4R4_ALLOW_PUBLIC_BIND=1")
    if not 0 <= settings.syslog_port <= 65535:
        raise ValueError("invalid syslog port")
    sources = json.loads(settings.syslog_sources, object_pairs_hook=_sources)
    if not isinstance(sources, dict) or not sources:
        raise ValueError("NYX4R4_SYSLOG_SOURCES requires an IP-to-tenant-ID object")
    tenants = set(sources.values())
    if tenants - {r["id"] for r in get_db().query("SELECT id FROM tenants WHERE status='active'")}:
        raise ValueError("unknown or inactive syslog tenant")
    listener = Listener(sources, settings.syslog_queue_limit)
    server = await asyncio.start_server(listener.tcp, str(host), settings.syslog_port,
                                        limit=MAX_BYTES, start_serving=False)
    async with server:
        port = server.sockets[0].getsockname()[1]
        udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: listener, local_addr=(str(host), port))
        worker = asyncio.create_task(listener.consume())
        started = []
        try:
            _audit_config(settings, sources)
            await server.start_serving()
            for tenant in tenants:
                audit(tenant, "system", "syslog.start", detail={"port": port})
                started.append(tenant)
            yield port
        finally:
            listener.closed = True
            server.close()
            udp.close()
            clients = list(listener.clients.values())
            for task in clients:
                task.cancel()
            await asyncio.gather(*clients, return_exceptions=True)
            await listener.queue.join()
            pipeline.metrics.syslog_queue_capacity = 0
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)
            for tenant in started:
                audit(tenant, "system", "syslog.stop", detail={"port": port})
