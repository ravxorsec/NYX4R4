import asyncio
import json
import socket
from dataclasses import replace
from datetime import datetime

import pytest

from nyx4r4 import pipeline
from nyx4r4.config import settings
from nyx4r4.db import get_db
from nyx4r4.syslog import MAX_BYTES, Listener, parse_message, syslog_listener

IP = "127.0.0.1"
OLD = b"<34>Oct  5 22:14:15 router sshd[42]: login failed"
NEW = (b'<165>1 2026-01-02T05:04:05.123+02:00 node app 123 ID47 '
       b'[example@32473 key="a \\] b"][other] hello')


def test_3164():
    event = parse_message(OLD, IP)
    assert datetime.fromisoformat(event["ts"].replace("Z", "+00:00")).strftime("%m%d%H%M%S") == "1005221415"
    assert event["severity"] == 8
    assert event["data"] == {"host": "router", "source_ip": IP, "message": "sshd[42]: login failed",
                             "facility": 4, "syslog_severity": 2}


def test_5424():
    event = parse_message(NEW, IP)
    assert event["ts"] == "2026-01-02T03:04:05.123000Z"
    assert event["data"]["host"] == "node"
    assert event["data"]["message"] == "hello"
    assert parse_message(b"<13>1 - - - - - -", IP)["data"]["host"] == IP


@pytest.mark.parametrize("packet", [b"", b"bad", b"<13>1 incomplete", b"<192>" + OLD[4:],
                                    b"<13>Feb 31 12:30:00 node msg", OLD + b"\xff",
                                    b"<13>1 - host app - - [unterminated", NEW.replace(b"05:04", b"25:04")])
def test_malformed(packet):
    assert parse_message(packet, IP) is None


def test_unknown_oversize_and_queue_overflow(ctx):
    listener = Listener({IP: "tenant"}, 1)
    listener.datagram_received(OLD, ("192.0.2.1", 123))
    listener.datagram_received(OLD.ljust(MAX_BYTES + 1), (IP, 123))
    assert listener.queue.empty()
    listener.datagram_received(OLD.ljust(MAX_BYTES), (IP, 123))
    listener.datagram_received(NEW, (IP, 123))
    assert listener.queue.get_nowait() == ("tenant", IP, OLD.ljust(MAX_BYTES))
    metrics = ctx[0].get("/api/metrics").text
    assert "nyx4r4_syslog_queue_capacity 1\n" in metrics
    for reason in ("unknown_source", "oversize", "queue_full"):
        assert f"nyx4r4_syslog_dropped_{reason}_total 1\n" in metrics
    assert pipeline.metrics.snapshot()["dropped"] == 3


def test_udp_tcp_ingestion_and_audit(ctx):
    db = get_db()
    tenant = db.one("SELECT id FROM tenants")["id"]
    config = replace(settings, syslog_enabled=True, syslog_host=IP, syslog_port=0,
                     syslog_sources=json.dumps({IP: tenant}))

    async def exercise():
        async with syslog_listener(config) as port:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.sendto(b"broken", (IP, port))
                udp.sendto(OLD, (IP, port))
            _, writer = await asyncio.open_connection(IP, port)
            writer.write(OLD + b"\r\n" + str(len(NEW)).encode() + b" " + NEW + b"8193 ")
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            for _ in range(250):
                snap = pipeline.metrics.snapshot()
                if snap["ingested"] == 3 and snap["dropped"] == 2:
                    break
                await asyncio.sleep(.02)
            assert snap["syslog_dropped_malformed"] == snap["syslog_dropped_oversize"] == 1
        async with syslog_listener(replace(config, syslog_enabled=False)):
            pass

    asyncio.run(exercise())
    rows = db.query("SELECT * FROM events WHERE source='syslog'")
    assert len(rows) == 3
    assert all(row["tenant_id"] == tenant for row in rows)
    events = [json.loads(row["normalized_json"]) for row in rows]
    assert all(event["source"]["ip"] == IP for event in events)
    assert sorted(event["host"]["name"] for event in events) == ["node", "router", "router"]
    actions = db.query("SELECT action FROM audit_events WHERE action LIKE 'syslog.%' ORDER BY id")
    assert [row["action"] for row in actions] == [
        "syslog.config", "syslog.start", "syslog.stop", "syslog.config"]


@pytest.mark.parametrize("sources", ['{}', '{"invalid":"tenant"}', '{"127.0.0.1":"missing"}',
                                     '{"127.0.0.1":"a","127.0.0.1":"b"}'])
def test_bad_mapping_fails_closed(ctx, sources):
    async def exercise():
        config = replace(settings, syslog_enabled=True, syslog_host=IP, syslog_port=0,
                         syslog_sources=sources)
        async with syslog_listener(config):
            pytest.fail("listener started with an invalid mapping")

    with pytest.raises(ValueError):
        asyncio.run(exercise())


def test_failure_does_not_stop_consumer(ctx, monkeypatch):
    tenant = get_db().one("SELECT id FROM tenants")["id"]
    calls = []

    def ingest(tenant_id, source, payload):
        calls.append((tenant_id, source))
        if len(calls) == 1:
            raise RuntimeError("temporary failure")

    monkeypatch.setattr(pipeline, "ingest_event", ingest)

    async def exercise():
        listener = Listener({IP: tenant}, 2)
        listener.datagram_received(OLD, (IP, 123))
        listener.datagram_received(NEW, (IP, 123))
        worker = asyncio.create_task(listener.consume())
        try:
            await asyncio.wait_for(listener.queue.join(), 3)
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)

    asyncio.run(exercise())
    assert calls == [(tenant, "syslog")] * 2
    assert pipeline.metrics.snapshot()["syslog_dropped_ingest_error"] == 1


@pytest.mark.parametrize("key", ["PORT", "QUEUE_LIMIT"])
def test_invalid_numeric_setting_never_uses_default(monkeypatch, key):
    from nyx4r4.config import Settings
    monkeypatch.setenv("NYX4R4_SYSLOG_ENABLED", "1")
    monkeypatch.setenv("NYX4R4_SYSLOG_" + key, "oops")
    with pytest.raises(ValueError):
        Settings()


def test_shutdown_with_partial_tcp_frame(ctx):
    tenant = get_db().one("SELECT id FROM tenants")["id"]
    config = replace(settings, syslog_enabled=True, syslog_host=IP, syslog_port=0,
                     syslog_sources=json.dumps({IP: tenant}))

    async def exercise():
        async with syslog_listener(config) as port:
            reader, writer = await asyncio.open_connection(IP, port)
            writer.write(OLD + b"\n8123 unfinished")
            await writer.drain()
            for _ in range(250):
                if pipeline.metrics.snapshot()["ingested"]:
                    break
                await asyncio.sleep(.02)
            assert pipeline.metrics.snapshot()["ingested"] == 1
        assert await asyncio.wait_for(reader.read(), 2) == b""
        writer.close()
        await writer.wait_closed()
        async with syslog_listener(replace(config, syslog_port=port)):
            pass

    asyncio.run(exercise())
    assert pipeline.metrics.snapshot()["dropped"] == 0
    assert get_db().one("SELECT count(*) AS n FROM audit_events WHERE action='syslog.config'")["n"] == 2
