import gzip
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from conftest import make_user
from nyx4r4 import archive, fusion
from nyx4r4.config import settings
from nyx4r4.db import get_db
from nyx4r4.pipeline import ingest_event, normalize
from nyx4r4.security import utcnow


@pytest.mark.parametrize("devices,group", [
    ("firewall router switch accesspoint wifi hostapd dhcp", "network"),
    ("satellite satcom modem radio sip pbx", "communications"),
    ("openvpn ipsec wireguard", "remote-access"),
    ("plc modbus dnp3 opcua", "industrial"),
    ("postgres mysql mssql", "database"),
    ("exchange postfix smtp", "mail"),
    ("iis nginx apache", "web"),
    ("kerberos 4625 ldap", "identity"),
    ("ecommerce checkout", "commerce"),
    ("customapp", "custom"),
])
def test_log_hints(devices, group):
    for device in devices.split():
        raw = {"source_ip":"192.0.2.99", "message":device+" src=192.0.2.2 dst=2001:db8::1 action=deny"}
        event = normalize(raw,"syslog","syslog",utcnow())
        assert event["log_profile"]["family"] == group
        assert event["observer"]["ip"] == raw["source_ip"]
        assert event["source"]["ip"] == "192.0.2.2"
        assert event["destination"]["ip"] == "2001:db8::1"
        assert event["event"]["action"] == "deny"
        assert event["raw"] == raw


def test_formats():
    for text,fmt in [('{"srcip":"192.0.2.2"}',"json"),("CEF:0|lab|router|1|1|notice|5|src=192.0.2.2","cef")]:
        event = normalize({"message":text,"source_ip":"192.0.2.3"},"api","generic",utcnow())
        assert event["source"]["ip"] == "192.0.2.3"
        assert event["log_profile"]["format"] == fmt
    for text in ["{"*10000,"src=invalid", "foo", "{}", 'src="']:
        assert "source" not in normalize({"message":text},"api","log",utcnow())


def test_archive_policy(api, monkeypatch, tmp_path):
    tenant = api.user["tenant_id"]
    db = get_db()
    monkeypatch.setattr(archive,"volumes",lambda:{"SSD":tmp_path})
    for body in [{"volume":"SSD","days":30},{"volume":"/tmp","days":2,"confirm":True}]:
        assert api.post("/fusion/storage",body).status_code==422
    assert api.post("/fusion/storage",{"volume":"SSD","days":30,"confirm":True}).status_code==200
    now = datetime.now(timezone.utc)
    ingest_event(tenant,"api",{"ts":"2020-01-01T00:00:00Z","data":{"message":"old"}})
    monkeypatch.setattr(archive,"volumes",lambda:{})
    assert archive.rotate(db,tenant,"2021",now)==0
    monkeypatch.setattr(archive,"volumes",lambda:{"SSD":tmp_path})
    assert archive.rotate(db,tenant,"2021",now)==1
    file, = tmp_path.glob("*/*.jsonl.gz")
    assert hashlib.sha256(file.read_bytes()).hexdigest()==file.name.split(".")[0]
    assert json.loads(gzip.decompress(file.read_bytes()))["tenant_id"]==tenant
    import os
    unrelated = file.with_name("a"*64+".jsonl.gz")
    unrelated.write_bytes(b"separate fixture")
    for item in (file, unrelated):
        os.utime(item, (1,1))
    archive.rotate(db,tenant,"2021",now)
    assert file.exists()
    archive.rotate(db,tenant,"2021",now+timedelta(days=31))
    assert unrelated.exists()
    assert not file.exists()


def test_team_metrics_and_intel(api):
    member = make_user(api,email="ops@example.test")
    assert api.post("/fusion/team", {"member":"unknown","team":"Ops"}).status_code==404
    assert api.post("/fusion/team", {"member":member["id"],"team":"Ops"}).status_code==200
    tenant = api.user["tenant_id"]
    get_db().execute("INSERT INTO indicators(id,tenant_id,ioc_type,value,source,created_at) VALUES(?,?,?,?,?,?)",
                     ("i",tenant,"ip","192.0.2.7","fixture",utcnow()))
    assert api.post("/fusion/intel",{"value":"192.0.2.7"}).json()["matches"][0]["source"]=="fixture"
    assert not api.post("/fusion/intel",{"value":"%"}).json()["matches"]
    key = api.post("/deception/tokens", {"kind":"fake_credential"}).json()["token"]
    api.raw().get("/deception/"+key)
    row = get_db().one("SELECT id FROM alerts WHERE tenant_id=?",(tenant,))
    assert api.post("/alerts/"+row["id"]+"/claim",{}).status_code==200
    assert api.patch("/alerts/"+row["id"],{"status":"resolved","note":"test"}).status_code==200
    data = api.get("/fusion").json()
    assert any(u["team"]=="Ops" for u in data["members"])
    for field in ("mttd","mttr","mtta","assign_seconds"):
        assert data["metrics"][field] is not None
    assert api.get("/fusion?severity=unknown").json()["metrics"]["sample"]==0


def test_advice_mask_and_policy(api,monkeypatch):
    tenant = api.user["tenant_id"]
    ingest_event(tenant,"api",{"data":{"message":"mystery|value|customer-name"}})
    monkeypatch.setenv("NYX4R4_LOG_ADVICE","1")
    monkeypatch.setattr(settings,"ai_disabled",False)
    monkeypatch.setattr(settings,"ollama_url","https://example.invalid")
    assert not api.post("/fusion/advice",{}).json()["model"]
    monkeypatch.setattr(settings,"ollama_url","http://127.0.0.1:11434")
    def chat(messages,**kwargs):
        assert "customer-name" not in str(messages)
        assert "FIELD|FIELD|FIELD" in str(messages)
        return {"text":"Confirm delimiter"}
    monkeypatch.setattr(fusion.ai_runtime,"chat",chat)
    assert api.post("/fusion/advice",{}).json()["model"]
    monkeypatch.setattr(settings,"ai_disabled",True)
    assert not api.post("/fusion/advice",{}).json()["model"]
