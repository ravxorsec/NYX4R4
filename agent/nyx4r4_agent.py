#!/usr/bin/env python3
"""RAVXOR NYXARA endpoint agent (Linux-first, single file, standard library only).

What it does
  * Enrols once with a one-time token, receives an agent token, stores it in a 0600 file.
  * Collects process, authentication, file-integrity, network, and system information.
  * Ships events in signed batches to /api/ingest with at-least-once delivery.
  * Buffers events on disk when the server is unreachable and resumes automatically.
  * Sends heartbeats and obeys the policy the server returns.
  * Refuses to run shell commands from the server: there is no remote shell.

What it does not do (honest limits)
  * No kernel driver: process and network sampling is polling-based (default 5 s).
  * No mTLS yet: the agent token is sent over TLS when the server uses HTTPS.
    mTLS and certificate rotation are on the roadmap (docs/roadmap.md).
  * Windows collection is limited; see docs/installation.md for WSL2 notes.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import platform
import subprocess
try:
    import pwd  # POSIX only; Windows agents skip the account collector
except ImportError:  # pragma: no cover - platform dependent
    pwd = None  # type: ignore[assignment]
import shutil
import signal
import socket
import ssl
import sys
import time
import tempfile
import urllib.error
import urllib.request
import urllib.parse
from pathlib import Path

VERSION = "0.2.1"
STATE_DIR = Path(os.environ.get("NYX4R4_AGENT_STATE", "~/.nyx4r4-agent")).expanduser()
STATE_FILE = STATE_DIR / "state.json"
BUFFER_FILE = STATE_DIR / "buffer.jsonl"
SEEN_FILE = STATE_DIR / "seen.json"
MAX_BUFFER_EVENTS = 5000
BATCH_SIZE = 50


def _ssl_context() -> ssl.SSLContext | None:
    """Trust an extra CA certificate when NYX4R4_CA_CERT is set (self-signed LAN server)."""
    ca_file = os.environ.get("NYX4R4_CA_CERT", "").strip()
    if not ca_file:
        return None
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(cafile=ca_file)
    return ctx


class _RejectRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validate_origin(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if (not parts.hostname or parts.username is not None or parts.password is not None
            or parts.path not in ("", "/") or parts.query or parts.fragment
            or parts.scheme not in ("http", "https") or parts.port == 0
            or (parts.scheme == "http" and parts.hostname not in {"localhost", "127.0.0.1", "::1"})):
        raise ValueError("use an HTTPS server origin or loopback HTTP")


def _transport(context):
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _RejectRedirects(),
                                       urllib.request.HTTPSHandler(context=context))


class Agent:
    def __init__(self, url: str, token: str = "", state_dir: Path = STATE_DIR, run_once: bool = False) -> None:
        self.url = url.rstrip("/")
        _validate_origin(self.url)
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        self.state_file = self.state_dir / "state.json"
        self.buffer_file = self.state_dir / "buffer.jsonl"
        self.seen_file = self.state_dir / "seen.json"
        self.run_once = run_once
        self.stop = False
        self.state = self._load_state()
        if self.state.get("server", self.url) != self.url:
            raise ValueError("server changed: use a new state directory and re-enroll")
        self.state["server"] = self.url
        if self.state.get("agent_token"):
            self._save_state()
        if token:
            self.state["agent_token"] = token
            self._save_state()
        self.seen = self._load_seen()
        self.hostname = os.environ.get("NYX4R4_HOSTNAME") or socket.gethostname()

    # ------------------------------------------------------------ state
    def _load_state(self) -> dict:
        if self.state_file.exists():
            try:
                return json.loads(self.state_file.read_text())
            except (ValueError, OSError):
                pass
        return {}

    def _save_state(self) -> None:
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state))
        os.chmod(tmp, 0o600)
        tmp.replace(self.state_file)

    def _load_seen(self) -> dict:
        if self.seen_file.exists():
            try:
                return json.loads(self.seen_file.read_text())
            except (ValueError, OSError):
                pass
        return {"pids": [], "files": {}, "users": [], "ports": []}

    def _save_seen(self) -> None:
        tmp = self.seen_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.seen))
        os.chmod(tmp, 0o600)
        tmp.replace(self.seen_file)

    # ------------------------------------------------------------ http
    def _request(self, path: str, payload: dict | None = None, *, auth: bool = True,
                 token: str | None = None, timeout: int = 10) -> dict:
        url = self.url + path
        data = json.dumps(payload).encode() if payload is not None else None
        headers = {"Content-Type": "application/json", "User-Agent": f"nyx4r4-agent/{VERSION}"}
        if auth:
            headers["X-API-Key"] = token or self.state.get("agent_token", "")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
        with _transport(_ssl_context()).open(req, timeout=timeout) as resp:
            body = resp.read().decode() or "{}"
        return json.loads(body)

    # ------------------------------------------------------------ enrolment
    def enroll(self, enroll_token: str) -> None:
        payload = {"token": enroll_token, "hostname": self.hostname, "version": VERSION,
                   "site": os.environ.get("NYX4R4_SITE"), "ip": self._primary_ip(), "os": platform.platform()}
        resp = self._request("/api/agents/enroll", payload, auth=False)
        self.state["agent_id"] = resp["agent_id"]
        self.state["agent_token"] = resp["token"]
        self.state["collection"] = resp.get("collection", "standard")
        self._save_state()
        print(f"Enrolled as agent {resp['agent_id']}. Token stored in {self.state_file} (mode 0600).")

    # ------------------------------------------------------------ collectors
    def _primary_ip(self) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("192.0.2.1", 9))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except OSError:
            return ""

    def _event(self, event_type: str, data: dict) -> dict:
        return {"event_type": event_type, "source": "agent", "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "data": {"hostname": self.hostname, **data}}

    def collect_processes(self) -> list[dict]:
        events = []
        current = []
        proc = Path("/proc")
        if not proc.exists():
            # macOS / BSD fallback using the standard ps command.
            if shutil.which("ps"):
                try:
                    out = subprocess.run(["ps", "-eo", "pid=,ppid=,user=,comm=,args="], capture_output=True,
                                         text=True, timeout=8, check=False).stdout
                    for line in out.splitlines():
                        parts = line.strip().split(None, 4)
                        if len(parts) < 4 or not parts[0].isdigit():
                            continue
                        pid = int(parts[0])
                        current.append(pid)
                        if pid in self.seen["pids"] or pid == os.getpid():
                            continue
                        events.append(self._event("process_start", {
                            "process": parts[3].split("/")[-1], "pid": pid, "ppid": int(parts[1]),
                            "parent": "", "command": (parts[4] if len(parts) > 4 else parts[3])[:2000],
                            "username": parts[2]}))
                    self.seen["pids"] = current
                except (OSError, subprocess.SubprocessError, ValueError):
                    pass
            elif platform.system() == "Windows":
                try:
                    out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True,
                                         text=True, timeout=8, check=False).stdout
                    for line in out.splitlines():
                        parts = [p.strip('"') for p in line.split('","')]
                        if len(parts) < 2:
                            continue
                        key = parts[0] + ":" + parts[1]
                        if key not in self.seen.get("win_procs", []):
                            events.append(self._event("process_start", {
                                "process": parts[0], "pid": None, "parent": "",
                                "command": parts[0], "username": ""}))
                            self.seen.setdefault("win_procs", []).append(key)
                except (OSError, subprocess.SubprocessError):
                    pass
            return events
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                comm = (entry / "comm").read_text().strip()
            except OSError:
                continue
            current.append(pid)
            if pid in self.seen["pids"] or pid == os.getpid():
                continue
            try:
                cmdline = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "ignore").strip()
            except OSError:
                cmdline = ""
            ppid = None
            parent_name = ""
            user = ""
            try:
                stat_fields = (entry / "stat").read_text().split(") ", 1)[1].split()
                ppid = int(stat_fields[1])
                try:
                    parent_name = (proc / str(ppid) / "comm").read_text().strip()
                except OSError:
                    parent_name = ""
                uid = int(stat_fields[5])
                if pwd is not None:
                    try:
                        user = pwd.getpwuid(uid).pw_name
                    except KeyError:
                        user = str(uid)
            except (OSError, IndexError, ValueError):
                pass
            events.append(self._event("process_start", {
                "process": comm, "pid": pid, "parent": parent_name, "ppid": ppid,
                "command": cmdline[:2000] or comm, "username": user}))
        self.seen["pids"] = current
        return events

    def collect_auth(self) -> list[dict]:
        events = []
        users = []
        if pwd is None:
            return events
        try:
            for entry in pwd.getpwall():
                if entry.pw_uid >= 1000 or entry.pw_name == "root":
                    users.append(entry.pw_name)
        except OSError:
            return events
        new_users = [u for u in users if u not in self.seen["users"]]
        if self.seen["users"]:
            for user in new_users:
                events.append(self._event("account_created", {"username": user}))
        self.seen["users"] = users
        log = Path("/var/log/auth.log")
        offset = self.seen.get("auth_offset", 0)
        if log.exists():
            try:
                size = log.stat().st_size
                if size < offset:
                    offset = 0
                with log.open("r", errors="ignore") as fh:
                    fh.seek(offset)
                    for line in fh.readlines()[-200:]:
                        if "Failed password" in line or "Invalid user" in line:
                            user = line.split(" for ")[-1].split(" from ")[0].strip() if " for " in line else "unknown"
                            ip = line.split(" from ")[-1].split()[0] if " from " in line else ""
                            events.append(self._event("auth_failure", {"username": user, "src_ip": ip,
                                                                      "message": line.strip()[:300]}))
                        elif "Accepted publickey" in line or "Accepted password" in line:
                            user = line.split(" for ")[-1].split(" from ")[0].strip() if " for " in line else "unknown"
                            ip = line.split(" from ")[-1].split()[0] if " from " in line else ""
                            events.append(self._event("auth_success", {"username": user, "src_ip": ip,
                                                                      "message": line.strip()[:300]}))
                self.seen["auth_offset"] = size
            except OSError:
                pass
        return events

    def collect_files(self) -> list[dict]:
        events = []
        paths = os.environ.get("NYX4R4_FIM_PATHS", "/etc/passwd:/etc/shadow:/etc/sudoers:/etc/hosts:/etc/ssh/sshd_config")
        for path in [p for p in paths.split(":") if p]:
            target = Path(path)
            if not target.exists() or not target.is_file():
                continue
            try:
                st = target.stat()
                data = target.read_bytes()
            except OSError:
                # Unreadable files (for example /etc/shadow as a non-root user) are skipped.
                continue
            digest = hashlib.sha256(data).hexdigest()
            previous = self.seen["files"].get(path)
            if previous is not None and previous.get("sha256") != digest:
                events.append(self._event("file_change", {
                    "path": path, "action": "modified", "sha256": digest, "old_sha256": previous.get("sha256"),
                    "username": "system"}))
            self.seen["files"][path] = {"sha256": digest, "size": st.st_size, "mtime": int(st.st_mtime)}
        return events

    def collect_network(self) -> list[dict]:
        events = []
        if self.seen.get("isolated"):
            return events
        listening = []
        for name in ("/proc/net/tcp", "/proc/net/tcp6"):
            target = Path(name)
            if not target.exists():
                continue
            try:
                lines = target.read_text().splitlines()[1:]
            except OSError:
                continue
            for line in lines:
                parts = line.split()
                if len(parts) < 4 or parts[3] != "0A":
                    continue
                local = parts[1]
                port = int(local.split(":")[1], 16)
                listening.append(port)
        new_ports = [p for p in sorted(set(listening)) if p not in self.seen["ports"]]
        for port in new_ports:
            events.append(self._event("network_listen", {"destination": {"port": port}, "process": "unknown"}))
        self.seen["ports"] = sorted(set(listening))
        return events

    def collect_posture(self) -> list[dict]:
        """Observe local metadata only. Do not read scripts, arguments or syscall buffers."""
        if platform.system() != "Linux" or time.time() - self.seen.get("posture_at", 0) < 900:
            return []
        import itertools
        self.seen["posture_at"] = time.time()
        files = {}
        for directory in ("/etc/systemd/system", "/etc/systemd/system/multi-user.target.wants",
                          "/etc/cron.d", "/etc/cron.daily", "/etc/xdg/autostart"):
            try:
                with os.scandir(directory) as entries:
                    for entry in itertools.islice(entries, 200):
                        info = entry.stat(follow_symlinks=False)
                        files[entry.path] = [info.st_mtime_ns, info.st_size, info.st_mode]
            except OSError:
                continue
        old = self.seen.get("startup", files)
        self.seen["startup"] = files
        changes = sorted(k for k in set(files) | set(old) if files.get(k) != old.get(k))
        gaps = []
        counts = {}
        try:
            with open("/proc/modules", encoding="ascii") as modules:
                for line in itertools.islice(modules, 512):
                    name = line.split()[0]
                    if not (Path("/sys/module") / name).is_dir():
                        gaps.append("module inventory mismatch")
                        break
            with open("/sys/fs/cgroup/cgroup.procs", encoding="ascii") as tasks:
                ids = {p.strip() for p in itertools.islice(tasks, 256)}
            with os.scandir("/proc") as entries:
                visible = {e.name for e in itertools.islice(entries, 8192)}
            if any(p.isdecimal() and p != "0" and (Path("/proc") / p / "status").exists()
                   for p in ids - visible):
                gaps.append("process inventory mismatch")
        except (OSError, UnicodeError, IndexError):
            pass
        try:
            with open("/proc/self/io", encoding="ascii") as counters:
                for line in counters:
                    key, value = line.split(":")
                    if key in ("syscr", "syscw"):
                        counts[key] = int(value)
        except (OSError, ValueError):
            pass
        details = {}
        if os.getenv("NYX4R4_PACKAGE_INVENTORY") == "1":
            # Read only installed package names and versions, never scripts or arguments.
            try:
                with open("/var/lib/dpkg/status", "rb") as stream:
                    records = stream.read(8 * 1024 * 1024 + 1)
                packages = []
                for record in records[:8 * 1024 * 1024].decode("utf-8", "replace").split("\n\n"):
                    fields = dict(line.split(": ", 1) for line in record.splitlines()
                                  if line.startswith(("Package: ", "Version: ", "Status: ")))
                    if fields.get("Status") == "install ok installed" and fields.get("Version") and fields.get("Package"):
                        packages.append({"name": fields["Package"], "version": fields["Version"]})
                details = {"packages": packages[:2000], "partial": len(records)>8 * 1024 * 1024 or len(packages)>2000}
            except OSError:
                pass
        return [self._event("host_inventory", {**details, "startup_entries": len(files), "persistence_changes": changes[:32],
                     "visibility_gaps": gaps, "agent_io_syscalls": counts})]

    def collect_inventory(self) -> list[dict]:
        events = []
        try:
            mem = {}
            for line in Path("/proc/meminfo").read_text().splitlines():
                k, v = line.split(":", 1)
                mem[k] = v.strip()
            events.append(self._event("host_inventory", {
                "host": {"name": self.hostname, "os": platform.platform()},
                "software": {"kernel": platform.release()},
                "memory": mem.get("MemTotal", ""),
                "note": "Periodic inventory snapshot."}))
        except OSError:
            pass
        return events

    # ------------------------------------------------------------ buffer / ship
    def enqueue(self, events: list[dict]) -> None:
        if not events:
            return
        fd = os.open(self.buffer_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as fh:
            for ev in events:
                fh.write(json.dumps(ev) + "\n")
        os.chmod(self.buffer_file, 0o600)
        self._trim_buffer()

    def _replace_buffer(self, lines: list[str]) -> None:
        # Never truncate the last durable copy while writing its replacement.
        fd, name = tempfile.mkstemp(dir=self.state_dir, prefix=".queue-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                out.writelines(line + "\n" for line in lines)
                out.flush()
                os.fsync(out.fileno())
            os.replace(name, self.buffer_file)
        finally:
            Path(name).unlink(missing_ok=True)

    def _trim_buffer(self) -> None:
        try:
            lines = self.buffer_file.read_text().splitlines()
        except OSError:
            return
        if len(lines) > MAX_BUFFER_EVENTS:
            dropped = len(lines) - MAX_BUFFER_EVENTS
            self._replace_buffer(lines[-MAX_BUFFER_EVENTS:])
            print(f"[buffer] full: dropped {dropped} oldest events")

    def flush(self) -> int:
        if not self.buffer_file.exists():
            return 0
        try:
            lines = self.buffer_file.read_text().splitlines()
        except OSError:
            return 0
        if not lines:
            return 0
        sent = 0
        while lines:
            try:
                batch = [json.loads(x) for x in lines[:BATCH_SIZE]]
                if not all(isinstance(event, dict) for event in batch):
                    raise ValueError
            except (ValueError, RecursionError):
                print("[ship] damaged queue record: preserve the queue and repair it before retrying")
                break
            payload = {"source": "agent", "events": batch}
            # HMAC over the body with the agent token, checked by proxies/connectors.
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
            signature = hmac.new(self.state.get("agent_token", "").encode(), canonical, hashlib.sha256).hexdigest()
            try:
                import urllib.request as ur
                req = ur.Request(self.url + "/api/ingest", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", "X-API-Key": self.state.get("agent_token", ""),
                                          "X-Nyx4r4-Signature": signature}, method="POST")
                with _transport(_ssl_context()).open(req, timeout=15) as resp:
                    result = json.loads(resp.read(1_048_577))
                    accepted = result.get("accepted") if isinstance(result, dict) else None
                    if type(accepted) is not int or accepted != len(batch):
                        raise ValueError("incomplete acknowledgement")
            except (OSError, ValueError, RecursionError):
                print(f"[ship] no complete acknowledgement, keeping {len(lines)} events buffered")
                break
            lines = lines[BATCH_SIZE:]
            sent += len(batch)
        if sent:
            self._replace_buffer(lines)
        return sent

    def offered_files(self):
        # The endpoint owner controls the list. The server may only select from it.
        if self.state.get("collection", "standard") != "standard":
            return []
        try:
            offered = json.loads(os.getenv("NYX4R4_DLP_FILES", "[]"))
            if not isinstance(offered, list):
                return []
            return [p for p in offered[:32] if isinstance(p, str) and len(p) <= 400
                    and all(ord(c) >= 32 for c in p) and Path(p).is_absolute()]
        except (ValueError, OSError):
            return []

    def collect_watched(self):
        import re
        import stat
        results = []
        for name in set(self.offered_files()).intersection(self.seen.get("watch_paths", [])):
            path = Path(name)
            try:
                if path.resolve(strict=True) != path or not path.is_file():
                    continue
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                with os.fdopen(os.open(path, flags), "rb") as f:
                    info = os.fstat(f.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    data = f.read(65536)
                key = "dlp:" + name
                fingerprint = (info.st_mtime_ns, info.st_size, hashlib.sha256(data).hexdigest())
                if self.seen.get(key) == list(fingerprint):
                    continue
                self.seen[key] = list(fingerprint)
                patterns = {"private_key": rb"-----BEGIN [A-Z ]*PRIVATE KEY-----",
                            "credential": rb"(?i)\b(password|api_key|secret)\s*[:=]\s*\S+",
                            "email": rb"[\w.+-]{1,64}@[\w.-]{1,253}\.[A-Za-z]{2,63}"}
                sample = data
                if data.startswith((b"\xff\xfe", b"\xfe\xff")):
                    sample = data.decode("utf-16", errors="replace").encode("utf-8")
                findings = [label for label, regex in patterns.items() if re.search(regex, sample)]
                results.append(self._event("dlp_observation", {"path": name, "size": info.st_size,
                                           "sample_bytes": len(data), "findings": findings}))
            except (OSError, RuntimeError):
                continue
        return results

    def heartbeat(self) -> None:
        if not self.state.get("agent_id"):
            return
        try:
            body = {
                "version": VERSION, "status": "ok",
                "buffer_depth": len(self.buffer_file.read_text().splitlines()) if self.buffer_file.exists() else 0}
            if self.state.get("agent_id"):
                body["agent_id"] = self.state["agent_id"]
            body["available_paths"] = self.offered_files()
            resp = self._request("/api/agents/heartbeat", body)
            if resp.get("agent_id"):
                self.state["agent_id"] = resp["agent_id"]
                self._save_state()
            policy = resp.get("policy") or {}
            self.seen["watch_paths"] = policy.get("watch_paths", [])
            self.seen["isolated"] = "isolated" in policy.get("state", [])
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as exc:
            print(f"[heartbeat] failed: {exc}")

    # ------------------------------------------------------------ loop
    def cycle(self) -> int:
        events = []
        collectors = (self.collect_processes, self.collect_auth, self.collect_files, self.collect_network, self.collect_watched, self.collect_posture)
        for collector in collectors if self.state.get("collection", "standard") == "standard" else ():
            try:
                events += collector()
            except Exception as exc:  # one failing collector must not stop the others
                print(f"[collect {collector.__name__}] skipped: {exc}")
        self.enqueue(events)
        self._save_seen()
        sent = self.flush()
        self.heartbeat()
        return sent

    def run(self, interval: int = 5) -> None:
        if not self.state.get("agent_token"):
            print("Agent is not enrolled. Run: nyx4r4_agent.py enroll --url URL --token TOKEN")
            sys.exit(2)
        print(f"Agent {self.state.get('agent_id')} running for host {self.hostname}; interval {interval}s")
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "stop", True))
        signal.signal(signal.SIGINT, lambda *_: setattr(self, "stop", True))
        inventory_due = 0.0
        while not self.stop:
            if self.state.get("collection") != "minimal" and time.time() >= inventory_due:
                self.enqueue(self.collect_inventory())
                inventory_due = time.time() + 3600
            try:
                self.cycle()
            except Exception as exc:  # never crash the agent on a collector error
                print(f"[cycle] error: {exc}")
            if self.run_once:
                break
            for _ in range(interval):
                if self.stop:
                    break
                time.sleep(1)


def main() -> int:
    parser = argparse.ArgumentParser(description="RAVXOR NYXARA endpoint agent")
    sub = parser.add_subparsers(dest="cmd")
    enroll = sub.add_parser("enroll", help="enrol once with a one-time token")
    enroll.add_argument("--url", required=True)
    enroll.add_argument("--token", default=os.environ.pop("NYX4R4_ENROLL_TOKEN", None))
    run = sub.add_parser("run", help="collect and ship events")
    run.add_argument("--url", default=os.environ.get("NYX4R4_URL", "http://127.0.0.1:9999"))
    run.add_argument("--interval", type=int, default=int(os.environ.get("NYX4R4_INTERVAL", "5")))
    run.add_argument("--once", action="store_true")
    sub.add_parser("status", help="show local agent state")
    args = parser.parse_args()
    if args.cmd == "enroll":
        if not args.token:
            raise SystemExit("Missing enrollment token")
        try:
            Agent(args.url, state_dir=STATE_DIR).enroll(args.token)
        except urllib.error.HTTPError as exc:
            error = "Check the server URL, token expiry and host binding."
            if exc.code == 422:
                try:
                    detail = json.loads(exc.read(4096)).get("detail")
                except (ValueError, AttributeError):
                    detail = None
                field = str(detail).split(" ", 1)[0]
                error = ("Invalid " + field if field in ("hostname", "token") else "Expected JSON with token and hostname")
            raise SystemExit(f"Enrollment failed (HTTP {exc.code}). {error}") from None
    elif args.cmd == "run":
        token = os.environ.get("NYX4R4_AGENT_TOKEN", "")
        Agent(args.url, token=token, state_dir=STATE_DIR, run_once=args.once).run(args.interval)
    elif args.cmd == "status":
        state = json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else {}
        print(json.dumps({"agent_id": state.get("agent_id"), "enrolled": bool(state.get("agent_token")),
                          "state_dir": str(STATE_DIR),
                          "buffer": len(BUFFER_FILE.read_text().splitlines()) if BUFFER_FILE.exists() else 0}, indent=2))
    else:
        parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
