"""Local release control. Guest decides; the host commits effects atomically."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = Path(__file__).resolve().parent
CAP = "deployment.transition"
OPERATIONS = ("deploy", "rollback", "restore")
MAX_FILE = 8192
MAX_WIRE = 65536
DEADLINE = 8
GRANT_LIFE = 120
SCHEMA = """
CREATE TABLE meta(id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL);
CREATE TABLE history(target TEXT NOT NULL, generation INTEGER NOT NULL, payload TEXT NOT NULL,
                     PRIMARY KEY(target,generation));
CREATE TABLE grants(reference TEXT PRIMARY KEY, target TEXT NOT NULL, digest TEXT NOT NULL,
                    deadline INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE receipts(id TEXT PRIMARY KEY, target TEXT NOT NULL, generation INTEGER NOT NULL,
                      body TEXT NOT NULL, request TEXT NOT NULL);
CREATE TABLE alerts(target TEXT NOT NULL, generation INTEGER NOT NULL, state TEXT NOT NULL,
                    PRIMARY KEY(target,generation));
"""


class Rejected(Exception):
    pass


def wire(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(wire(value).encode()).hexdigest()


def pairs(items):
    result = {}
    for k, v in items:
        if k in result:
            raise Rejected("duplicate_json_key")
        result[k] = v
    return result


def parse(raw):
    def invalid(_):
        raise Rejected("invalid_json")
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    except (ValueError, UnicodeError, RecursionError):
        raise Rejected("invalid_json") from None


def read_input(path):
    with path.open("rb") as handle:
        raw = handle.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise Rejected("input_too_large")
    return parse(raw)


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def target_name(value):
    if re.fullmatch(r"[a-z][a-z0-9-]{0,31}", value) is None:
        raise argparse.ArgumentTypeError("use a local target name")
    return value


def init(path):
    # Refuse an existing file rather than potentially replacing operator data.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("BEGIN IMMEDIATE;" + SCHEMA)
        db.execute("INSERT INTO meta VALUES(1,?)", (secrets.token_hex(16),))
    return {"initialized": True}


def connect(path, write=False):
    mode = "rw" if write else "ro"
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode, uri=True, timeout=2)
    db.execute("PRAGMA trusted_schema=OFF")
    if not write:
        db.execute("PRAGMA query_only=ON")
    return db


def current(db, target, revision=None):
    if revision is None:
        row = db.execute("SELECT generation,payload FROM history WHERE target=? ORDER BY generation DESC LIMIT 1", (target,)).fetchone()
    else:
        row = db.execute("SELECT generation,payload FROM history WHERE target=? AND generation=?", (target, revision)).fetchone()
    return (row[0], parse(row[1])) if row else (0, None)


def read_state(path, target):
    with closing(connect(path)) as db:
        rev, manifest = current(db, target)
    return {"target": target, "generation": rev, "manifest": manifest,
            "healthy": bool(manifest and manifest["ready"])}


class Guest:
    def __init__(self, runtime):
        exe = shutil.which(runtime)
        if not exe:
            raise Rejected("runtime_missing")
        self.exe = str(Path(exe).resolve())
        self.policy = ROOT / "decide.tarl"
        self.program = ROOT / "decide.thirsty"
        self.policy_hash = hashlib.sha256(self.policy.read_bytes()).hexdigest()
        self.adapter_hash = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

    def check_version(self):
        version = subprocess.run([self.exe, "--version"], capture_output=True, timeout=DEADLINE)
        return version.returncode == 0 and version.stdout.strip() == b"Thirsty-Lang 0.9.25"

    def decision(self, payload):
        raw = wire(payload).encode()
        if len(raw) >= MAX_WIRE:
            return "deny", "input_too_large"
        try:
            if not self.check_version():
                return "deny", "wrong_runtime_version"
            response = subprocess.run([self.exe, "run", "--policy", str(self.policy),
                                       "--max-steps", "15000", "--max-stdin-bytes", str(MAX_WIRE),
                                       "--max-stdout-bytes", "2048", str(self.program)],
                                      input=raw+b"\n", capture_output=True, timeout=DEADLINE)
            if response.returncode or response.stderr:
                return "deny", "guest_failed"
            data = parse(response.stdout)
            if not isinstance(data, dict) or set(data) != {"action", "reason"}:
                return "deny", "invalid_guest_decision"
            action, reason = data["action"], data["reason"]
            if action not in ("deny", "preview", "approve", *OPERATIONS):
                return "deny", "invalid_guest_decision"
            if action == "deny" and reason not in ("unsupported_operation", "invalid_manifest", "no_change",
                                                    "review_mismatch", "approval_missing_or_stale", "unsupported_phase"):
                return "deny", "invalid_guest_decision"
            if action != "deny" and reason != "approved":
                return "deny", "invalid_guest_decision"
            return action, reason
        except subprocess.TimeoutExpired:
            return "deny", "guest_timeout"
        except (OSError, Rejected):
            return "deny", "guest_failed"

    def call(self, operation, target, authority, fingerprint, deadline):
        return {"request_id":secrets.token_hex(16), "adapter_id":"tl-devops",
                "capability_id":CAP, "action":operation, "canonical_resource":"local-release:"+target,
                "authority_ref":authority, "corpus_id":"TL0925-C1", "adapter_sha256":self.adapter_hash,
                "input_sha256":fingerprint, "policy_sha256":self.policy_hash,
                "deadline_utc":datetime.fromtimestamp(deadline, timezone.utc).isoformat(timespec="seconds")}

    def receipt(self, call, allowed, reason):
        return {**{k:v for k,v in call.items() if k not in ("corpus_id","deadline_utc")},
                "schema":"HAP-1", "decided_at_utc":utc(), "verdict":"ALLOW" if allowed else "DENY",
                "reason_code":reason, "effect_state":"COMMITTED" if allowed else "NOT_EXECUTED",
                "audit_ref":"sqlite:receipt:"+call["request_id"] if allowed else None}

    def registration(self):
        return {"schema":"HAP-1", "adapter_id":"tl-devops", "adapter_version":"0.1.0",
                "host_profile":"local-sqlite-loopback", "owner":"Thirsty's Projects LLC",
                "adapter_sha256":self.adapter_hash,
                "declared_capabilities":[{"capability_id":CAP, "action":op, "resource_selector":"local-release:<target>",
                "input_schema_ref":"contracts/release-wire.md#inputs", "output_schema_ref":"contracts/release-wire.md#receipts",
                "max_bytes":MAX_WIRE, "timeout_ms":2*DEADLINE*1000+2000, "effect_class":"write"}
                for op in OPERATIONS]}


def selected(args, db):
    if args.operation == "rollback":
        if args.revision is None or args.revision < 1 or args.file is not None:
            raise Rejected("rollback_requires_prior_revision")
        _, result = current(db, args.target, args.revision)
        if result is None:
            raise Rejected("revision_not_found")
        return result, args.revision
    if args.file is None or args.revision is not None:
        raise Rejected("operation_requires_file")
    result = read_input(args.file)
    if args.operation == "restore":
        if not isinstance(result, dict) or set(result) != {"format", "manifest", "source", "sha256"}:
            raise Rejected("invalid_backup")
        origin = result["source"]
        if (result["format"] != "TL-DEVOPS-BACKUP-1" or not isinstance(origin, dict)
                or set(origin) != {"target","generation"} or not isinstance(origin["target"],str)
                or re.fullmatch(r"[a-z][a-z0-9-]{0,31}",origin["target"]) is None
                or type(origin["generation"]) is not int or origin["generation"]<1
                or not isinstance(result["sha256"],str) or re.fullmatch(r"[0-9a-f]{64}",result["sha256"]) is None):
            raise Rejected("invalid_backup")
        if digest({k:v for k,v in result.items() if k != "sha256"}) != result["sha256"]:
            raise Rejected("backup_integrity_failed")
        return result["manifest"], result["sha256"]
    return result, None


def release(args, guest):
    phase = args.command
    with closing(connect(args.db, phase != "plan")) as db, db:
        db.execute("BEGIN" if phase == "plan" else "BEGIN IMMEDIATE")
        generation, old = current(db,args.target)
        desired, source = selected(args, db)
        identity, = db.execute("SELECT identity FROM meta WHERE id=1").fetchone()
        reviewed = {"operation":args.operation, "target":args.target, "generation":generation,
                    "before":old, "after":desired, "source":source}
        fp = digest({"store":identity, "adapter":guest.adapter_hash, "policy":guest.policy_hash,
                     "guest":hashlib.sha256(guest.program.read_bytes()).hexdigest(), "plan":reviewed})
        ref = "none"
        if phase == "approve":
            approval_digest = args.review
            active = True
        elif phase == "apply":
            ref = args.grant or "none"
            if ref != "none" and re.fullmatch(r"[0-9a-f]{32}", ref) is None:
                raise Rejected("invalid_grant_reference")
            row = db.execute("SELECT target,digest,deadline,used FROM grants WHERE reference=?", (ref,)).fetchone()
            approval_digest = row[1] if row else ""
            active = bool(row and row[0] == args.target and row[2] > int(time.time()) and not row[3])
        else:
            approval_digest, active = "", False
        envelope = {"phase":"preview" if phase == "plan" else phase,
                    "operation":args.operation, "candidate":desired,
                    "previous":old, "review":fp, "approval_digest":approval_digest,
                    "approval_active":active}
        call_deadline = int(time.time()) + 2*DEADLINE
        if phase == "apply" and active:
            call_deadline = min(call_deadline, row[2])
        call = guest.call(args.operation,args.target,ref,fp,call_deadline)
        action, reason = guest.decision(envelope)
        expected = {"plan":"preview", "approve":"approve", "apply":args.operation}[phase]
        now = int(time.time())
        if action == expected and phase == "apply" and (not active or call_deadline <= now):
            action, reason = "deny", "approval_missing_or_stale"
        if action != expected:
            refusal=reason if action=="deny" else "guest_action_mismatch"
            return 3, {"error":refusal,"call":call,"receipt":guest.receipt(call,False,refusal)}
        if phase == "plan":
            return 0, {**reviewed, "review":fp}
        if phase == "approve":
            ref = secrets.token_hex(16)
            deadline = now + GRANT_LIFE
            db.execute("INSERT INTO grants(reference,target,digest,deadline) VALUES(?,?,?,?)",
                       (ref,args.target,fp,deadline))
            return 0, {"grant":ref, "review":fp, "expires_unix":deadline}
        # Exact guest result is required; a fabricated permit cannot substitute for a live grant row.
        if not active or approval_digest != fp:
            raise Rejected("approval_missing_or_stale")
        if db.execute("UPDATE grants SET used=1 WHERE reference=? AND used=0 AND deadline>?",
                      (ref,now)).rowcount != 1:
            raise Rejected("approval_missing_or_stale")
        rid = call["request_id"]
        result = {"target":args.target, "generation":generation+1, "manifest":desired}
        rcpt = guest.receipt(call,True,reason)
        rcpt["output_sha256"] = digest(result)
        db.execute("INSERT INTO history VALUES(?,?,?)", (args.target,generation+1,wire(desired)))
        if not desired["ready"] or (old is not None and not old["ready"]):
            db.execute("INSERT INTO alerts VALUES(?,?,?)",
                       (args.target,generation+1,"recovered" if desired["ready"] else "degraded"))
        db.execute("INSERT INTO receipts VALUES(?,?,?,?,?)", (rid,args.target,generation+1,wire(rcpt),wire(call)))
        return 0, {**result, "call":call, "receipt":rcpt}


class LocalServer(HTTPServer):
    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(1.0)
        return connection, address


def serve(path, target, port):
    class Service(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            if self.path not in ("/", "/health"):
                self.send_error(404)
                return
            try:
                state = read_state(path, target)
            except (Rejected, sqlite3.Error):
                self.send_error(503)
                return
            status = 200 if state["healthy"] else 503
            payload = wire(state if self.path == "/health" else {"release":state["manifest"]}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)
    with LocalServer(("127.0.0.1",port),Service) as httpd:
        print(wire({"ready":True,"port":httpd.server_port,"target":target}),flush=True)
        httpd.serve_forever()


def probe(port, target, timeout):
    if not 0.05 <= timeout <= 5:
        raise Rejected("invalid_timeout")
    deadline=time.monotonic()+timeout
    def remaining():
        limit=deadline-time.monotonic()
        if limit<=0: raise TimeoutError
        return limit
    try:
        with socket.create_connection(("127.0.0.1",port),timeout=remaining()) as conn:
            conn.settimeout(remaining())
            conn.sendall(b"GET /health HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            buf=bytearray()
            while b"\r\n\r\n" not in buf:
                conn.settimeout(remaining())
                chunk=conn.recv(4096)
                if not chunk: raise Rejected("invalid_health_response")
                buf.extend(chunk)
                if len(buf)>16384: raise Rejected("invalid_health_response")
            headers, raw=bytes(buf).split(b"\r\n\r\n",1)
            status=re.fullmatch(rb"HTTP/1\.[01] (200|503) [^\r\n]+",headers.split(b"\r\n",1)[0])
            lengths=re.findall(rb"(?im)^content-length:[ \t]*([0-9]{1,5})\r?$",headers)
            if not status or len(lengths)!=1 or int(lengths[0])>MAX_FILE:
                raise Rejected("invalid_health_response")
            length=int(lengths[0])
            while len(raw)<length:
                conn.settimeout(remaining())
                b=conn.recv(length-len(raw))
                if not b: raise Rejected("invalid_health_response")
                raw+=b
            if len(raw)!=length: raise Rejected("invalid_health_response")
            obj=parse(raw)
            if not isinstance(obj,dict) or obj.get("target") != target:
                raise Rejected("wrong_health_target")
            return (0 if status[1]==b"200" and obj.get("healthy") is True else 4),obj
    except TimeoutError:
        return 4, {"error":"probe_timeout"}
    except OSError:
        return 4, {"error":"probe_unavailable"}


def parser():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db",required=True,type=Path)
    p.add_argument("--runtime",default="thirsty")
    sub=p.add_subparsers(dest="command",required=True)
    sub.add_parser("init")
    sub.add_parser("contract")
    for name in ("plan","approve","apply"):
        c=sub.add_parser(name)
        c.add_argument("operation",choices=OPERATIONS)
        c.add_argument("target",type=target_name)
        c.add_argument("--file",type=Path)
        c.add_argument("--revision",type=int)
        if name=="approve": c.add_argument("--review",required=True)
        if name=="apply": c.add_argument("--grant")
    for name in ("preflight","status","backup","logs","alerts","serve","probe"):
        c=sub.add_parser(name)
        c.add_argument("target",type=target_name)
        if name in ("serve","probe"): c.add_argument("--port",type=int,required=name=="probe",default=0)
        if name=="probe": c.add_argument("--timeout",type=float,default=1.0)
    return p


def command(a):
    if a.command == "init": return 0,init(a.db)
    if a.command == "contract": return 0,Guest(a.runtime).registration()
    if a.command in ("plan","approve","apply"): return release(a,Guest(a.runtime))
    if a.command == "serve":
        read_state(a.db,a.target)
        if not 0<=a.port<=65535: raise Rejected("invalid_port")
        serve(a.db,a.target,a.port)
        return 0,None
    if a.command == "probe":
        if not 1<=a.port<=65535: raise Rejected("invalid_port")
        return probe(a.port,a.target,a.timeout)
    if a.command == "preflight":
        with closing(connect(a.db)) as db:
            if db.execute("PRAGMA quick_check(1)").fetchone()!=("ok",):
                raise Rejected("database_check_failed")
            revision,_=current(db,a.target)
        guest=Guest(a.runtime)
        try:
            if not guest.check_version(): raise Rejected("wrong_runtime_version")
        except subprocess.TimeoutExpired:
            raise Rejected("guest_timeout") from None
        return 0,{"ok":True,"runtime":"0.9.25","target":a.target,"generation":revision,
                  "policy_sha256":guest.policy_hash}
    if a.command == "status":
        status=read_state(a.db,a.target)
        return (0 if status["healthy"] else 4),status
    with closing(connect(a.db)) as db:
        if a.command == "backup":
            r, payload=current(db,a.target)
            if not r: raise Rejected("target_not_deployed")
            b={"format":"TL-DEVOPS-BACKUP-1","manifest":payload,"source":{"target":a.target,"generation":r}}
            return 0,{**b,"sha256":digest(b)}
        if a.command == "logs":
            return 0,[parse(body) for body, in db.execute("SELECT body FROM receipts WHERE target=? ORDER BY generation",(a.target,))]
        return 0,[{"generation":gen,"state":state} for gen,state in
                  db.execute("SELECT generation,state FROM alerts WHERE target=? ORDER BY generation",(a.target,))]


def main():
    a=parser().parse_args()
    try:
        code,obj=command(a)
    except Rejected as e:
        code,obj=3,{"error":str(e)}
    except (OSError,sqlite3.Error):
        code,obj=5,{"error":"host_operation_failed"}
    except KeyboardInterrupt:
        return 130
    if obj is not None:
        print(wire(obj))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
