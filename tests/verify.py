"""Real subprocess, SQLite, filesystem and loopback verification."""
import argparse
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

from jsonschema import Draft202012Validator
from tl_devops import cli

HERE = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((HERE/"contracts/host-adapter.schema.json").read_bytes())
STABLE = HERE/"fixtures/stable.json"
DEGRADED = HERE/"fixtures/unhealthy.json"
CASES = {}
PREFIX = "PROD.DEVOPS."


def case(name):
    def inner(fn):
        CASES[PREFIX+name]=fn
        return fn
    return inner


def validate(name,obj):
    Draft202012Validator({"$defs":SCHEMA["$defs"],"$ref":"#/$defs/"+name},
                         format_checker=Draft202012Validator.FORMAT_CHECKER).validate(obj)


class Fixture:
    def __init__(self, root, runtime):
        self.root=root
        self.db=root/"deployment.db"
        self.cmd=[sys.executable,"-m","tl_devops.cli","--db",str(self.db),"--runtime",runtime]

    def file(self,name,obj):
        p=self.root/name
        p.write_text(json.dumps(obj),encoding="utf-8")
        return p

    def run(self,*argv,status=0,entry=None):
        cmd=self.cmd if entry is None else [sys.executable,"-c",entry,*self.cmd[3:]]
        p=subprocess.run([*cmd,*map(str,argv)],capture_output=True,text=True,timeout=25)
        assert p.returncode==status,(argv,p.returncode,p.stdout,p.stderr)
        return json.loads(p.stdout)

    def snapshot(self):
        return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in self.root.iterdir() if p.is_file()}

    def plan(self,file=STABLE,target="lab",op="deploy",extra=()):
        a=("--file",file) if file else extra
        return self.run("plan",op,target,*a)

    def ready(self,file=STABLE,target="lab",op="deploy",extra=()):
        a=("--file",file) if file else extra
        args=(op,target,*a)
        fp=self.plan(file,target,op,extra)["review"]
        ref=self.run("approve",*args,"--review",fp)["grant"]
        return (*args,"--grant",ref)

    def deploy(self,file=STABLE,target="lab"):
        return self.run("apply",*self.ready(file,target))

    @contextmanager
    def serve(self):
        p=subprocess.Popen([*self.cmd,"serve","lab"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        msg=[]
        thread=threading.Thread(target=lambda:msg.append(p.stdout.readline()),daemon=True)
        thread.start()
        try:
            thread.join(8)
            assert msg and msg[0],"no server readiness message"
            yield json.loads(msg[0])["port"]
        finally:
            p.terminate()
            p.communicate(timeout=5)


@case("PREFLIGHT")
def preflight(f):
    assert f.run("preflight","lab",status=5)["error"]=="host_operation_failed"
    assert f.snapshot()=={}
    f.run("init")
    before=f.snapshot()
    assert f.run("preflight","lab")["runtime"]=="0.9.25"
    assert f.run("status","lab",status=4)["generation"]==0
    f.run("init",status=5)
    assert before==f.snapshot()


@case("DRYRUN")
def dryrun(f):
    f.run("init")
    before=f.snapshot()
    p=f.plan()
    assert p==f.plan() and p["before"] is None and p["after"]==json.loads(STABLE.read_bytes())
    assert before==f.snapshot()


@case("APPROVAL")
def approval(f):
    f.run("init")
    original=f.snapshot()
    r=f.run("apply","deploy","lab","--file",STABLE,status=3)
    assert r["error"]=="approval_missing_or_stale"
    validate("receipt",r["receipt"])
    assert f.snapshot()==original
    wrong=f.run("approve","deploy","lab","--file",STABLE,"--review","x",status=3)
    assert wrong["error"]=="review_mismatch" and f.snapshot()==original
    args=f.ready()
    before=f.snapshot()
    for target,file in (("other",STABLE),("lab",DEGRADED)):
        r=f.run("apply","deploy",target,"--file",file,"--grant",args[-1],status=3)
        assert r["error"]=="approval_missing_or_stale" and f.snapshot()==before
    applied=f.run("apply",*args)
    assert applied["generation"]==1 and f.run("status","lab")["healthy"]
    after=f.snapshot()
    assert f.run("apply",*args,status=3)["error"]=="no_change"
    assert f.snapshot()==after


@case("STALE")
def stale(f):
    f.run("init")
    pending=f.ready(DEGRADED)
    f.deploy()
    before=f.snapshot()
    assert f.run("apply",*pending,status=3)["error"]=="approval_missing_or_stale"
    assert f.snapshot()==before
    args=f.ready(DEGRADED)
    with closing(sqlite3.connect(f.db)) as db,db:
        db.execute("UPDATE grants SET deadline=0 WHERE reference=?",(args[-1],))
    before=f.snapshot()
    assert f.run("apply",*args,status=3)["error"]=="approval_missing_or_stale"
    assert f.snapshot()==before


@case("INPUT")
def invalid(f):
    f.run("init")
    file=f.file("invalid.json",{"version":"demo","message":"y","ready":1})
    before=f.snapshot()
    r=f.run("plan","deploy","lab","--file",file,status=3)
    assert r["error"]=="invalid_manifest" and before==f.snapshot()
    file.write_text('{"ready":true,"ready":false}')
    before=f.snapshot()
    assert f.run("plan","deploy","lab","--file",file,status=3)["error"]=="duplicate_json_key"
    assert before==f.snapshot()


@case("HEALTH-ALERT")
def health(f):
    f.run("init")
    f.deploy()
    with f.serve() as port:
        def probe(status=0):
            return f.run("probe","lab","--port",port,status=status)
        assert probe()["manifest"]==json.loads(STABLE.read_bytes())
        f.deploy(DEGRADED)
        assert not probe(4)["healthy"]
        assert f.run("alerts","other")==[] and f.run("logs","other")==[]
        assert f.run("alerts","lab")==[{"generation":2,"state":"degraded"}]
        rollback=f.ready(None,op="rollback",extra=("--revision",1))
        f.run("apply",*rollback)
        assert probe()["generation"]==3
        assert f.run("alerts","lab")[-1]=={"generation":3,"state":"recovered"}
        assert f.run("probe","other","--port",port,status=3)["error"]=="wrong_health_target"


@case("BACKUP")
def backup(f):
    f.run("init")
    f.deploy()
    snapshot=f.run("backup","lab")
    alternate=Fixture(f.root,f.cmd[-1])
    alternate.db=f.root/"restored.db"
    alternate.cmd[4]=str(alternate.db)
    alternate.run("init")
    backup_file=f.file("backup.json",snapshot)
    approved=alternate.ready(backup_file,"recovery","restore")
    alternate.run("apply",*approved)
    assert alternate.run("status","recovery")["manifest"]==f.run("status","lab")["manifest"]
    snapshot["manifest"]["message"]="tampered"
    f.file("backup.json",snapshot)
    before=f.snapshot()
    assert alternate.run("plan","restore","recovery","--file",backup_file,status=3)["error"]=="backup_integrity_failed"
    assert before==f.snapshot()


@case("ATOMIC-AUDIT")
def atomic(f):
    f.run("init")
    args=f.ready()
    with closing(sqlite3.connect(f.db)) as db,db:
        db.execute("CREATE TRIGGER simulated_disk_rejection BEFORE INSERT ON receipts "
                   "BEGIN SELECT RAISE(ABORT,'audit unavailable'); END")
    before=f.snapshot()
    assert f.run("apply",*args,status=5)["error"]=="host_operation_failed"
    assert f.snapshot()==before and f.run("alerts","lab")==[]
    assert f.run("status","lab",status=4)["generation"]==0
    with closing(sqlite3.connect(f.db)) as db,db:
        db.execute("DROP TRIGGER simulated_disk_rejection")
    # Exactly the same grant can be used: the failed transaction did not consume it.
    result=f.run("apply",*args)
    validate("receipt",result["receipt"])
    validate("call",result["call"])
    assert result["call"]["request_id"] == result["receipt"]["request_id"]
    with closing(sqlite3.connect(f.db)) as db:
        assert json.loads(db.execute("SELECT request FROM receipts").fetchone()[0]) == result["call"]
    assert f.run("logs","lab")==[result["receipt"]]
    validate("register",f.run("contract"))


@case("TIMEOUT")
def timeout(f):
    f.run("init")
    with closing(socket.socket()) as server:
        server.bind(("127.0.0.1",0))
        server.listen()
        port=server.getsockname()[1]
        def stall():
            with closing(server.accept()[0]):
                time.sleep(0.8)
        worker=threading.Thread(target=stall,daemon=True)
        worker.start()
        assert f.run("probe","lab","--port",port,"--timeout",0.1,status=4)=={"error":"probe_timeout"}
        worker.join(2)
    exe=f.root/"slow"
    exe.write_text("#!/bin/sh\nexec sleep 30\n")
    exe.chmod(0o700)
    before=f.snapshot()
    # Lower only the test deadline; still verify an actual child was terminated
    # and the application refused without changing the database.
    entry="from tl_devops import cli;cli.DEADLINE=.15;raise SystemExit(cli.main())"
    cmd, f.cmd = f.cmd, [*f.cmd[:-1],str(exe)]
    try:
        assert f.run("plan","deploy","lab","--file",STABLE,status=3,entry=entry)["error"]=="guest_timeout"
    finally:
        f.cmd=cmd
    assert before==f.snapshot()


@case("TARL-REFUSAL")
def tarl(f):
    f.run("init")
    args=f.ready()
    # Same real interpreter and guest, but a deliberately narrowed TARL fixture.
    policy=f.root/"guest-files"
    policy.mkdir()
    shutil.copyfile(cli.ROOT/"decide.thirsty",policy/"decide.thirsty")
    txt=(cli.ROOT/"decide.tarl").read_text()
    (policy/"decide.tarl").write_text("\n".join(x for x in txt.splitlines() if 'target == "stdout"' not in x)+"\n")
    entry=f"from pathlib import Path;from tl_devops import cli;cli.ROOT=Path({str(policy)!r});raise SystemExit(cli.main())"
    before=f.snapshot()
    denied=f.run("apply",*args,status=3,entry=entry)
    assert denied["error"]=="guest_failed" and f.snapshot()==before
    validate("receipt",denied["receipt"])
    assert f.run("apply",*args)["generation"]==1


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--runtime",required=True)
    a=p.parse_args()
    print(subprocess.check_output([a.runtime,"--version"],text=True).strip(),flush=True)
    for name,func in CASES.items():
        with tempfile.TemporaryDirectory(prefix="tl-devops-test-") as root:
            func(Fixture(Path(root),a.runtime))
        print("PASS",name,flush=True)
    print(f"{len(CASES)}/{len(CASES)} passed",flush=True)


if __name__ == "__main__": main()
