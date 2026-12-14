"""Root-custody unit fixtures, not native admission evidence."""
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import pytest
from zog.host_deploy import compiler_adoption_authority as a

pytestmark = pytest.mark.skipif(os.geteuid()!=0, reason="root-owned custody fixture")

@pytest.fixture
def fixture(monkeypatch):
    with tempfile.TemporaryDirectory(dir="/var/lib",prefix="zog-adoption-authority-") as d:
        root=Path(d); auth=a.Authority(root)
        def put(name,value):
            path=root/name
            path.write_bytes(a.canonical(value))
            path.chmod(0o444)
            return {"path":str(path),"sha256":a.digest(path.read_bytes())}
        owner=dict(project_path=str(root/"project"),project_owner=[12345,12345],
                   state_path=str(root/"project/state"),state_backing={},controller_peer=[12346,12346])
        (root/"packages").mkdir()
        backing={k:dict(path=owner[k+"_path"],boot_id=a.boot()) for k in ("project","state")}
        reports={}
        for k in ("accounts","storage","runtime","services","journal","identity","fence"):
            ref=put(k+".json",{"role":k});reports[k]=dict(ref,size=Path(ref["path"]).stat().st_size)
        record=put("installation.json",{"record":1})
        summary=put("summary.json",dict(schema=1,kind="zog-compiler-destination-installation-evidence-v1",
            installation_id="installed",host_id="destination",project_id="project",owner_selection=owner,
            boot_id=a.boot(),purpose="ordinary-compiler-input",result="observed-matches-selected-installation",
            backing=backing,reports=reports,installation_record=record,
            execution_authorized=False,grant_authorized=False,native_compiler_accepted=False))
        desc=dict(identity="installed",evidence_path=summary["path"],evidence_sha256=summary["sha256"])
        subject=dict(generation="1"*64,source_scope=["source","project"],transfer_id="2"*64,
            destination_scope=["destination","project"],destination_owner=owner["project_owner"],
            controller_peer=owner["controller_peer"],installation=desc,purpose="ordinary-compiler-input",
            consumption_policy="development",backing=backing)
        approval=dict(schema=1,kind="portable-generation-adoption-approval-v1",authority="fixture owner",subject=subject)
        decision=dict(schema=1,kind="zog-compiler-adoption-owner-decision-v1",source_scope=subject["source_scope"],
            transfer_id=subject["transfer_id"],destination_scope=subject["destination_scope"],owner_selection=owner,
            approval_id=a.identity(approval),approval=approval,provenance_config=dict(host_id="destination",project_id="project"),
            controller_config=dict(project_root=owner["project_path"]),installation=desc,package_dir=str(root/"packages"),
            interpreter=put("interpreter.json",{}),verifier_sha256="3"*64,fence_reference="fixture fence")
        path=put("decision.json",decision)
        receipt=dict(schema=1,kind="portable-generation-adoption-receipt-v1",approval=approval,
            approval_id=decision["approval_id"],purpose="ordinary-compiler-input",status="accepted-custody-for-compiler-review")
        monkeypatch.setattr(auth,"freshness",lambda *args:None)
        monkeypatch.setattr(auth,"receipt",lambda *args:receipt)
        monkeypatch.setattr(auth,"producer",lambda *args,**kwargs:SimpleNamespace(stdout=a.canonical(receipt)))
        yield auth,Path(path["path"]),path["sha256"],decision,receipt

def test_pending_current_invalidate_and_stale_copy(fixture):
    auth,path,sha,decision,_=fixture
    pending=auth.prepare(path,sha)
    with pytest.raises(a.AuthorityError,match="no current"):
        with auth.admission("resume"): pass
    current=auth.complete()
    assert current==dict(pending,phase="current")
    with auth.admission("opening"):
        with pytest.raises(a.AuthorityError,match="busy"):
            a.Authority(auth.root).invalidate()
    auth.invalidate()
    # Even a root-restored stale copy does not match the authority journal.
    auth.current.write_bytes(a.canonical(current))
    with pytest.raises(a.AuthorityError,match="no current"):
        with auth.admission("resume"): pass
    auth.current.unlink()
    with pytest.raises(a.AuthorityError,match="historical"):
        auth.prepare(path,sha)

def test_pending_publication_interruption(fixture,monkeypatch):
    auth,path,sha,_,_=fixture
    write=auth.write
    def cut(p,raw,**kw):
        if p==auth.current: raise OSError("cut")
        write(p,raw,**kw)
    with monkeypatch.context() as m:
        m.setattr(auth,"write",cut)
        with pytest.raises(OSError,match="cut"):auth.prepare(path,sha)
    assert not auth.current.exists()
    assert auth.prepare(path,sha)["phase"]=="pending"
    assert auth.complete()["phase"]=="current"

def test_current_publication_interruption(fixture,monkeypatch):
    auth,path,sha,_,_=fixture
    auth.prepare(path,sha);write=auth.write
    def cut(p,raw,**kw):
        write(p,raw,**kw)
        if p==auth.current and a.parse(raw)["phase"]=="current":raise OSError("cut")
    with monkeypatch.context() as m:
        m.setattr(auth,"write",cut)
        with pytest.raises(OSError,match="cut"):auth.complete()
    assert auth.journal()["phase"]=="promoting"
    with pytest.raises(a.AuthorityError,match="no current"):
        with auth.admission("build"):pass
    assert auth.complete()["phase"]=="current"

def test_changed_config_and_summary(fixture):
    auth,path,sha,_,_=fixture
    selector=auth.prepare(path,sha)
    p=Path(selector["controller_config"]["path"])
    p.write_bytes(b"{}")
    with pytest.raises(a.AuthorityError,match="bytes differ"):auth.complete()

def test_independent_id_and_stale_installation(fixture,monkeypatch):
    auth,path,sha,_,_=fixture
    with pytest.raises(a.AuthorityError,match="decision bytes"):auth.prepare(path,"0"*64)
    auth.prepare(path,sha);auth.complete()
    def refuse(*args):raise a.AuthorityError("actual installation changed")
    monkeypatch.setattr(auth,"freshness",refuse)
    with pytest.raises(a.AuthorityError,match="installation changed"):
        with auth.admission("plan-shared"):pass

def test_superseded_receipt(fixture,monkeypatch):
    auth,path,sha,_,_=fixture
    auth.prepare(path,sha)
    monkeypatch.setattr(auth,"receipt",lambda *args:{"approval_id":"9"*64})
    with pytest.raises(a.AuthorityError,match="receipt readback differs"):auth.complete()
    assert auth.journal()["phase"]=="pending"
