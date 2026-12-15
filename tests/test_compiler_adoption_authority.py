"""Root-custody unit fixtures, not native admission evidence."""
import json
import os
import subprocess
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
        prov=dict(host_id="destination",project_id="project")
        ctrl=dict(project_root=owner["project_path"])
        interpreter=put("interpreter.json",{})
        configs=dict(provenance=put("provenance.json",prov),controller=put("controller.json",ctrl))
        selected=put("selected-installation.json",dict(schema=1,kind="zog-compiler-installation-selection-v1",
            host_id="destination",project_id="project",installation_id="installed",owner_selection=owner,
            runtime=dict(interpreter=interpreter["path"]),configs=configs,fence=put("fence-selection.json",{"fixture":True}),epoch="4"*32,
            current_installation=str(auth.current_installation)))
        auth.select_installation(Path(selected["path"]),selected["sha256"])
        grants=root/"grants";grants.mkdir(mode=0o700)
        monkeypatch.setattr(a,"GRANTS",grants)
        summary=put("summary.json",dict(schema=1,kind="zog-compiler-destination-installation-evidence-v1",
            selection_sha256=selected["sha256"],installation_id="installed",host_id="destination",project_id="project",owner_selection=owner,
            boot_id=a.boot(),purpose="ordinary-compiler-input",result="observed-matches-selected-installation",
            backing=backing,reports=reports,installation_record=record,
            execution_authorized=False,grant_authorized=False,native_compiler_accepted=False))
        desc=dict(identity="installed",evidence_path=summary["path"],evidence_sha256=summary["sha256"])
        subject=dict(generation="1"*64,provenance_root="root-record",manifest_sha256="5"*64,source_scope=["source","project"],transfer_id="2"*64,
            destination_scope=["destination","project"],destination_owner=owner["project_owner"],
            controller_peer=owner["controller_peer"],installation=desc,purpose="ordinary-compiler-input",
            consumption_policy="development",backing=backing)
        approval=dict(schema=1,kind="portable-generation-adoption-approval-v1",authority="fixture owner",subject=subject)
        decision=dict(schema=1,kind="zog-compiler-adoption-owner-decision-v1",source_scope=subject["source_scope"],
            transfer_id=subject["transfer_id"],destination_scope=subject["destination_scope"],owner_selection=owner,
            generation=subject["generation"],installation_selection=selected,approval_id=a.identity(approval),approval=approval,provenance_config=prov,
            controller_config=ctrl,installation=desc,package_dir=str(root/"packages"),
            interpreter=interpreter,verifier=dict(interpreter=interpreter,module=put("observer.json",{})),fence_reference=str(root/"fence-selection.json"))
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
    auth.select_installation(Path(decision["installation_selection"]["path"]),decision["installation_selection"]["sha256"])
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

def test_invalidate_before_claim_and_replay(fixture,monkeypatch):
    auth,path,sha,decision,_=fixture
    write=auth.write
    def cut(p,raw,**kw):
        if p.name.endswith(".decision.json"):raise OSError("cut")
        write(p,raw,**kw)
    with monkeypatch.context() as m:
        m.setattr(auth,"write",cut)
        with pytest.raises(OSError,match="cut"):auth.prepare(path,sha)
    auth.invalidate()
    assert (auth.root/(decision["approval_id"]+".retired.json")).is_file()
    auth.select_installation(Path(decision["installation_selection"]["path"]),decision["installation_selection"]["sha256"])
    with pytest.raises(a.AuthorityError,match="historical"):auth.prepare(path,sha)

def test_pending_copy_mismatch(fixture):
    auth,path,sha,_,_=fixture
    auth.prepare(path,sha)
    auth.current.write_bytes(b"{}")
    with pytest.raises(a.AuthorityError,match="pending selector differs"):auth.prepare(path,sha)

def test_plan_publication_and_opening_lease(fixture):
    auth,path,sha,decision,receipt=fixture
    auth.prepare(path,sha);selector=auth.complete()
    subject=decision["approval"]["subject"]
    lineage=dict(schema=1,adopted_generation=decision["generation"],approval_id=decision["approval_id"],
        adoption_receipt=a.identity(receipt),provenance_root=subject["provenance_root"],
        manifest_sha256=subject["manifest_sha256"],local_roots=[])
    seed=dict(nonce="a"*32,lineage=lineage,compiler=decision["generation"],manifest="6"*64,policy="development",packages=["alpha"])
    pipeline=a.identity(dict(seed,purpose="pipeline"))[:32]
    attempt="image-"+a.identity(dict(seed,purpose="attempt"))[:32]
    contract="zog-shared-compilation-v1"
    opening=dict(operation="open",contract=contract,pipeline_id=pipeline,attempt_id=attempt,
        root_id=a.identity(dict(pipeline=pipeline,attempt=attempt,contract=contract))[:32],
        compiler_generation=decision["generation"],compiler_root=str(Path(selector["state_path"])/"image-build/generations"/decision["generation"]/"root"),
        compiler_manifest_identity=seed["manifest"],integrity_policy="development",package_order=["alpha"])
    plan=dict(schema=1,nonce=seed["nonce"],compiler_lineage=lineage,opening=opening)
    p=auth.root/"owner-plan.json";p.write_bytes(a.canonical(plan))
    expected=a.digest(p.read_bytes())
    saved=auth.publish_plan(p,expected)
    assert Path(saved).name==expected+".plan.json"
    with auth.opening_admission(expected) as actual:
        assert actual==opening
        with pytest.raises(a.AuthorityError,match="busy"):a.Authority(auth.root).invalidate()
    plan["compiler_lineage"]["approval_id"]="8"*64
    p.write_bytes(a.canonical(plan))
    with pytest.raises(a.AuthorityError,match="lineage differs"):auth.publish_plan(p,a.digest(p.read_bytes()))

def test_mutation_fence_blocks_new_authority(fixture):
    auth,path,sha,_,_=fixture
    auth.prepare(path,sha);auth.complete()
    with auth.mutation_fence():
        assert not auth.current.exists()
        assert auth.journal()["phase"]=="invalidated"
        with pytest.raises(a.AuthorityError,match="busy"):a.Authority(auth.root).prepare(path,sha)

def test_distinct_peer_and_outside_home_refused(fixture,monkeypatch):
    auth,_,_,decision,_=fixture
    with pytest.raises(a.AuthorityError,match="distinct owner/peer"):auth.compatible_identity(decision)
    decision["owner_selection"]["controller_peer"]=decision["owner_selection"]["project_owner"]
    monkeypatch.setattr(a.pwd,"getpwuid",lambda uid:SimpleNamespace(pw_dir="/home/approved-owner"))
    with pytest.raises(a.AuthorityError,match="outside actual home"):auth.compatible_identity(decision)

def test_real_freshness_path_refuses_missing_verifier(fixture,monkeypatch):
    auth,path,sha,decision,_=fixture
    auth.prepare(path,sha)
    monkeypatch.setattr(auth,"freshness",a.Authority.freshness.__get__(auth))
    monkeypatch.setattr(auth,"compatible_identity",lambda decision:None)
    Path(decision["verifier"]["module"]["path"]).unlink()
    with pytest.raises(FileNotFoundError):auth.complete()
    assert auth.journal()["phase"]=="pending"

def test_installed_client_gate_refusal(fixture,monkeypatch):
    auth,_,_,_,_=fixture
    monkeypatch.setattr(auth,"child",lambda *args,**kwargs:SimpleNamespace(stdout=b'{"client_complete":false}'))
    with pytest.raises(a.AuthorityError,match="client capability is disabled"):auth.client_gate({})

def test_old_grant_blocks_promotion(fixture):
    auth,path,sha,decision,_=fixture
    auth.prepare(path,sha)
    name=a.digest(decision["owner_selection"]["project_path"].encode())+"-"+"a"*32+".json"
    grant=a.GRANTS/name
    grant.write_text("{}")
    with pytest.raises(a.AuthorityError,match="grant still active"):auth.complete()
    assert auth.journal()["phase"]=="pending"
    # The real administrator must reconcile and archive the grant; the
    # fixture removes only its own dummy record.
    grant.unlink()
    assert auth.complete()["phase"]=="current"

def test_withdrawn_installation_refused(fixture):
    auth,path,sha,_,_=fixture
    auth.prepare(path,sha)
    auth.current_installation.unlink()
    with pytest.raises(FileNotFoundError):auth.complete()
    assert auth.journal()["phase"]=="pending"

def test_actual_installed_verifier_refuses_incomplete_evidence(fixture,monkeypatch):
    """Real isolated PR77 module invocation, not a successful freshness fixture.

    No Host/systemd252 or actual approved runtime is present in this test.
    Deliberately incomplete installation inputs must cause the actual
    verifier to return HOLD; no synthetic success response is accepted.
    """
    interpreter=os.environ.get("ZOG_TEST_OBSERVER_PYTHON")
    if interpreter is None:
        pytest.skip("independently installed PR77 component observer not supplied")
    auth,path,_,decision,_=fixture
    module=subprocess.check_output([interpreter,"-I","-B","-c",
        "import importlib.util; print(importlib.util.find_spec('zog.host_install.compiler_installation_evidence').origin)"],
        text=True).strip()
    decision["verifier"]={k:dict(path=p,sha256=a.digest(a.protected(p,256*1024*1024)))
                          for k,p in (("interpreter",interpreter),("module",module))}
    path.write_bytes(a.canonical(decision))
    selector=auth.prepare(path,a.digest(path.read_bytes()))
    with auth.locked():
        with pytest.raises(subprocess.CalledProcessError) as err:
            auth.verify_installation(auth.journal())
    assert err.value.returncode==2 and b"HOLD:" in err.value.stderr
    assert auth.journal()["phase"]=="pending" and a.parse(auth.current.read_bytes())==selector

def test_missing_and_wrong_configuration_selector_refused(fixture):
    auth,path,sha,_,_=fixture
    auth.prepare(path,sha);current=auth.complete()
    auth.current.unlink()
    with pytest.raises(FileNotFoundError):
        with auth.admission("build"):pass
    wrong=dict(current,provenance_config=dict(current["provenance_config"],
                                               path=str(auth.root/"historical.json")))
    auth.current.write_bytes(a.canonical(wrong))
    with pytest.raises(a.AuthorityError,match="canonical current selector differs"):
        with auth.admission("resume"):pass

def test_exact_enabled_response_contract():
    # Schema test only: this literal is NOT accepted as installation evidence
    # and is never supplied to the launcher in place of the real verifier.
    response=dict(status="current-installation-observation",service="active-manager-observed",
        shared_mode="enabled",live_shared=dict(mode="enabled-dispatch-observed",grant_authorized=False),
        client_capability="client-capable",journal_broker="active-manager-observed",
        peer_pidfd_supported=True,authenticated_controller_peer="transport-only",
        execution_authorized=False,grant_authorized=False,native_compiler_accepted=False)
    a.require_enabled_observation(a.canonical(response))
    for key in response:
        missing=dict(response);missing.pop(key)
        with pytest.raises(a.AuthorityError,match="enabled installation"):a.require_enabled_observation(a.canonical(missing))
    for key,value in [("shared_mode","recovery"),("client_capability","off"),
                      ("journal_broker","not-running"),("peer_pidfd_supported",1),
                      ("authenticated_controller_peer","not-observed"),
                      ("live_shared",{"mode":"enabled-dispatch-observed","grant_authorized":True}),
                      ("execution_authorized",True),("grant_authorized",True),("native_compiler_accepted",True)]:
        with pytest.raises(a.AuthorityError,match="enabled installation"):
            a.require_enabled_observation(a.canonical(dict(response,**{key:value})))

def test_foreign_fence_reference_refused(fixture):
    auth,path,_,decision,_=fixture
    decision["fence_reference"]=str(auth.root/"other-fence.json")
    path.write_bytes(a.canonical(decision))
    with pytest.raises(a.AuthorityError,match="fence path differs"):
        auth.prepare(path,a.digest(path.read_bytes()))
    assert not auth.current.exists()
