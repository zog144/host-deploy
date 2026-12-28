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
            runtime=dict(interpreter=interpreter["path"]),configs=configs,epoch="4"*32,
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
            interpreter=interpreter,verifier=dict(interpreter=interpreter,module=put("observer.json",{})),fence_reference="fixture fence")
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
    """Real isolated PR76 module invocation, not a successful freshness fixture.

    No Host/systemd252 or actual approved runtime is present in this test.
    Deliberately incomplete installation inputs must cause the actual
    verifier to return HOLD; no synthetic success response is accepted.
    """
    interpreter=os.environ.get("ZOG_TEST_OBSERVER_PYTHON")
    if interpreter is None:
        pytest.skip("independently installed PR76 component observer not supplied")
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

def test_extension_protected_plan_and_invocation(fixture,monkeypatch):
    auth,path,sha,decision,receipt=fixture
    auth.prepare(path,sha);selector=auth.complete()
    journal=auth.journal()
    subject=decision["approval"]["subject"]
    lineage=dict(schema=1,adopted_generation=decision["generation"],approval_id=decision["approval_id"],
        adoption_receipt=a.identity(receipt),provenance_root=subject["provenance_root"],
        manifest_sha256=subject["manifest_sha256"],local_roots=[])
    def plan_for(extend):
        seed=dict(nonce="b"*32,lineage=lineage,compiler=decision["generation"],manifest="6"*64,policy="development",packages=["alpha"])
        if extend:seed["extend_compiler"]=True
        pipeline=a.identity(dict(seed,purpose="pipeline"))[:32]
        attempt="image-"+a.identity(dict(seed,purpose="attempt"))[:32]
        contract="zog-shared-compilation-v1"
        opening=dict(operation="open",contract=contract,pipeline_id=pipeline,attempt_id=attempt,
            root_id=a.identity(dict(pipeline=pipeline,attempt=attempt,contract=contract))[:32],
            compiler_generation=decision["generation"],compiler_root=str(Path(selector["state_path"])/"image-build/generations"/decision["generation"]/"root"),
            compiler_manifest_identity=seed["manifest"],integrity_policy="development",package_order=["alpha"])
        return dict(schema=1,nonce=seed["nonce"],compiler_lineage=lineage,opening=opening,
                    **({"extend_compiler":True} if extend else {}))
    ordinary,extended=plan_for(False),plan_for(True)
    assert set(ordinary)=={"schema","nonce","compiler_lineage","opening"}
    assert set(extended["opening"])==set(ordinary["opening"])
    assert all(extended["opening"][k]!=ordinary["opening"][k] for k in ("pipeline_id","attempt_id","root_id"))
    for bad in (False,0,1,None,"true"):
        with pytest.raises(a.AuthorityError,match="explicit true"):
            auth.check_plan(journal,selector,a.canonical(dict(extended,extend_compiler=bad)))
    stripped={k:v for k,v in extended.items() if k!="extend_compiler"}
    for forged in (stripped,dict(ordinary,extend_compiler=True)):
        with pytest.raises(a.AuthorityError,match="opening identity differs"):
            auth.check_plan(journal,selector,a.canonical(forged))
    calls=[]
    def child(j,args,**kw):
        calls.append(args)
        return SimpleNamespace(stdout=b"")
    monkeypatch.setattr(auth,"producer",a.Authority.producer.__get__(auth))
    monkeypatch.setattr(auth,"child",child)
    for extend,plan in ((False,ordinary),(True,extended)):
        p=auth.root/"owner-plan.json";p.write_bytes(a.canonical(plan))
        digest=a.digest(p.read_bytes());saved=Path(auth.publish_plan(p,digest))
        with auth.opening_admission(digest) as wire:assert wire==plan["opening"] and "extend_compiler" not in wire
        auth.run("plan-shared",decision["generation"],["alpha"],extend_compiler=extend)
        assert ("--extend-compiler" in calls[-1]) is extend
        with pytest.raises(a.AuthorityError,match="approved compiler extension policy differs"):
            auth.run("build",decision["generation"],["alpha"],saved,digest,extend_compiler=not extend)
        auth.run("build",decision["generation"],["alpha"],saved,digest,extend_compiler=extend)
        assert ("--extend-compiler" in calls[-1]) is extend
        assert calls[-1].index("build") > calls[-1].index("--compilation-environment")
        if extend:assert calls[-1].index("--extend-compiler") < calls[-1].index("build")
        auth.run("resume",plan["opening"]["pipeline_id"],extend_compiler=extend)
        assert ("--extend-compiler" in calls[-1]) is extend


def test_pr56_filesystem_baseline_actual_producer_and_protected_opening(fixture, monkeypatch):
    """Use accepted PR58 producer functions, not a hand-authored schema-2 plan.

    The producer is checked out at its exact accepted source revision by the
    authority workflow. This is root-custody source integration, not a native grant.
    """
    from zog.image_build.compiler_baseline import descriptor, descriptor_ref
    from zog.image_build.portable_adoption import _base_lineage, _same_custody
    from zog.image_build.shared_compilation import adopted_open_plan

    auth, path, _, decision, _ = fixture
    subject = decision["approval"]["subject"]
    source_manifest = dict(generation=decision["generation"], inputs={"kind": "toolchain"},
                           packages={"historical-compiler": {"descriptive": True}})
    baseline = descriptor(dict(generation=decision["generation"],
                               manifest_sha256=subject["manifest_sha256"],
                               transfer_id=subject["transfer_id"]),
                          source_manifest, subject["source_scope"])
    subject.pop("provenance_root")
    subject.update(mode="filesystem-only",
                   baseline_id=descriptor_ref(baseline)["digest"][7:],
                   baseline=baseline)
    decision["approval_id"] = a.identity(decision["approval"])
    path.write_bytes(a.canonical(decision))
    receipt = dict(schema=1, kind="portable-generation-adoption-receipt-v1",
                   approval=decision["approval"], approval_id=decision["approval_id"],
                   purpose="ordinary-compiler-input",
                   status="accepted-custody-for-compiler-review")
    monkeypatch.setattr(auth, "receipt", lambda *args: receipt)
    monkeypatch.setattr(auth, "producer", lambda *args, **kwargs:
                        SimpleNamespace(stdout=a.canonical(receipt)))
    auth.prepare(path, a.digest(path.read_bytes()))
    selector = auth.complete()
    assert selector["phase"] == "current"
    assert auth.journal()["receipt"] == a.identity(receipt)

    lineage = dict(_base_lineage(receipt, subject), local_roots=[])
    assert lineage["schema"] == 2 and lineage["baseline_id"] == subject["baseline_id"]
    selection = SimpleNamespace(generation=decision["generation"],
        root=Path(selector["state_path"])/"image-build/generations"/decision["generation"]/"root",
        manifest=source_manifest)
    plan = adopted_open_plan(selection, "development", ["libpng-final"], lineage,
                             "a"*32, extend_compiler=True)
    assert plan["schema"] == 1 and plan["compiler_lineage"]["schema"] == 2
    assert auth.check_plan(auth.journal(), selector, a.canonical(plan)) == plan

    proposal = auth.root/"pr56-producer-plan.json"
    proposal.write_bytes(a.canonical(plan))
    plan_sha = a.digest(proposal.read_bytes())
    protected_path = Path(auth.publish_plan(proposal, plan_sha))
    with auth.opening_admission(plan_sha) as opening:
        assert opening == plan["opening"]
        assert set(opening) == {"operation", "contract", "pipeline_id", "attempt_id",
            "root_id", "compiler_generation", "compiler_root",
            "compiler_manifest_identity", "integrity_policy", "package_order"}
    assert protected_path.name == plan_sha+".plan.json"

    for key, value in (("baseline_id", "0"*64), ("adoption_receipt", "0"*64),
                       ("manifest_sha256", "0"*64), ("approval_id", "0"*64)):
        bad = json.loads(json.dumps(plan))
        bad["compiler_lineage"][key] = value
        with pytest.raises(a.AuthorityError):
            auth.check_plan(auth.journal(), selector, a.canonical(bad))
    no_extend = dict(plan)
    del no_extend["extend_compiler"]
    with pytest.raises(a.AuthorityError, match="extension"):
        auth.check_plan(auth.journal(), selector, a.canonical(no_extend))
    legacy = json.loads(json.dumps(plan))
    legacy["compiler_lineage"].pop("baseline_id")
    legacy["compiler_lineage"].update(schema=1, provenance_root="pretend-record")
    with pytest.raises(a.AuthorityError):
        auth.check_plan(auth.journal(), selector, a.canonical(legacy))

    # Build Record's actual canonical development-generation IDs are carried
    # unchanged in the preceding manifest, not bare digest payloads. This is a
    # source plan-boundary fixture (record shapes, not a simulated graph proof).
    from zog.build_record.model import make_record, record_id
    from zog.build_record.store import Store
    store = Store(auth.root / "fixture-records")
    roots = []
    for number in range(1, 4):
        generation = a.identity(dict(fixture_descendant=number))
        record = make_record("development-generation", dict(
            generation_id=generation, assembly_result="sha256:" + "8"*64,
            packages=[dict(output="sha256:"+"7"*64, result="sha256:"+"6"*64)],
            integrity_policy="development",
            inventory=dict(name="development-rootfs-inventory.json",
                           digest="sha256:"+"9"*64, size=number)),
            gaps=["fixture development inventory"])
        previous = dict(lineage, local_roots=list(roots))
        descendant = SimpleNamespace(generation=generation,
            root=Path(selector["state_path"])/"image-build/generations"/generation/"root",
            manifest=dict(generation=generation, inputs=dict(compiler_lineage=previous),
                          build_record=dict(record=store.put(record))))
        key = descendant.manifest["build_record"]["record"]
        assert key == record_id(record) and store.get(key) == record
        roots = descendant.manifest["inputs"]["compiler_lineage"]["local_roots"] + [key]
        current = dict(lineage, local_roots=roots)
        plan = adopted_open_plan(descendant, "development", ["next-final"], current,
                                 f"{number:032x}", extend_compiler=True)
        assert plan["compiler_lineage"]["local_roots"] == roots
        assert auth.check_plan(auth.journal(), selector, a.canonical(plan)) == plan
        proposal = auth.root / f"descendant-{number}-producer-plan.json"
        proposal.write_bytes(a.canonical(plan))
        plan_sha = a.digest(proposal.read_bytes())
        assert Path(auth.publish_plan(proposal, plan_sha)).read_bytes() == a.canonical(plan)
        with auth.opening_admission(plan_sha) as opening:
            assert opening == plan["opening"]
        # Reproduce the exact build admission consumer with a captured producer
        # call; the independently protected plan bytes must remain unchanged.
        auth.run("build", generation, ["next-final"],
                 auth.root/(plan_sha+".plan.json"), plan_sha, extend_compiler=True)

    # Regenerate the actual producer envelope for malformed values. This
    # prevents a false-positive refusal caused only by stale derived IDs.
    for invalid in ([roots[0][7:]], ["SHA256:"+roots[0][7:]],
                    ["sha256:"+"A"*64], ["sha256:"+"a"*63], ["sha256:"+"a"*65],
                    [roots[0]+"\n"], ["sha512:"+"a"*64], ["sha256:sha256:"+"a"*64],
                    [None], [17], [{}], roots+[roots[0]], roots[0], None):
        bad = adopted_open_plan(descendant, "development", ["next-final"],
                dict(lineage, local_roots=invalid), "b"*32, extend_compiler=True)
        proposal = auth.root / "invalid-descendant-plan.json"
        proposal.write_bytes(a.canonical(bad))
        bad_sha = a.digest(proposal.read_bytes())
        with pytest.raises(a.AuthorityError, match="baseline subject or extension differs"):
            auth.publish_plan(proposal, bad_sha)
        assert not (auth.root/(bad_sha+".plan.json")).exists()

    # Even correctly re-derived opening identities do not authorize an
    # unrelated approved lineage or an omitted extension flag.
    for field in ("baseline_id", "adopted_generation", "approval_id",
                  "adoption_receipt", "manifest_sha256"):
        bad = adopted_open_plan(descendant, "development", ["next-final"],
                dict(current, **{field:"0"*64}), "c"*32, extend_compiler=True)
        with pytest.raises(a.AuthorityError, match="baseline subject|adoption lineage"):
            auth.check_plan(auth.journal(), selector, a.canonical(bad))
    bad = adopted_open_plan(descendant, "development", ["next-final"],
                            current, "d"*32)
    with pytest.raises(a.AuthorityError, match="extension"):
        auth.check_plan(auth.journal(), selector, a.canonical(bad))
    # A reordered/substituted prefix in an already generated envelope cannot
    # retain its original pipeline/attempt/root identity.
    for altered in (list(reversed(roots)), roots[:-1], roots[:-1]+["sha256:"+"0"*64]):
        bad = json.loads(json.dumps(plan))
        bad["compiler_lineage"]["local_roots"] = altered
        with pytest.raises(a.AuthorityError, match="opening identity differs"):
            auth.check_plan(auth.journal(), selector, a.canonical(bad))

    # Actual PR56 custody comparator permits fresh installation and boot,
    # but never a new imported baseline identity under the old approval.
    refreshed = json.loads(json.dumps(subject))
    refreshed["installation"]["identity"] = "replacement-installed"
    _same_custody(subject, refreshed)
    substituted = json.loads(json.dumps(refreshed))
    substituted["baseline_id"] = "0"*64
    with pytest.raises(Exception, match="custody"):
        _same_custody(subject, substituted)


def _pending_reapproval(fixture, monkeypatch):
    auth, path, _, decision, old_receipt = fixture
    approval = dict(decision["approval"], kind="portable-generation-adoption-reapproval-v1",
                    predecessor_approval_id=old_receipt["approval_id"],
                    predecessor_receipt=a.identity(old_receipt))
    decision["approval"] = approval
    decision["approval_id"] = a.identity(approval)
    path.write_bytes(a.canonical(decision))
    receipt = dict(old_receipt, approval=approval, approval_id=decision["approval_id"])
    pending = auth.prepare(path, a.digest(path.read_bytes()))
    # Exercise the real receipt equality boundary. Only the selected-user
    # subprocess is a fixture; the producer must never be called in this mode.
    monkeypatch.setattr(auth, "receipt", a.Authority.receipt.__get__(auth))
    def forbid(*args, **kwargs):
        pytest.fail("existing receipt completion reran the producer")
    monkeypatch.setattr(auth, "producer", forbid)
    return auth, pending, receipt


@pytest.mark.parametrize("damage", [None, "missing", "wrong-tip", "wrong-digest",
                                    "stale-custody", "stale-installation-first",
                                    "stale-installation-last", "changed-before-promotion",
                                    "active-grant"])
def test_existing_reapproval_completion(fixture, monkeypatch, damage):
    auth, pending, receipt = _pending_reapproval(fixture, monkeypatch)
    expected = a.identity(receipt)
    events = []
    def freshness(journal, selector, operation):
        assert selector == pending
        events.append(operation)
        if damage == {"adopt": "stale-installation-first",
                      "promote": "stale-installation-last"}[operation]:
            raise a.AuthorityError("actual installation changed")
    monkeypatch.setattr(auth, "freshness", freshness)
    def child(journal, args, *, capture=False):
        assert capture and args[0] == "-c"
        if "_reobserve" in args[1]:
            events.append("reobserve")
            assert args[5] == receipt["approval_id"]
            assert args[6] == expected
            if damage in ("missing", "stale-custody", "wrong-digest"):
                raise subprocess.CalledProcessError(1, args[:1])
            return SimpleNamespace(stdout=a.canonical(receipt))
        events.append("readback")
        value = receipt
        if damage == "wrong-tip" or (damage == "changed-before-promotion" and events.count("readback") == 2):
            value = dict(receipt, approval_id="9"*64)
        return SimpleNamespace(stdout=a.canonical(value))
    monkeypatch.setattr(auth, "child", child)
    if damage == "active-grant":
        grant = a.GRANTS / (a.digest(str(Path(pending["state_path"]).parent).encode())+"-"+"a"*32+".json")
        grant.write_text("{}")
    if damage == "wrong-digest":
        expected = "f"*64
    if damage is None:
        current = auth.complete(expected_existing_reapproval_receipt_sha256=expected)
        assert current == dict(pending, phase="current")
        assert auth.journal()["receipt"] == a.identity(receipt)
        assert events == ["adopt", "reobserve", "readback", "promote", "readback"]
    else:
        with pytest.raises((a.AuthorityError, subprocess.CalledProcessError)):
            auth.complete(expected_existing_reapproval_receipt_sha256=expected)
        assert auth.journal()["phase"] == "pending"
        assert a.parse(auth.current.read_bytes()) == pending
        assert auth.journal()["receipt"] is None


def test_existing_receipt_refuses_initial_adoption(fixture):
    auth, path, sha, _, receipt = fixture
    auth.prepare(path, sha)
    with pytest.raises(a.AuthorityError, match="requires a pending reapproval"):
        auth.complete(expected_existing_reapproval_receipt_sha256=a.identity(receipt))
    assert auth.journal()["phase"] == "pending"


def test_existing_reapproval_promotion_retry(fixture, monkeypatch):
    auth, pending, receipt = _pending_reapproval(fixture, monkeypatch)
    monkeypatch.setattr(auth, "child", lambda *args, **kwargs:
                        SimpleNamespace(stdout=a.canonical(receipt)))
    write = auth.write
    def cut(path, raw, **kwargs):
        write(path, raw, **kwargs)
        if path == auth.current and a.parse(raw)["phase"] == "current":
            raise OSError("cut")
    expected = a.identity(receipt)
    with monkeypatch.context() as m:
        m.setattr(auth, "write", cut)
        with pytest.raises(OSError, match="cut"):
            auth.complete(expected_existing_reapproval_receipt_sha256=expected)
    assert auth.journal()["phase"] == "promoting"
    with pytest.raises(a.AuthorityError, match="conflicts with promotion intent"):
        auth.complete(expected_existing_reapproval_receipt_sha256="f"*64)
    assert auth.complete(expected_existing_reapproval_receipt_sha256=expected) == dict(pending, phase="current")


@pytest.mark.parametrize("stale", ["boot", "selection"])
def test_existing_reapproval_refuses_stale_protected_selection(fixture, monkeypatch, stale):
    auth, pending, receipt = _pending_reapproval(fixture, monkeypatch)
    def forbid(*args, **kwargs):
        pytest.fail("stale protected selection reached producer readback")
    monkeypatch.setattr(auth, "child", forbid)
    if stale == "boot":
        monkeypatch.setattr(a, "boot", lambda: "stale-boot-fixture")
    else:
        auth.current_installation.unlink()
    with pytest.raises((a.AuthorityError, FileNotFoundError)):
        auth.complete(expected_existing_reapproval_receipt_sha256=a.identity(receipt))
    assert auth.journal()["phase"] == "pending"
    assert a.parse(auth.current.read_bytes()) == pending
