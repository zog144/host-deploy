"""Fixed independent R5/Fonts profile selections; no live controller activation."""
import base64
import copy
import hashlib
import os
import json
import shutil
from pathlib import Path
import zipfile

import pytest

from zog.host_deploy import fonts_versioned_runtime as boot_a
from zog.host_deploy import r5_versioned_runtime as r5
from zog.host_deploy import native_fonts_versioned_runtime as fonts
from zog.host_deploy import compiler_release_profiles as packages
from test_fonts_versioned_runtime import fixture_selection

PROFILES = {"r5":r5, "fonts":fonts}
ROLES = ("root-control","box-control","image-build")
PATHS = {"root-control":"src/zog/root_control/build.py",
         "box-control":"box-control/src/zog/box_control/build_jobs.py",
         "image-build":"src/zog/image_build/box_control_adapter.py",
         "build-record":"src/zog/build_record/__init__.py"}


def selection(tmp_path, monkeypatch, name, *, service_name="zog-root-control.service"):
    value, saved_runtime, active, saved_unit, _ = fixture_selection(tmp_path, monkeypatch, service_name=service_name)
    # Candidate-specific receipt for a genuine sibling predecessor.
    original = Path(boot_a.RELEASES)/("b"*32)
    Path(value["rollback"]["original_runtime"]).rename(original)
    exe = original/"bin/controller"
    exe.parent.mkdir()
    exe.write_bytes(b"old controller")
    exe.chmod(0o755)
    shutil.rmtree(saved_runtime)
    retained = saved_runtime.parent/"previous-runtime"
    shutil.copytree(original,retained)
    raw = ("[Service]\nExecStart="+str(exe)+"\n").encode()
    active.write_bytes(raw); saved_unit.write_bytes(raw)
    inventory = boot_a.legacy_rollback.inventory(tmp_path,original)
    comp=value["composition"]
    comp["original_fragment"].update(sha256=hashlib.sha256(raw).hexdigest(),size=len(raw))
    comp["original_effective"]["ExecStart"][0].update(path=str(exe),argv=str(exe))
    rb=value["rollback"]
    rb.update(original_runtime=str(original),saved_runtime_root=str(retained),
              unit_sha256=hashlib.sha256(raw).hexdigest(),
              runtime_tree_sha256=inventory["tree_sha256"],
              legacy_inventory_sha256=inventory["inventory_sha256"])
    receipt={"schema":"zog-compiler-controller-versioned-installer-v1",
             "release_id":value["release_id"],"service":value["service"]["name"],
             "original_fragment":comp["original_fragment"],"original_dropins":comp["original_dropins"],
             "original_loaded_properties":comp["original_effective"],"original_loaded_process_metadata":{}}
    for key in ("original_runtime","unit_sha256","runtime_tree_sha256","legacy_inventory_schema",
                "legacy_inventory_sha256","python_interpreter_chain"):
        receipt[key]=rb[key]
    raw=json.dumps(receipt,sort_keys=True).encode()
    (retained.parent/"preservation.json").write_bytes(raw)
    rb["preservation_sha256"]=hashlib.sha256(raw).hexdigest()
    p = packages.pins(name)
    value.update(schema=p["schema"],sources=p["sources"],
                 wheelhouse_manifest_sha256=p["manifest_sha256"])
    value["lane"]["name"] = p["lane"]
    if name == "fonts":
        site = Path(next(r["path"] for r in value["files"] if r["role"]=="root-control-module")).parent.parent.parent
        for role,path in (("build-record-module",site/"zog/build_record/__init__.py"),
                          ("build-record-record",site/"build_record-0.8.2.dist-info/RECORD")):
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(b"fixture")
            value["files"].append(dict(role=role,path=str(path),sha256=hashlib.sha256(b"fixture").hexdigest(),size=7))
    for row in value["files"]:
        if row["role"] in p["modules"]:
            row.update(p["modules"][row["role"]])
    return value


@pytest.mark.parametrize("name",PROFILES)
def test_fixed_selection_rejects_every_cross_profile_source_mix(tmp_path,monkeypatch,name):
    verifier=PROFILES[name]
    other="fonts" if name=="r5" else "r5"
    value=selection(tmp_path,monkeypatch,name)
    assert verifier.validate(value)==value
    assert verifier.selection_sha256(value)==hashlib.sha256(verifier.selection_bytes(value).rstrip(b"\n")).hexdigest()
    assert verifier.SELECTED_SOURCES==packages.pins(name)["sources"]
    for mask in range(1,8):
        mixed=copy.deepcopy(value)
        for i,role in enumerate(ROLES):
            if mask & (1<<i):
                mixed["sources"][role]=packages.pins(other)["sources"][role]
        with pytest.raises(boot_a.RuntimeHold,match="pinned tuple"):
            verifier.validate(mixed)
    with pytest.raises(boot_a.RuntimeHold):
        PROFILES[other].validate(value)
    with pytest.raises(boot_a.RuntimeHold):
        boot_a.validate(value)
    for role in ROLES:
        altered=copy.deepcopy(value)
        entry=next(x for x in altered["files"] if x["role"]==role+"-module")
        entry["sha256"]="f"*64
        with pytest.raises(boot_a.RuntimeHold,match="critical module"):
            verifier.validate(altered)
    altered=copy.deepcopy(value)
    altered["wheelhouse_manifest_sha256"]=packages.pins(other)["manifest_sha256"]
    with pytest.raises(boot_a.RuntimeHold,match="wheelhouse manifest"):
        verifier.validate(altered)
    altered=copy.deepcopy(value);altered["lane"]["enabled"]=True
    with pytest.raises(boot_a.RuntimeHold):
        verifier.validate(altered)
    with pytest.raises(TypeError):
        verifier.validate(value,_profile=other)


def test_r5_has_no_child_admission(tmp_path,monkeypatch):
    value=selection(tmp_path,monkeypatch,"r5")
    assert not hasattr(r5,"inspect_child_identity")
    with pytest.raises(boot_a.RuntimeHold,match="release recovery only"):
        boot_a.inspect_child_identity(value,project_root="/disposable",build_root_id="a"*32,
            job_id="b"*32,pid=2,unit_cgroup="/system.slice/test.service",_profile="r5")


def test_boot_a_selection_unchanged(tmp_path,monkeypatch):
    value,*_=fixture_selection(tmp_path,monkeypatch)
    assert boot_a.validate(value)==value
    assert boot_a.SELECTED_SOURCES["image-build"]["revision"]=="3451012aa81f0630b2326035613f2e55df0a2c7d"
    for verifier in PROFILES.values():
        with pytest.raises(boot_a.RuntimeHold):
            verifier.validate(value)


def companions():
    value=os.environ.get("ZOG_COMPILER_PROFILE_CHECKOUTS")
    if not value:
        pytest.skip("exact profile checkouts not supplied")
    return Path(value)


@pytest.mark.parametrize("name",PROFILES)
def test_actual_clean_source_checkouts_and_cross_mix(tmp_path,monkeypatch,name):
    root=companions()
    verifier=PROFILES[name]
    other="fonts" if name=="r5" else "r5"
    value=selection(tmp_path,monkeypatch,name)
    selected={role:root/name/role for role in verifier.SELECTED_SOURCES}
    assert verifier.inspect_sources(value,selected)["execution_authorized"] is False
    for role in ROLES:
        mixed=selected|{role:root/other/role}
        with pytest.raises(boot_a.RuntimeHold,match="source revision or SHA256 differs"):
            verifier.inspect_sources(value,mixed)


def install_fixture_modules(value, root, name):
    verifier=PROFILES[name]
    for role in verifier.SELECTED_SOURCES:
        module=next(x for x in value["files"] if x["role"]==role+"-module")
        record=next(x for x in value["files"] if x["role"]==role+"-record")
        data=(root/name/role/PATHS[role]).read_bytes()
        assert hashlib.sha256(data).hexdigest()==module["sha256"]
        assert len(data)==module["size"]
        Path(module["path"]).write_bytes(data)
        relative=Path(module["path"]).relative_to(Path(record["path"]).parent.parent).as_posix()
        digest=base64.urlsafe_b64encode(bytes.fromhex(module["sha256"])).decode().rstrip("=")
        raw=f"{relative},sha256={digest},{len(data)}\n".encode()
        Path(record["path"]).write_bytes(raw)
        record.update(sha256=hashlib.sha256(raw).hexdigest(),size=len(raw))
    value["installed_tree_sha256"]=boot_a._retained_tree_sha256(Path(boot_a.RELEASES)/value["release_id"])

@pytest.mark.skipif(os.geteuid()!=0,reason="root-owned disposable inventory")
@pytest.mark.parametrize("name",PROFILES)
def test_actual_critical_module_record_and_capture(tmp_path,monkeypatch,name):
    root=companions()
    verifier=PROFILES[name]
    value=selection(tmp_path,monkeypatch,name)
    install_fixture_modules(value, root, name)
    assert verifier.verify_module_record_bindings(value)
    evidence=verifier.capture_installed_inventory(value["release_id"])
    assert evidence["sources"]==verifier.SELECTED_SOURCES
    assert evidence["expected_wheelhouse_manifest_sha256"]==verifier.WHEELHOUSE_MANIFEST_SHA256
    assert evidence["installed_tree_sha256"]==value["installed_tree_sha256"]
    assert evidence["execution_authorized"] is False
    other=fonts if name=="r5" else r5
    with pytest.raises(boot_a.RuntimeHold,match="critical module|installed build-record-module"):
        other.capture_installed_inventory(value["release_id"])


@pytest.mark.parametrize("name",PROFILES)
def test_actual_selected_artifact_and_mixed_bundle(tmp_path,name):
    directory=os.environ.get("ZOG_COMPILER_PROFILE_ARTIFACTS")
    if not directory:
        pytest.skip("exact selected downloaded artifacts not supplied")
    verifier=PROFILES[name]
    other="fonts" if name=="r5" else "r5"
    p=packages.pins(name);foreign=packages.pins(other)
    archive=Path(directory)/f"github-actions-artifact-{p['artifact_id']}.zip"
    foreign_archive=Path(directory)/f"github-actions-artifact-{foreign['artifact_id']}.zip"
    result=verifier.verify_artifact(archive)
    assert result["hashed_wheel_record_members"]==(222 if name=="r5" else 230)
    assert result["execution_authorized"] is False
    with pytest.raises(ValueError,match="Artifact differs"):
        verifier.verify_artifact(foreign_archive)
    with zipfile.ZipFile(archive) as source:
        source.extractall(tmp_path)
    assert verifier.verify_wheelhouse(tmp_path)==result
    with zipfile.ZipFile(foreign_archive) as source:
        (tmp_path/"wheels/root_control-0.1.0-py3-none-any.whl").write_bytes(
            source.read("wheels/root_control-0.1.0-py3-none-any.whl"))
    with pytest.raises(ValueError,match="Wheel bytes differ"):
        verifier.verify_wheelhouse(tmp_path)


def test_manifest_pin_is_not_supplied_by_caller(tmp_path):
    (tmp_path/"wheels").mkdir()
    (tmp_path/"manifest.json").write_text('{"profile":"r5"}')
    with pytest.raises(ValueError,match="manifest differs"):
        r5.verify_wheelhouse(tmp_path)


def test_fonts_requires_exact_fifth_source_module_record(tmp_path,monkeypatch):
    value=selection(tmp_path,monkeypatch,"fonts")
    assert fonts.validate(value)==value
    missing=copy.deepcopy(value)
    del missing["sources"]["build-record"]
    with pytest.raises(boot_a.RuntimeHold,match="source selection"):
        fonts.validate(missing)
    foreign=copy.deepcopy(value)
    foreign["sources"]["build-record"]["revision"]="f"*40
    with pytest.raises(boot_a.RuntimeHold,match="pinned tuple"):
        fonts.validate(foreign)
    for role in ("build-record-module","build-record-record"):
        missing=copy.deepcopy(value)
        missing["files"]=[row for row in missing["files"] if row["role"]!=role]
        with pytest.raises(boot_a.RuntimeHold):
            fonts.validate(missing)
    wrong=copy.deepcopy(value)
    next(row for row in wrong["files"] if row["role"]=="build-record-record")["path"]=next(
        row["path"] for row in wrong["files"] if row["role"]=="build-record-record").replace("0.8.2","0.8.1")
    with pytest.raises(boot_a.RuntimeHold,match="version differs"):
        fonts.validate(wrong)
    wrong=copy.deepcopy(value)
    next(row for row in wrong["files"] if row["role"]=="build-record-module")["sha256"]="f"*64
    with pytest.raises(boot_a.RuntimeHold,match="critical module"):
        fonts.validate(wrong)


@pytest.mark.parametrize("name,old",[("r5","6227bd2776d69f90bfd29250ec5d49b9a517125c311eec16db757805bfb33512"),
                                      ("fonts","b471e5276bc9b4d6f9036d4a738ecdc595ecbc774c7a449c4b93d8ed9021b895")])
def test_previous_same_profile_manifest_held(tmp_path,monkeypatch,name,old):
    value=selection(tmp_path,monkeypatch,name)
    value["wheelhouse_manifest_sha256"]=old
    with pytest.raises(boot_a.RuntimeHold,match="wheelhouse manifest"):
        PROFILES[name].validate(value)


@pytest.mark.parametrize("name,old_id",[("r5",15644870340),("fonts",15645080346)])
def test_previous_run_artifact_refused(tmp_path,name,old_id):
    directory=os.environ.get("ZOG_COMPILER_PROFILE_ARTIFACTS")
    if not directory:
        pytest.skip("exact selected downloaded artifacts not supplied")
    path=Path(directory)/f"github-actions-artifact-{old_id}.zip"
    if not path.exists():
        pytest.skip("previous exact artifact not supplied")
    with pytest.raises(ValueError,match="Artifact differs"):
        PROFILES[name].verify_artifact(path)


def receipt_path(value):
    return Path(value["rollback"]["saved_unit"]).parent/"preservation.json"


def replace_receipt(value, body):
    raw=json.dumps(body,sort_keys=True).encode()
    receipt_path(value).write_bytes(raw)
    value["rollback"]["preservation_sha256"]=hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize("name",PROFILES)
@pytest.mark.parametrize("defect",["self","issuer","foreign","descendant","container","wrong-command"])
def test_predecessor_path_policy(tmp_path,monkeypatch,name,defect):
    value=selection(tmp_path,monkeypatch,name)
    candidate=Path(boot_a.RELEASES)/value["release_id"]
    old=Path(value["rollback"]["original_runtime"])
    if defect=="wrong-command":
        old=Path("/foreign/controller")
    else:
        value["rollback"]["original_runtime"]=str({
            "self":candidate,"issuer":Path("/opt/zog/certbot-seed-oct21"),
            "foreign":Path("/opt/zog/foreign-runtime"),"descendant":old/"venv",
            "container":Path(boot_a.RELEASES)}[defect])
        old=Path(value["rollback"]["original_runtime"])
    exe=str(old/"bin/controller")
    value["composition"]["original_effective"]["ExecStart"][0].update(path=exe,argv=exe)
    with pytest.raises(boot_a.RuntimeHold,match="predecessor|original effective"):
        PROFILES[name].validate(value)


@pytest.mark.skipif(os.geteuid()!=0,reason="root-owned receipt fixture")
@pytest.mark.parametrize("name",PROFILES)
@pytest.mark.parametrize("defect",["foreign-release","foreign-runtime","foreign-service",
                                  "changed-fragment","changed-dropins","wrong-properties",
                                  "changed-inventory","changed-digest","linked-receipt",
                                  "linked-directory","mount-alias"])
def test_protected_receipt_refuses_mismatch(tmp_path,monkeypatch,name,defect):
    value=selection(tmp_path,monkeypatch,name)
    assert boot_a._verify_predecessor_receipt(value)==value["rollback"]["original_runtime"]
    path=receipt_path(value)
    body=json.loads(path.read_bytes())
    if defect=="changed-digest":
        path.write_bytes(path.read_bytes()+b" ")
    elif defect=="linked-receipt":
        path.rename(path.with_name("other.json"));path.symlink_to("other.json")
    elif defect=="linked-directory":
        old=Path(value["rollback"]["original_runtime"])
        old.rename(old.with_name("c"*32));old.symlink_to(old.with_name("c"*32),target_is_directory=True)
    elif defect=="mount-alias":
        read_text=Path.read_text
        old=value["rollback"]["original_runtime"]
        def mountinfo(path,*args,**kwargs):
            if path==Path("/proc/self/mountinfo"):
                return read_text(path,*args,**kwargs)+"999 1 0:1 / "+old+" rw - tmpfs tmpfs rw\n"
            return read_text(path,*args,**kwargs)
        monkeypatch.setattr(Path,"read_text",mountinfo)
    else:
        key,replacement={
            "foreign-release":("release_id","c"*32),
            "foreign-runtime":("original_runtime","/opt/zog/foreign"),
            "foreign-service":("service","zog-foreign.service"),
            "changed-fragment":("original_fragment",{}),
            "changed-dropins":("original_dropins",[{}]),
            "wrong-properties":("original_loaded_properties",dict(body["original_loaded_properties"],
                ExecStart=[dict(path="/foreign",argv="/foreign",flags=dict(ignore_errors="no",flags=""))])),
            "changed-inventory":("legacy_inventory_sha256","f"*64),
        }[defect]
        body[key]=replacement
        # Even an externally supplied digest of a foreign receipt cannot
        # change the actual candidate, service, preserved composition or tree.
        replace_receipt(value,body)
    with pytest.raises(boot_a.RuntimeHold):
        PROFILES[name].inspect_installed(value)


@pytest.mark.skipif(os.geteuid()!=0,reason="root-owned issuer/rollback fixture")
@pytest.mark.parametrize("name",PROFILES)
def test_actual_predecessor_issuer_and_guarded_restore(tmp_path,monkeypatch,name):
    root=companions()
    verifier=PROFILES[name]
    issuer=boot_a.issuer_persistence
    value=selection(tmp_path,monkeypatch,name,service_name=issuer.COMPILER_UNIT)
    comp=value["composition"]
    rb=value["rollback"]
    service=value["service"]
    old=rb["original_runtime"]
    original_raw=Path(rb["saved_unit"]).read_bytes()
    selected_raw=Path(service["staged_unit"]).read_bytes()
    raw=b"[Service]\nExecStartPre=/usr/bin/test -d /state/issuer\nReadOnlyPaths=/state/issuer\n"
    meta=dict(name=issuer.ISSUER_DROPIN,sha256=hashlib.sha256(raw).hexdigest(),
              size=len(raw),mode=0o644,uid=0,gid=0)
    for key in ("original_dropins","selected_dropins"):
        comp[key]=[meta.copy()]
    active_dir=Path(service["active_unit"]+".d")
    saved_dir=Path(rb["saved_unit"]+".d")
    staged_dir=Path(service["staged_unit"]+".d")
    for folder in (active_dir,saved_dir,staged_dir):
        folder.mkdir()
        (folder/issuer.ISSUER_DROPIN).write_bytes(raw)
    prestart=dict(path="/usr/bin/test",argv="/usr/bin/test -d /state/issuer",
                  flags=dict(ignore_errors="no",flags=""))
    for phase in ("original_effective","selected_effective"):
        comp[phase].update(ExecStartPre=[prestart.copy()],ReadOnlyPaths="/state/issuer",
                           Requires="issuer.mount",After="issuer.mount")
    # Original runtime-specific protection may retire; issuer protections cannot.
    comp["original_effective"]["ReadOnlyPaths"]+=" "+old
    extra=("[Service]\nReadOnlyPaths="+old+"\n").encode()
    old_meta=dict(name="60-old.conf",sha256=hashlib.sha256(extra).hexdigest(),
                  size=len(extra),mode=0o644,uid=0,gid=0)
    comp["original_dropins"].insert(0,old_meta)
    for folder in (active_dir,saved_dir):
        (folder/"60-old.conf").write_bytes(extra)
    receipt=json.loads(receipt_path(value).read_bytes())
    receipt.update(original_dropins=comp["original_dropins"],
                   original_loaded_properties=comp["original_effective"])
    replace_receipt(value,receipt)
    install_fixture_modules(value,root,name)
    loaded=[]
    def manager(service_name,*,fragment,names,expected):
        assert service_name==service["name"] and fragment==service["active_unit"]
        assert sorted(names)==sorted(p.name for p in active_dir.iterdir())
        loaded.append((list(names),copy.deepcopy(expected)))
        return {"process_metadata":{}}
    monkeypatch.setattr(boot_a.composition,"verify_loaded",manager)
    report=verifier.inspect_installed(value)
    assert report["issuer_persistence"]["verified"] and report["predecessor_runtime"]==old
    assert loaded[-1][1]==comp["original_effective"]
    active=Path(service["active_unit"])
    active.write_bytes(selected_raw)
    (active_dir/"60-old.conf").unlink()
    guard=active_dir/boot_a.composition.GUARD_NAME
    guard.write_bytes(boot_a.composition.transaction_guard_bytes(value["release_id"]))
    guard.chmod(0o644)
    assert verifier.inspect_installed(value,phase="selected",transaction_guard=True)["startup_guard_verified"]
    assert loaded[-1][1]==comp["selected_effective"]
    active.write_bytes(original_raw)
    (active_dir/"60-old.conf").write_bytes(extra)
    report=verifier.inspect_restored(value)
    assert report["phase"]=="restored" and report["startup_guard_verified"]
    assert report["rollback_preserved"] and report["execution_authorized"] is False
    assert loaded[-1][1]==comp["original_effective"]
    assert boot_a.composition.GUARD_NAME in loaded[-1][0]
    assert guard.exists() and receipt_path(value).exists()
    with pytest.raises(boot_a.RuntimeHold):
        verifier.inspect_installed(value,phase="staged")
    guard.unlink()
    with pytest.raises(boot_a.RuntimeHold,match="guard"):
        verifier.inspect_restored(value)
    guard.write_bytes(boot_a.composition.transaction_guard_bytes(value["release_id"]))
    guard.chmod(0o644)
    # A foreign original drop-in must not be treated as retirement.
    (active_dir/issuer.ISSUER_DROPIN).write_bytes(b"changed issuer")
    with pytest.raises(boot_a.RuntimeHold):
        verifier.inspect_restored(value)
