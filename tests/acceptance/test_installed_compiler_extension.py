"""Disposable component-wheel command-path test; no actual installation approval.

Use PR50's actual transfer and C-toolchain fixture and root-owned selector
material. The test-only admission context intentionally isolates launcher
argument propagation from the native installation verifier; it cannot confer
native authority. No daemon or grant is installed, no privileged job runs.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

import pytest

if os.environ.get("ZOG_EXTENSION_INSTALLED_TEST")!="1":
    pytest.skip("explicit disposable installed command-path fixture",allow_module_level=True)

from zog.image_build import ImageBuild
from zog.image_build.integrity import DEVELOPMENT
from zog.image_build.portable_generation import export
from zog.image_build.portable_import import import_generation
from zog.image_build.runner import BoxControlRunner, BuildExecutionResult
from test_provenance import Scenario
from test_generation_provenance import promoted_fixture
from test_compiler_extension import actual_toolchain, write_recipes
import test_portable_authority as fixtures


def test_installed_extension_plan_and_invocation(monkeypatch):
    assert os.geteuid()!=0 and sys.flags.isolated
    # Both production modules must resolve from installed component wheels.
    import zog.image_build, zog.host_deploy.compiler_adoption_authority
    for module in (zog.image_build,zog.host_deploy.compiler_adoption_authority):
        assert Path(module.__file__).is_relative_to(Path(sys.prefix))
    with tempfile.TemporaryDirectory(prefix="extension-cli-",dir=Path.home()) as temp:
        root=Path(temp)
        base=root/"toolchain";base.mkdir()
        cc1=actual_toolchain(base)
        s=Scenario(root/"origin")
        (s.builder.package_dir/"fixture/produce-manifest.py").write_text(
            repr(dict(trees=["usr","lib","lib64"],
                       required=["usr/bin/gcc","usr/bin/as","usr/bin/ld","usr/include/stdio.h",cc1])))
        def origin_execute(req):
            import shutil
            if req.command[-1]=="install":shutil.copytree(base,req.output,dirs_exist_ok=True)
            return BuildExecutionResult("fixture","origin-"+req.command[-1],0,True,"journal")
        s.builder=ImageBuild(package_dir=s.builder.package_dir,state_dir=s.builder.state,
                         provenance=s.provenance,runner=BoxControlRunner(execute=origin_execute),integrity_policy=DEVELOPMENT)
        source=s.builder.ensure(["fixture"],toolchain=promoted_fixture(s))
        state=root/"destination/state";state.mkdir(parents=True)
        package,provenance=write_recipes(root,state)
        owner=(os.geteuid(),os.getegid())
        b=ImageBuild(package_dir=package,state_dir=state,provenance=provenance,integrity_policy=DEVELOPMENT)
        envelope=root/"transfer"
        with tempfile.TemporaryFile() as stream:
            transfer=export(s.builder,source.generation,envelope,stream,source_owner=owner)
            stream.seek(0)
            import_generation(b,envelope,stream,expected_id=transfer["transfer_id"],
                              expected_source=["host-a","project-a"],destination_owner=owner)
        evidence=root/"installation.json"
        evidence.write_text(json.dumps(dict(host_id="host-b",installation_id="fixture")))
        opts=dict(expected_transfer_id=transfer["transfer_id"],destination_owner=owner,controller_peer=owner,
                  installation=dict(identity="fixture",evidence_path=str(evidence),evidence_sha256=hashlib.sha256(evidence.read_bytes()).hexdigest()))
        # Reuse the exact producer test's protected-selector construction,
        # only substituting the selected transfer fixture, not its checks.
        monkeypatch.setattr(fixtures,"prepared",lambda _: (b,source,transfer,opts))
        protected=Path("/var/lib")/("zog-extension-ci-"+uuid.uuid4().hex)
        subprocess.run(["sudo","install","-d","-o","root","-g","root","-m","0755",str(protected)],check=True)
        try:
            _,_,target,approval,selector,current=fixtures.material(root,protected)
            common=[sys.executable,"-I","-B","-m","zog.image_build","--package-dir",str(package),
                "--state-dir",str(state),"--provenance-config",selector["provenance_config"]["path"],
                "--controller-config",selector["controller_config"]["path"],"--protected-adoption-selection",str(current),
                "--integrity-policy","development","--compilation-environment","shared"]
            receipt=json.loads(subprocess.check_output(common+["generation-adopt",source.generation,
                 "--approval",selector["approval"]["path"],"--expected-approval-id",selector["selection"]["approval_id"]],text=True))
            selector["phase"]="current"
            def put(name,value):
                p=root/("stage-"+name);p.write_text(json.dumps(value))
                out=protected/name
                subprocess.run(["sudo","install","-o","root","-g","root","-m","0444",str(p),str(out)],check=True)
                return out
            put("current.json",selector)
            interpreter=str(Path(sys.executable))
            decision=dict(owner_selection=dict(project_owner=list(owner)),interpreter=dict(path=interpreter,
                sha256=hashlib.sha256(Path(interpreter).read_bytes()).hexdigest()),approval=approval)
            from zog.host_deploy.compiler_adoption_authority import identity
            journal=dict(decision=decision,receipt=identity(receipt))
            fixture=put("test-journal.json",journal)
            # Run the actual installed launcher run()/publish_plan()/producer()
            # through the fixture-only boundary. Real subprocess, real UID:GID,
            # real protected selector/receipt, no fake verifier PASS.
            harness=r"""
import json,sys
from contextlib import contextmanager
from pathlib import Path
from zog.host_deploy.compiler_adoption_authority import Authority,parse,protected,identity
class CommandPathFixture(Authority):
    @contextmanager
    def admission(self,operation):
        with self.locked():
            journal=parse(protected(self.root/"test-journal.json"))
            selector=parse(protected(self.current))
            assert selector["phase"]=="current"
            assert identity(self.receipt(journal,selector))==journal["receipt"]
            yield journal,selector
auth=CommandPathFixture(Path(sys.argv[1]))
op=sys.argv[2]
if op=="publish":
    print(auth.publish_plan(Path(sys.argv[3]),sys.argv[4]))
else:
    gen,extend=sys.argv[3],sys.argv[4]=="true"
    plan=Path(sys.argv[5]) if len(sys.argv)>5 else None
    digest=sys.argv[6] if len(sys.argv)>6 else None
    auth.run(op,gen,[] if op=="resume" else ["alpha"],plan,digest,extend_compiler=extend)
"""
            def launch(op,*args):
                return subprocess.run(["sudo",interpreter,"-I","-B","-c",harness,str(protected),op,*map(str,args)],
                    capture_output=True,text=True)
            plans=[]
            for extend in (False,True):
                flag="true" if extend else "false"
                planned=launch("plan-shared",source.generation,flag)
                assert planned.returncode==0,planned.stderr
                plan=json.loads(planned.stdout)
                assert ("extend_compiler" in plan) is extend
                if extend:assert plan["extend_compiler"] is True
                assert "extend_compiler" not in plan["opening"]
                plans.append(plan)
                p=put("owner-plan.json",plan);digest=hashlib.sha256(p.read_bytes()).hexdigest()
                published=launch("publish",p,digest)
                assert published.returncode==0,published.stderr
                saved=Path(published.stdout.strip())
                wrong=launch("build",source.generation,"false" if extend else "true",saved,digest)
                assert wrong.returncode!=0 and "approved compiler extension policy differs" in wrong.stderr
                # The actual installed producer must accept exact plan/policy
                # and reach the real controller-admission boundary. Socket
                # is deliberately absent. No job or pipeline is allocated.
                actual=launch("build",source.generation,flag,saved,digest)
                assert actual.returncode!=0
                assert "plan differs" not in actual.stderr and "requires exact prospective plan" not in actual.stderr
                assert "shared compilation requires the reviewed controller shared-root contract; no isolated fallback" in actual.stderr,actual.stderr
                assert not (state/"image-build/pipelines"/plan["opening"]["pipeline_id"]).exists()
                # Prepare a genuine retained producer record using its existing
                # fixture controller; no protected controller request is issued.
                from test_shared_compilation import FixtureController
                fixture_builder=ImageBuild(package_dir=package,state_dir=state,provenance=provenance,
                    integrity_policy=DEVELOPMENT,compilation_environment="shared",
                    compiler_adoption=selector["selection"],extend_compiler=extend)
                selected=fixture_builder._select(target)
                from zog.image_build.configuration import configured_runner
                actual_runner=configured_runner(selector["controller_config"]["path"],state)
                control=FixtureController(root/("shared-"+flag),selected,DEVELOPMENT,"shared")
                # Retain the exact installed runner policy; the existing
                # modeled controller is used only to allocate a test record.
                control.configuration=actual_runner.execute.configuration
                fixture_builder.runner=BoxControlRunner(execute=control,timeout=actual_runner.timeout)
                record=fixture_builder.prepare_pipeline("image",selected,targets=["alpha"],shared_open_plan=plan)
                pid=record["pipeline_id"]
                original=(state/"image-build/pipelines"/pid/"pipeline.json").read_bytes()
                wrong_resume=launch("resume",pid,"false" if extend else "true")
                assert wrong_resume.returncode!=0 and "pipeline execution policy changed" in wrong_resume.stderr,wrong_resume.stderr
                assert (state/"image-build/pipelines"/pid/"pipeline.json").read_bytes()==original
                # A matching resume reaches the actual absent socket. The
                # fixture record is isolated and is not reused for the next case.
                actual_resume=launch("resume",pid,flag)
                assert actual_resume.returncode!=0 and "pipeline execution policy changed" not in actual_resume.stderr,actual_resume.stderr
                assert "retained adopted shared opening differs" not in actual_resume.stderr
                assert "shared compilation requires the reviewed controller shared-root contract; no isolated fallback" in actual_resume.stderr,actual_resume.stderr
                import shutil
                # Test-only disposal of our own prepared fixture; no real
                # grant or controller resource existed. Not a cleanup path.
                shutil.rmtree(state/"image-build/pipelines"/pid)
                for attempt in (state/"image-build/attempts").glob(plan["opening"]["attempt_id"]):
                    shutil.rmtree(attempt)
            assert plans[0]["opening"]["pipeline_id"]!=plans[1]["opening"]["pipeline_id"]
            print("INSTALLED_EXTENSION_ROUTE_PASS ordinary and extended plans, exact publication, actual command boundary, wrong build/resume policy refused")
        finally:
            subprocess.run(["sudo","rm","-rf",str(protected)],check=True)
