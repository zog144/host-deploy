"""Actual pinned Image-build GCC descendant fixture, source compatibility only.

Reuse the accepted upstream test unchanged. Observe its real plan_shared_open
calls before execution and the verified two-root lineage after C publication.
No native Host, installation grant or producer source mutation.
"""
import os
import re

import pytest

if os.environ.get("ZOG_REAL_COMPILER_FIXTURE") != "1":
    pytest.skip("explicit hosted GCC chroot fixture only", allow_module_level=True)

from zog.host_deploy.compiler_adoption_authority import Authority, canonical, identity
from zog.image_build import ImageBuild
from zog.image_build.portable_adoption import _receipt_chain
from zog.image_build.shared_compilation import adopted_open_plan
from test_compiler_extension import test_compiler_descendant_real_compile_link_reapproval_and_next_input as run_fixture


def test_real_compiler_descendant_plans(tmp_path, monkeypatch):
    assert os.geteuid() != 0
    actual_plan = ImageBuild.plan_shared_open
    actual_ensure = ImageBuild.ensure
    observed = {}

    def check(builder, selected, plan):
        adopted = builder.compiler_adoption["generation"]
        receipt = _receipt_chain(builder.state/"image-build/imports"/adopted)[-1]
        assert receipt["approval"]["subject"]["mode"] == "filesystem-only"
        journal = dict(decision=dict(approval=receipt["approval"]), receipt=identity(receipt))
        selector = dict(selection=dict(generation=adopted, approval_id=receipt["approval_id"]),
                        state_path=str(builder.state))
        expected = ([] if selected.generation == adopted else
                    selected.manifest["inputs"]["compiler_lineage"]["local_roots"] +
                    [selected.manifest["build_record"]["record"]])
        roots = plan["compiler_lineage"]["local_roots"]
        assert roots == expected
        for root in roots:
            assert re.fullmatch(r"sha256:[0-9a-f]{64}", root)
            assert builder.provenance.store.get(root)["kind"] == "development-generation"
        assert Authority.check_plan(None, journal, selector, canonical(plan)) == plan
        assert len(roots) not in observed
        observed[len(roots)] = list(roots)
        print("CANONICAL_REAL_DESCENDANT_PLAN_PASS", len(roots), flush=True)

    def plan(builder, targets, *, toolchain):
        result = actual_plan(builder, targets, toolchain=toolchain)
        if builder.compiler_adoption is not None and result.get("extend_compiler"):
            # A and B are the actual independently admitted inputs of the
            # upstream alpha (Fonts analogue) and beta (XCB analogue).
            check(builder, toolchain, result)
        return result

    def ensure(builder, targets, **kwargs):
        result = actual_ensure(builder, targets, **kwargs)
        if builder.compiler_adoption is not None and list(targets) == ["beta"]:
            # After real B -> C compilation, verify C using the actual
            # producer selection path, then bind its unmodified two-root
            # lineage into the actual producer envelope for a future target.
            selected = builder._select(result.root.parent)
            lineage = builder._selection_lineage(selected)
            assert len(lineage["local_roots"]) == 2
            future = adopted_open_plan(selected, "development", ["future-fixture"],
                                       lineage, "e"*32, extend_compiler=True)
            check(builder, selected, future)
        return result

    monkeypatch.setattr(ImageBuild, "plan_shared_open", plan)
    monkeypatch.setattr(ImageBuild, "ensure", ensure)
    run_fixture(tmp_path, monkeypatch, "filesystem-only")
    assert set(observed) == {0, 1, 2}
    assert observed[0] == [] and observed[2][:1] == observed[1]
    assert len(set(observed[2])) == 2
