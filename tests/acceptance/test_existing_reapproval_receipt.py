"""Actual PR60 producer receipt and custody readback; no native Host operations."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from zog.host_deploy import compiler_adoption_authority as authority
from zog.image_build import portable_adoption as adoption
from test_portable_reapproval import initial


def test_existing_receipt_readback_with_search_only_summary_ancestor(tmp_path, monkeypatch):
    # A root-owned disposable 0701 prefix and 0444 summary are provisioned by
    # the hosted source workflow; the test itself runs as the nonroot owner.
    summary_path = Path(os.environ["ZOG_TEST_REAPPROVAL_SUMMARY"])
    prefix = summary_path.parent
    assert os.geteuid() != 0
    assert prefix.stat().st_uid == 0 and prefix.stat().st_mode & 0o777 == 0o701
    assert not {'system.posix_acl_access', 'system.posix_acl_default'} & set(os.listxattr(prefix))
    with pytest.raises(PermissionError):
        os.open(prefix, os.O_RDONLY | os.O_DIRECTORY)
    raw = summary_path.read_bytes()
    b, source, opts, prior = initial(tmp_path)
    opts = dict(opts, installation=dict(identity="existing-reapproval-fixture",
                evidence_path=str(summary_path), evidence_sha256=authority.digest(raw)))
    subject = adoption.inspect_adoption(b, source.generation, **opts)
    approval = dict(schema=1, kind=adoption.REAPPROVAL, subject=subject,
                    authority="independent fixture owner",
                    predecessor_approval_id=prior["approval_id"],
                    predecessor_receipt=authority.identity(prior))
    aid = authority.identity(approval)
    receipt = adoption.reapprove(b, source.generation, approval=approval, expected_approval_id=aid)
    op = b.state / "image-build/imports" / source.generation
    before = {str(p.relative_to(op)): p.read_bytes() for p in op.rglob("*") if p.is_file()}
    # Exercise the exact new child program and real PR60 _receipt_chain and
    # _reobserve in a fresh interpreter under the fixture's producer identity.
    # The root authority transition/freshness is covered by its separate tests.
    auth = object.__new__(authority.Authority)
    monkeypatch.setattr(auth, "child", lambda journal, args, **kwargs:
                        subprocess.run([sys.executable, "-B", *args], check=True,
                                       capture_output=True, env=os.environ.copy()))
    config = tmp_path / "provenance.json"
    config.write_bytes(authority.canonical(b.provenance.configuration()))
    selector = dict(state_path=str(b.state), package_dir=str(b.package_dir),
                    selection=dict(generation=source.generation, approval_id=aid),
                    provenance_config=dict(path=str(config),
                                           sha256=authority.digest(config.read_bytes())))
    journal = {"decision": {"approval": approval}}
    expected = authority.identity(receipt)
    assert auth.reobserve_existing_reapproval(journal, selector, expected) == receipt
    assert before == {str(p.relative_to(op)): p.read_bytes() for p in op.rglob("*") if p.is_file()}
    with pytest.raises(subprocess.CalledProcessError):
        auth.reobserve_existing_reapproval(journal, selector, "f"*64)
    # Missing current tip is not silently regenerated.
    tip = op / "reapprovals" / (prior["approval_id"]+".json")
    saved = tip.read_bytes()
    tip.unlink()
    with pytest.raises(subprocess.CalledProcessError):
        auth.reobserve_existing_reapproval(journal, selector, expected)
    tip.write_bytes(saved)
    # Stale actual custody cannot promote merely because the receipt still
    # matches the independently selected approval and canonical digest.
    manifest = b.state / "image-build/generations" / source.generation / "manifest.json"
    manifest.write_bytes(manifest.read_bytes() + b" ")
    with pytest.raises(subprocess.CalledProcessError) as err:
        auth.reobserve_existing_reapproval(journal, selector, expected)
    assert b"manifest" in err.value.stderr
    assert prefix.stat().st_mode & 0o777 == 0o701 
    assert not {'system.posix_acl_access', 'system.posix_acl_default'} & set(os.listxattr(prefix))
    print("EXISTING_REAPPROVAL_SEARCH_ONLY_RECEIPT_PASS")
