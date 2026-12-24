import subprocess
import pytest
from zog.host_deploy import compiler_adoption_authority as a

@pytest.mark.parametrize("error,reason", [
    (subprocess.CalledProcessError(2, ["secret"], stderr=b"HOLD: selected service activation changed"), "selected service activation changed"),
    (subprocess.CalledProcessError(2, ["secret"], stderr=b"HOLD: external observation fence missing or expired"), "external observation fence missing or expired"),
    (subprocess.CalledProcessError(2, ["secret"], stderr=b"secret"), "details withheld"),
    (subprocess.TimeoutExpired(["secret"], 30), "timed out"),
    (FileNotFoundError("secret"), "could not execute"),
])
def test_safe_verifier_failure(monkeypatch, error, reason):
    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr(a.subprocess, "run", fail)
    with pytest.raises(a.AuthorityError, match=reason) as caught:
        a.run_installation_verifier("installation-evidence", ["secret"], timeout=30, lease=3)
    assert "[installation-evidence]" in str(caught.value)
    assert "secret" not in str(caught.value)

def test_success_unchanged(monkeypatch):
    result = subprocess.CompletedProcess([], 0, stdout=b'{}', stderr=b'')
    monkeypatch.setattr(a.subprocess, "run", lambda *args, **kwargs: result)
    assert a.run_installation_verifier("module-origin", [], timeout=30, lease=3) is result
