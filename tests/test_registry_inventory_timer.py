"""The native Registry inventory scheduler must stay read-only and packaged."""
from configparser import ConfigParser
from pathlib import Path
import json
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/zog/host_deploy"
SERVICE = "zog-host-inventory.service"
TIMER = "zog-host-inventory.timer"


def unit(name):
    parser = ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    parser.read(SOURCE / name)
    return parser


def test_native_registry_inventory_service_only_scans_under_station_identity():
    service = unit(SERVICE)
    assert service["Unit"]["Wants"] == "network-online.target"
    assert service["Unit"]["After"] == "network-online.target"
    assert service["Service"]["Type"] == "oneshot"
    assert service["Service"]["User"] == service["Service"]["Group"] == "station-access"
    assert service["Service"]["WorkingDirectory"] == "/opt/station-access"
    assert service["Service"]["ExecStart"] == (
        "/opt/station-access/venv/bin/python -m django scan_host_inventory"
    )
    assert service["Service"]["TimeoutStartSec"] == "120s"
    text = (SOURCE / SERVICE).read_text()
    assert "Environment=STATION_ACCESS_STATE_DIRECTORY=/var/lib/station-access\n" in text
    assert "Environment=DJANGO_SETTINGS_MODULE=zog.station_access.project.settings\n" in text
    assert "--apply" not in text
    assert "AWS_ACCESS_KEY" not in text
    assert "AWS_SECRET_ACCESS_KEY" not in text
    assert "Install" not in service


def test_timer_recurs_after_scan_completion_and_is_opt_in():
    timer = unit(TIMER)
    assert dict(timer["Timer"]) == {
        "OnBootSec": "30s",
        "OnUnitInactiveSec": "3min",
        "AccuracySec": "15s",
        "Unit": SERVICE,
    }
    assert timer["Install"]["WantedBy"] == "timers.target"


def test_both_units_are_packaged_and_registry_provisioning_is_documented():
    component = json.loads((ROOT / "zog-component.json").read_text())
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    for name in (SERVICE, TIMER):
        assert name in component["package_data"]
        assert name in project["tool"]["setuptools"]["package-data"]["zog.host_deploy"]
    guide = ROOT / "docs/host-deploy/guide"
    assert "registry-inventory-timer.md" in (guide / "host-inventory-and-provisioning.md").read_text()
    instructions = (guide / "registry-inventory-timer.md").read_text()
    assert "systemctl enable --now zog-host-inventory.timer" in instructions
    assert "systemctl disable --now zog-host-inventory.timer" in instructions
