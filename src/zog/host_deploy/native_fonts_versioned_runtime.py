"""Fixed fonts runtime verifier; native activation and authorization are separate."""
from functools import partial
from . import fonts_versioned_runtime as _core
from .compiler_release_profiles import pins, verify_artifact as _artifact, verify_wheelhouse as _wheelhouse

PROFILE = "fonts"
SCHEMA = pins(PROFILE)["schema"]
CONTRACT = _core.CONTRACT
SELECTED_SOURCES = pins(PROFILE)["sources"]
WHEELHOUSE_MANIFEST_SHA256 = pins(PROFILE)["manifest_sha256"]
RuntimeHold = _core.RuntimeHold
source_tree_sha256 = _core.source_tree_sha256

def validate(*args, **kwargs):
    return _core.validate(*args, _profile=PROFILE, **kwargs)

def inspect_sources(*args, **kwargs):
    return _core.inspect_sources(*args, _profile=PROFILE, **kwargs)

def selection_sha256(*args, **kwargs):
    return _core.selection_sha256(*args, _profile=PROFILE, **kwargs)

def selection_bytes(*args, **kwargs):
    return _core.selection_bytes(*args, _profile=PROFILE, **kwargs)

def load_reviewed_selection(*args, **kwargs):
    return _core.load_reviewed_selection(*args, _profile=PROFILE, **kwargs)

def capture_installed_inventory(*args, **kwargs):
    return _core.capture_installed_inventory(*args, _profile=PROFILE, **kwargs)

def verify_module_record_bindings(*args, **kwargs):
    return _core.verify_module_record_bindings(*args, _profile=PROFILE, **kwargs)

def inspect_installed(*args, **kwargs):
    return _core.inspect_installed(*args, _profile=PROFILE, **kwargs)

def inspect_restored(selection):
    return _core.inspect_restored(selection, _profile=PROFILE)

def inspect_child_identity(*args, **kwargs):
    return _core.inspect_child_identity(*args, _profile=PROFILE, **kwargs)

verify_artifact = partial(_artifact, PROFILE)
verify_wheelhouse = partial(_wheelhouse, PROFILE)
