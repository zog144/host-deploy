"""Independently selected wheelhouses from host-install run 46951190534.

Static source and byte pins, not a caller-supplied or moving selection.
Reference installed RECORD/tree/launcher values are not native hashes.
"""
import base64
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import stat
import zipfile
from email.parser import BytesParser

RUN_ID = 46951190534
PACKAGER_REVISION = "a93df00b63e540c8236b952453608ec7f6bd4390"
_PINS = json.loads(r'''{
  "r5": {
    "schema": "zog-r5-recovery-controller-selection-v1",
    "lane": "r5-release-recovery",
    "artifact_id": 15644870340,
    "artifact_sha256": "d1bdbda196712ebda8d29ccd9d0f60a0f657897326e296cb1e2cde5c673950e6",
    "manifest_sha256": "6227bd2776d69f90bfd29250ec5d49b9a517125c311eec16db757805bfb33512",
    "sources": {
      "box-control": {
        "revision": "52699d3a4e495c96be2c5aa3eb3508fd111fb9b9",
        "source_tree_sha256": "516914ae6d368aa7931596358aea9bc8c40f04fff737c96692dfb955d4eb379b"
      },
      "image-build": {
        "revision": "3451012aa81f0630b2326035613f2e55df0a2c7d",
        "source_tree_sha256": "34fbf6cd6b83a3139ea15b4bb65bbfb10d5ed1e0180a55ab2cd7d80f5be27f4e"
      },
      "root-control": {
        "revision": "37dec2d88e48dd35ed7fe8faf7052a698261a83a",
        "source_tree_sha256": "b281a20e86a05b3e8ba282d257c041ba8347ce98553ce129f27c375f9213b308"
      }
    },
    "modules": {
      "box-control-module": {
        "sha256": "14cecdf935b258bd022a6dac3e17370497819cdec2b1f17a15119a3e6233b973",
        "size": 27778
      },
      "image-build-module": {
        "sha256": "ceaa1ca31eb534ec12bf78fdc7e9d8dbdffc1cbd0c6060f734f3b92c16ace583",
        "size": 19047
      },
      "root-control-module": {
        "sha256": "d2899fdb76c839a7872b5b5d747eef5ddc7bb3355e933f67e231b74172591e1c",
        "size": 49052
      }
    }
  },
  "fonts": {
    "schema": "zog-native-fonts-controller-selection-v1",
    "lane": "gateway-first-fonts-runtime",
    "artifact_id": 15645080346,
    "artifact_sha256": "40d110026c134d6b2dee163ccbb6dccf5bd7c72bac0610524851b2fae38eb04f",
    "manifest_sha256": "b471e5276bc9b4d6f9036d4a738ecdc595ecbc774c7a449c4b93d8ed9021b895",
    "sources": {
      "box-control": {
        "revision": "b5903779e72ea852a125a268dcd35189339dc4ae",
        "source_tree_sha256": "46e0b09fe35a0aff54e5bcf49e4f855b6091705e14723b39df63137b392b5380"
      },
      "image-build": {
        "revision": "1d73b01f22d6b8e4cd4e523140497016595ff5c9",
        "source_tree_sha256": "f480f4733dca3122984bd5981f012a4b0c21ede2000af7ad816965d0809fff17"
      },
      "root-control": {
        "revision": "4d1e3c0e18f9474f328d13fadb0688d8a63898a4",
        "source_tree_sha256": "8c999bb95c95386fe1285524b62aa3212b90b85efae4c71006b5edcf635c847d"
      }
    },
    "modules": {
      "box-control-module": {
        "sha256": "8ee2d3d4ee346fce426a41a34a52adc2d69ae4f9c091f6625b2ba27f42fcc245",
        "size": 22910
      },
      "image-build-module": {
        "sha256": "5161c30dab57666f39d5113edbef2d00f529697786608f50d6387f27c6ae31ff",
        "size": 12589
      },
      "root-control-module": {
        "sha256": "425585605f3c509780f0add6471690ecadd84777cfe2cce6303e4afdfb98e58a",
        "size": 47509
      }
    }
  }
}''')


def pins(profile):
    if profile not in _PINS:
        raise ValueError("Unknown compiler release profile")
    # Return a copy so callers cannot mutate the reviewed selection.
    return json.loads(json.dumps(_PINS[profile]))


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _members(archive):
    result = {}
    for item in archive.infolist():
        name = item.filename
        kind = stat.S_IFMT(item.external_attr >> 16)
        _need(not item.is_dir() and kind in (0, stat.S_IFREG)
              and not name.startswith("/") and "\\" not in name
              and all(p not in ("", ".", "..") for p in name.split("/"))
              and name not in result, "Unsafe or duplicate archive member")
        result[name] = item
    return result


def _audit_wheel(role, raw, row, module):
    _need(len(raw) == row["size"] and _sha(raw) == row["sha256"], "Wheel bytes differ: " + role)
    with zipfile.ZipFile(io.BytesIO(raw)) as wheel:
        members = _members(wheel)
        _need(len(members) == row["record_members"]
              and sum(i.file_size for i in members.values()) <= 16*1024*1024,
              "Unexpected wheel inventory")
        records = [n for n in members if n.endswith(".dist-info/RECORD")]
        _need(len(records) == 1, "Missing or ambiguous wheel RECORD")
        record = records[0]
        data = wheel.read(record)
        _need(_sha(data) == row["record_sha256"], "Wheel RECORD digest differs")
        seen = set()
        for name, digest, size in csv.reader(io.StringIO(data.decode("utf-8"))):
            _need(name in members and name not in seen, "Foreign or duplicate wheel RECORD member")
            seen.add(name)
            body = wheel.read(name)
            wanted = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(body).digest()).decode().rstrip("=")
            _need((digest, size) == (("", "") if name == record else (wanted, str(len(body)))),
                  "Wheel RECORD bytes differ")
        _need(seen == set(members), "Unrecorded wheel member")
        meta = BytesParser().parsebytes(wheel.read(record.rsplit("/",1)[0]+"/METADATA"))
        _need(len(meta.get_all("Name", [])) == len(meta.get_all("Version", [])) == 1
              and re.sub(r"[-_.]+","-",meta["Name"]).lower() == role
              and meta["Version"] == row["version"], "Wheel identity differs")
        if module is not None:
            path = module["module"].split("/site-packages/",1)[1]
            body = wheel.read(path)
            _need(_sha(body) == module["module_sha256"], "Critical wheel module differs")
    return len(seen)-1


def _verify(profile, raw, names, read):
    selected = pins(profile)
    _need(_sha(raw) == selected["manifest_sha256"], "Wheelhouse manifest differs from reviewed run")
    m = json.loads(raw)
    _need(m["profile"] == profile and m["sources"] == selected["sources"]
          and m["schema"] == "zog-compiler-release-wheelhouse-v1"
          and all(m[k] is False for k in ("native_installed","selection_approved","execution_authorized")),
          "Manifest selection differs")
    _need(set(m["wheels"]) == {"root-control","box-control","image-build","dbus-next"},
          "Incomplete wheel closure")
    expected = {"manifest.json"} | {"wheels/"+w["filename"] for w in m["wheels"].values()}
    _need(set(names) == expected, "Unexpected wheelhouse member")
    count = 0
    for role, row in m["wheels"].items():
        module = m["reference_installed"].get(role)
        if module:
            _need(module["module_sha256"] == selected["modules"][role+"-module"]["sha256"],
                  "Manifest critical module differs")
        count += _audit_wheel(role, read("wheels/"+row["filename"]), row, module)
    return {"profile":profile,"run_id":RUN_ID,"artifact_id":selected["artifact_id"],
            "manifest_sha256":selected["manifest_sha256"],"sources":selected["sources"],
            "hashed_wheel_record_members":count,"execution_authorized":False,
            "native_installed":False}


def verify_artifact(profile, path):
    """Review the exact selected GitHub ZIP, not another successful run."""
    selected = pins(profile)
    path = Path(path)
    _need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 4*1024*1024,
          "Invalid artifact file")
    raw = path.read_bytes()
    _need(_sha(raw) == selected["artifact_sha256"], "Artifact differs from reviewed run")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = _members(archive)
        return _verify(profile, archive.read("manifest.json"), names, archive.read)


def verify_wheelhouse(profile, directory):
    """Verify an extracted wheelhouse before offline installation."""
    root = Path(directory)
    _need(root.is_dir() and not root.is_symlink() and (root/"wheels").is_dir()
          and not (root/"wheels").is_symlink(), "Invalid wheelhouse directory")
    _need({p.name for p in root.iterdir()} == {"manifest.json","wheels"}, "Unexpected wheelhouse object")
    names = ["manifest.json"] + ["wheels/"+p.name for p in (root/"wheels").iterdir()]
    def read(name):
        p = root/name
        _need(p.is_file() and not p.is_symlink() and p.stat().st_size <= 4*1024*1024,
              "Invalid wheelhouse file")
        return p.read_bytes()
    return _verify(profile, read("manifest.json"), names, read)
