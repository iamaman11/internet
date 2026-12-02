#!/usr/bin/env python3
"""Disposable CI: native configure, complete settings backup, safe restore/negatives."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "windows"), str(ROOT / "vm" / "tools")]
from configure_from_vault import build
from generate_auth import generate

CLI = Path("C:/internet/internet.exe")
NATIVE = Path("C:/internet/sing-box.exe")
CONFIG = Path("C:/internet/config/sing-box.json")
TUN = Path("C:/internet/config/tun.json")

def check(value, code):
    if not value:
        raise AssertionError(code)

def cmd(*args, data=None, fail=None):
    # The fixture producer uses Python; installed children get native-only PATH.
    env = os.environ.copy()
    system = Path(env["SYSTEMROOT"]) / "System32"
    env["PATH"] = os.pathsep.join(map(str, (system, system / "WindowsPowerShell" / "v1.0")))
    for name in ("PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV"):
        env.pop(name, None)
    check(shutil.which("python.exe", path=env["PATH"]) is None,
          "NATIVE_RESTORE_PYTHON_ON_PATH")
    r = subprocess.run([str(CLI), *args, "--json"], input=data,
                       capture_output=True, timeout=35, env=env)
    try:
        result = json.loads(r.stdout)
    except (UnicodeError, ValueError):
        raise AssertionError("CLI_JSON_FAILED") from None
    if fail is None:
        check(r.returncode == 0 and result.get("ok") is True, "CLI_SUCCESS_EXPECTED")
    else:
        check(r.returncode != 0 and result.get("reason_code") == fail,
              "CLI_NEGATIVE_EXPECTED")
    return result

def config():
    return json.loads(CONFIG.read_text(encoding="utf-8"))

def state():
    return json.loads(TUN.read_text(encoding="utf-8"))

def routes():
    out = {x["tag"]: x for x in config()["outbounds"]}
    return out["desktop-selector"]["default"], out["wsl-selector"]["default"]

def hashes():
    return tuple(hashlib.sha256(p.read_bytes()).hexdigest() for p in (CONFIG,TUN))

def native_check():
    check(len(config()["inbounds"]) == 2 and not state()["managed_tun"],
          "TUN_ACTIVATED")
    r = subprocess.run([str(NATIVE), "check", "-c", str(CONFIG)],
                       capture_output=True, timeout=25)
    check(r.returncode == 0, "NATIVE_CHECK_FAILED")

def backup(folder, value):
    folder.mkdir()
    (folder / "internet-settings.json").write_text(json.dumps(value), encoding="utf-8")

def main():
    check(CLI.is_file() and NATIVE.is_file() and not CONFIG.exists(),
          "NOT_CLEAN_INSTALL")
    # Settings verification must work on a fresh Windows host before Vault,
    # native configuration, WSL or any network process exists.
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"],
                                     prefix="internet-preflight-") as temp:
        preflight = Path(temp) / "settings"
        backup(preflight, {"schema": "internet-settings-v2",
                           "desktop": "direct-auto", "wsl": "warp-auto",
                           "tun": {"schema": "internet-tun-v1", "managed_tun": True,
                                   "selected_apps": True, "applications": ["codex.exe"]},
                           "contains_secrets": False, "note": "Vault transferred separately"})
        checked = cmd("backup", "verify", str(preflight))
        check(checked["managed_tun_saved"] is True
              and checked["managed_tun_will_start"] is False
              and checked["network_mutation"] == "NONE"
              and checked["vault"] == "TRANSFER_SEPARATELY"
              and not CONFIG.exists(), "FRESH_BACKUP_VERIFY_MUTATED_STATE")
        cmd("restore", str(preflight), fail="CONFIG_NOT_CONFIGURED")
        check(not CONFIG.exists(), "PRE_VAULT_RESTORE_CREATED_CONFIG")
        print("U2_FRESH_WINDOWS_PREFLIGHT_NO_VAULT=PASS", flush=True)
    # Fixture secrets never leave the disposable CI host.
    auth = generate()
    native = build(auth, "8.8.8.8")
    # A single native restore uses the same auth and settings in one operation.
    # Python only provides disposable fixture data and an independent oracle.
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"],
                                     prefix="internet-native-restore-") as temp:
        path = Path(temp) / "settings"
        backup(path, {"schema": "internet-settings-v2",
                      "desktop": "direct-auto", "wsl": "direct-auto",
                      "tun": {"schema": "internet-tun-v1", "managed_tun": True,
                              "selected_apps": True, "applications": ["codex.exe"]},
                      "contains_secrets": False, "note": "Fixture only"})
        args = ("restore", str(path), "--auth-stdin")
        invalid = {**auth, "schema": "invalid"}
        cmd(*args, "8.8.8.8", data=json.dumps(invalid).encode(),
            fail="AUTH_SCHEMA_INVALID")
        check(not CONFIG.exists() and not TUN.exists(), "INVALID_AUTH_CREATED_STATE")
        cmd(*args, "203.0.113.7", data=json.dumps(auth).encode(),
            fail="VM_IPV4_INVALID")
        check(not CONFIG.exists() and not TUN.exists(), "INVALID_ENDPOINT_CREATED_STATE")
        result = cmd(*args, "8.8.8.8", data=json.dumps(auth).encode())
        checked = cmd("restore", "verify", str(path), "8.8.8.8")
        check(checked["native_check"] == "PASS", "FRESH_RESTORE_READBACK_FAILED")
        cmd("restore", "verify", str(path), "1.1.1.1", fail="RESTORE_NATIVE_READBACK_MISMATCH")
        check(config() == native, "NATIVE_RENDERER_PARITY_FAILED")
        check(result["managed_tun_saved"] is True
              and result["managed_tun_restored"] is False
              and result["network_mutation"] == "NONE"
              and state()["applications"] == ["codex.exe"],
              "NATIVE_FRESH_RESTORE_STATE_MISMATCH")
        native_check()
        before = hashes()
        cmd(*args, "8.8.8.8", data=json.dumps(auth).encode(),
            fail="RESTORE_FRESH_STATE_ALREADY_PRESENT")
        check(before == hashes(), "REPEATED_FRESH_RESTORE_MUTATED_STATE")
    print("U2_NATIVE_AUTH_RENDERER_PARITY_AND_FRESH_RESTORE=PASS", flush=True)
    check(routes() == ("direct-auto", "direct-auto"), "DEFAULT_ROUTES_INVALID")
    cmd("route", "warp-vless")
    cmd("wsl", "route", "direct-hysteria2")
    cmd("selected-apps", "on")
    native_check()
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"],
                                     prefix="internet-restore-") as temp:
        root = Path(temp)
        good = root / "good"
        cmd("backup", "export", str(good))
        original = json.loads((good / "internet-settings.json").read_text())
        check(original["schema"] == "internet-settings-v2"
              and original["contains_secrets"] is False
              and original["desktop"] == "warp-vless"
              and original["wsl"] == "direct-hysteria2"
              and original["tun"]["applications"] == ["codex.exe"]
              and original["tun"]["selected_apps"] is True, "BACKUP_INCOMPLETE")
        print("U2_COMPLETE_SETTINGS_EXPORT=PASS", flush=True)
        checked = cmd("backup", "verify", str(good))
        check(checked["applications"] == 1
              and checked["contains_secrets"] is False
              and checked["exact_paths_to_review"] == 0,
              "BACKUP_VERIFY_INCORRECT")

        cmd("route", "direct-vless")
        cmd("wsl", "route", "warp-auto")
        cmd("selected-apps", "add", "firefox.exe")
        before = hashes()
        invalids = [
            ("bad-json", b"{not json", "BACKUP_JSON_INVALID"),
            ("bad-schema", {**original, "schema": "internet-selectors-v1"}, "BACKUP_SCHEMA_INVALID"),
            ("extra-field", {**original, "foreign": True}, "BACKUP_FIELDS_INVALID"),
            ("invalid-app-path", {**original, "tun": {**original["tun"],
               "applications": ["..\\sing-box.exe"]}}, "BACKUP_TUN_INVALID")
        ]
        for name, value, reason in invalids:
            path = root / name
            if isinstance(value, bytes):
                path.mkdir()
                (path / "internet-settings.json").write_bytes(value)
            else:
                backup(path, value)
            cmd("restore", str(path), fail=reason)
            cmd("backup", "verify", str(path), fail=reason)
            check(before == hashes(), "INVALID_BACKUP_MUTATED_STATE")
        too_large = root / "too-large"
        too_large.mkdir()
        (too_large / "internet-settings.json").write_bytes(b" " * 65537)
        cmd("backup", "verify", str(too_large), fail="BACKUP_TOO_LARGE")
        cmd("restore", str(too_large), fail="BACKUP_TOO_LARGE")
        check(before == hashes(), "OVERSIZED_BACKUP_MUTATED_STATE")
        print("U2_INVALID_BACKUPS_NOOP=PASS", flush=True)

        result = cmd("restore", str(good))
        check(result["managed_tun_restored"] is False
              and routes() == ("warp-vless", "direct-hysteria2")
              and state()["selected_apps"] is True
              and state()["applications"] == ["codex.exe"], "RESTORE_STATE_MISMATCH")
        native_check()
        print("U2_STOPPED_RESTORE=PASS", flush=True)
        before = hashes()
        cmd("restore", str(good))
        check(before == hashes(), "REPEAT_RESTORE_NOT_IDEMPOTENT")
        print("U2_REPEATED_RESTORE_NOOP=PASS", flush=True)

        on = copy.deepcopy(original)
        on["tun"]["managed_tun"] = True
        saved_on = root / "saved-on"
        backup(saved_on, on)
        result = cmd("restore", str(saved_on))
        check(result["managed_tun_saved"] is True
              and result["managed_tun_restored"] is False
              and state()["applications"] == ["codex.exe"],
              "RESTORE_ACTIVATED_TUN_OR_LOST_APPS")
        native_check()
        print("U2_TUN_RESTORED_INACTIVE=PASS", flush=True)
    print("U2_NO_PRODUCTION_NETWORK_OR_SECRETS=PASS", flush=True)

if __name__ == "__main__":
    try:
        main()
    except (AssertionError, OSError, ValueError, KeyError, TypeError,
            subprocess.TimeoutExpired) as e:
        print("U2_RESTORE_CI=FAILED " +
              (str(e) if isinstance(e, AssertionError) else type(e).__name__),
              flush=True)
        sys.exit(1)

