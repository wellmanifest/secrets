#!/usr/bin/env python3
"""Conformance checks for browser-vault-profile (SEC-002) and embedded-nvs-profile (SEC-003)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CRED_REF_RE = re.compile(r"^secret://[a-z0-9._/-]+$")


def validate_browser_vault_profile(doc: dict[str, Any]) -> None:
    if doc.get("schema") != "wellmanifest.secrets/browser-vault-profile/v1":
        raise ValueError("Invalid browser vault profile schema")
    if doc.get("cipher") != "AES-256-GCM":
        raise ValueError("Browser vault cipher must be AES-256-GCM")
    kdf = doc.get("kdf") or {}
    if kdf.get("algorithm") not in ("PBKDF2-SHA256", "scrypt"):
        raise ValueError("Unsupported KDF algorithm")
    if not isinstance(kdf.get("iterations"), int) or kdf["iterations"] < 600000:
        raise ValueError("PBKDF2 iterations must be >= 600000")
    if not isinstance(kdf.get("salt_bytes"), int) or kdf["salt_bytes"] < 16:
        raise ValueError("salt_bytes must be >= 16")
    if kdf.get("iv_bytes") != 12:
        raise ValueError("iv_bytes must be 12")
    if not isinstance(doc.get("aad"), str) or len(doc["aad"]) < 8:
        raise ValueError("aad must be declared (>= 8 chars)")
    if doc.get("concurrency_control") not in ("web-locks-cas", "broadcast-epoch-cas"):
        raise ValueError("Unsupported concurrency_control")
    if doc.get("no_plaintext_storage") is not True:
        raise ValueError("no_plaintext_storage must be true")


def validate_embedded_nvs_profile(doc: dict[str, Any]) -> None:
    if doc.get("schema") != "wellmanifest.secrets/embedded-nvs-profile/v1":
        raise ValueError("Invalid embedded NVS profile schema")
    if doc.get("ble_bond_export_allowed") is not False:
        raise ValueError("ble_bond_export_allowed must be false by default")
    if doc.get("factory_reset_wipes_nvs") is not True:
        raise ValueError("factory_reset_wipes_nvs must be true")
    nvs = doc.get("nvs_encryption") or {}
    if nvs.get("protected_nvs_gap_guard") is not True:
        raise ValueError("protected_nvs_gap_guard must be true")
    if nvs.get("evidence_state") not in ("hardware-verified", "simulated-only", "unverified"):
        raise ValueError("Invalid nvs_encryption.evidence_state")
    rot = doc.get("key_rotation") or {}
    if rot.get("supported") is not True or rot.get("re_pair_required_on_board_swap") is not True:
        raise ValueError("key_rotation must require re-pairing on board swap")
    for ref in doc.get("credential_refs") or []:
        if not CRED_REF_RE.match(str(ref)):
            raise ValueError(f"Invalid credential_ref: {ref!r}")


def expect_fail(fn, substr: str) -> None:
    try:
        fn()
    except ValueError as exc:
        assert substr in str(exc), f"Expected {substr!r} in {exc!r}"
        return
    raise AssertionError(f"Expected ValueError containing {substr!r}")


def main() -> None:
    for name in ("browser-vault-profile.schema.json", "embedded-nvs-profile.schema.json"):
        schema = json.loads((ROOT / "schemas" / name).read_text(encoding="utf-8"))
        assert "$schema" in schema and "properties" in schema

    valid_browser = {
        "schema": "wellmanifest.secrets/browser-vault-profile/v1",
        "version": 1,
        "cipher": "AES-256-GCM",
        "kdf": {"algorithm": "PBKDF2-SHA256", "iterations": 600000, "salt_bytes": 16, "iv_bytes": 12},
        "aad": "onmykey.profile.v1|PBKDF2-SHA256|600000|AES-256-GCM",
        "concurrency_control": "web-locks-cas",
        "lock_timeout_seconds": 300,
        "no_plaintext_storage": True,
    }
    validate_browser_vault_profile(valid_browser)
    expect_fail(lambda: validate_browser_vault_profile({**valid_browser, "kdf": {**valid_browser["kdf"], "iterations": 10000}}), "600000")
    expect_fail(lambda: validate_browser_vault_profile({**valid_browser, "no_plaintext_storage": False}), "no_plaintext_storage")

    valid_embedded = {
        "schema": "wellmanifest.secrets/embedded-nvs-profile/v1",
        "version": 1,
        "target_board": "esp32-s3-zero",
        "key_ownership": "device-efuse-unique",
        "nvs_encryption": {"enabled": True, "evidence_state": "simulated-only", "protected_nvs_gap_guard": True},
        "ble_bond_export_allowed": False,
        "factory_reset_wipes_nvs": True,
        "hardware_recovery": "physical-button-ap",
        "key_rotation": {"supported": True, "re_pair_required_on_board_swap": True},
        "credential_refs": ["secret://onmykey/wifi/slot-0"],
    }
    validate_embedded_nvs_profile(valid_embedded)
    expect_fail(lambda: validate_embedded_nvs_profile({**valid_embedded, "ble_bond_export_allowed": True}), "ble_bond_export_allowed")
    expect_fail(lambda: validate_embedded_nvs_profile({**valid_embedded, "factory_reset_wipes_nvs": False}), "factory_reset_wipes_nvs")
    expect_fail(lambda: validate_embedded_nvs_profile({**valid_embedded, "credential_refs": ["plaintext-pass"]}), "Invalid credential_ref")

    print("PASS wellmanifest/secrets SEC-002 (browser vault) & SEC-003 (embedded NVS) conformance verified")


if __name__ == "__main__":
    main()
