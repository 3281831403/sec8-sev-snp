"""AMD SEV-SNP attestation reports: field widths, guest policy, measurement
matching and the signature stage machine.

Verification walks ``received -> parsed -> measured -> signed -> trusted``;
every stage returns a new session and a rejected stage keeps the old one.
"""

from __future__ import annotations

import copy
import hashlib
import hmac

STAGES = ("received", "parsed", "measured", "signed", "trusted")
VERSIONS = (2, 3)
MAX_VMPL = 3
ABI_MAJOR = 1
MAX_ABI_MINOR = 55
MEASUREMENT_BYTES = 48
REPORT_DATA_BYTES = 64
BUILD_ID_BYTES = 32
SIGNATURE_BYTES = 32

_HEX = set("0123456789abcdef")
_REPORT_KEYS = {
    "version",
    "vmpl",
    "policy",
    "measurement",
    "report_data",
    "build_id",
    "signature",
}
_POLICY_KEYS = {"abi_major", "abi_minor", "smt", "migration", "debug", "single_socket"}
_EXPECTED_KEYS = {"measurement", "report_data", "policy"}
_EXPECTED_POLICY_KEYS = {"min_abi_minor", "allow_debug", "allow_migration", "require_smt"}


def _is_int(value):
    """Return True only for a real integer (booleans do not count)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _hex_field(value, what, size):
    """Validate a fixed-width lowercase hex string."""
    if not isinstance(value, str):
        raise ValueError("%s must be %d bytes of lowercase hex" % (what, size))
    if len(value) != size * 2:
        raise ValueError("%s must be exactly %d bytes" % (what, size))
    if any(char not in _HEX for char in value):
        raise ValueError("%s must be lowercase hex" % what)
    return value


def _flag(policy, name):
    value = policy.get(name, False)
    if not isinstance(value, bool):
        raise ValueError("%s must be a boolean" % name)
    return value


def _expect_flag(expected, name):
    value = expected.get(name, False)
    if not isinstance(value, bool):
        raise ValueError("%s must be a boolean" % name)
    return value


def parse_policy(raw):
    """Validate a guest policy mapping."""
    if not isinstance(raw, dict):
        raise ValueError("policy must be a mapping")
    if set(raw) - _POLICY_KEYS:
        raise ValueError("policy has unknown fields")
    major = raw.get("abi_major", ABI_MAJOR)
    minor = raw.get("abi_minor", MAX_ABI_MINOR)
    if not _is_int(major) or major != ABI_MAJOR:
        raise ValueError("unsupported policy ABI major")
    if not _is_int(minor) or not 0 <= minor <= MAX_ABI_MINOR:
        raise ValueError("policy ABI minor is out of range")
    return {
        "abi_major": major,
        "abi_minor": minor,
        "smt": _flag(raw, "smt"),
        "migration": _flag(raw, "migration"),
        "debug": _flag(raw, "debug"),
        "single_socket": _flag(raw, "single_socket"),
    }


def parse_report(raw):
    """Validate one attestation report and normalize it."""
    if not isinstance(raw, dict):
        raise ValueError("report must be a mapping")
    if set(raw) - _REPORT_KEYS or not {"version", "vmpl", "measurement", "report_data"} <= set(raw):
        raise ValueError("report fields are incomplete or unknown")
    version = raw.get("version")
    if not _is_int(version) or version not in VERSIONS:
        raise ValueError("unsupported report version")
    vmpl = raw.get("vmpl")
    if not _is_int(vmpl) or not 0 <= vmpl <= MAX_VMPL:
        raise ValueError("VMPL is out of range")
    return {
        "version": version,
        "vmpl": vmpl,
        "policy": parse_policy(raw.get("policy", {})),
        "measurement": _hex_field(raw.get("measurement"), "measurement", MEASUREMENT_BYTES),
        "report_data": _hex_field(raw.get("report_data"), "report data", REPORT_DATA_BYTES),
        "build_id": _hex_field(raw.get("build_id", "00" * BUILD_ID_BYTES), "build id", BUILD_ID_BYTES),
        "signature": _hex_field(raw.get("signature"), "signature", SIGNATURE_BYTES),
    }


def check_policy(report, expected):
    """Check a parsed report against the expected guest policy."""
    if not isinstance(expected, dict) or set(expected) - _EXPECTED_POLICY_KEYS:
        raise ValueError("expected policy has unknown fields")
    policy = report["policy"]
    minimum = expected.get("min_abi_minor", 0)
    if not _is_int(minimum) or not 0 <= minimum <= MAX_ABI_MINOR:
        raise ValueError("minimum ABI minor is out of range")
    if policy["abi_minor"] < minimum:
        raise ValueError("policy ABI minor is older than expected")
    allow_debug = _expect_flag(expected, "allow_debug")
    allow_migration = _expect_flag(expected, "allow_migration")
    require_smt = _expect_flag(expected, "require_smt")
    if policy["debug"] and not allow_debug:
        raise ValueError("debug guests are not accepted")
    if policy["migration"] and not allow_migration:
        raise ValueError("migrating guests are not accepted")
    if require_smt and not policy["smt"]:
        raise ValueError("SMT is required")
    return True


def report_digest(report):
    """Return the canonical sha256 digest of the signed report fields."""
    policy = report["policy"]
    parts = [
        str(report["version"]),
        str(report["vmpl"]),
        "%d.%d" % (policy["abi_major"], policy["abi_minor"]),
        "1" if policy["smt"] else "0",
        "1" if policy["migration"] else "0",
        "1" if policy["debug"] else "0",
        "1" if policy["single_socket"] else "0",
        report["measurement"],
        report["report_data"],
        report["build_id"],
    ]
    return hashlib.sha256("|".join(parts).encode("ascii")).hexdigest()


def sign_report(key, report):
    """Return a copy of the report with a fresh HMAC-SHA256 signature."""
    if not isinstance(key, str) or not key:
        raise ValueError("signing key must be a non-empty string")
    if not isinstance(report, dict):
        raise ValueError("report must be a mapping")
    state = copy.deepcopy(report)
    state.pop("signature", None)
    parsed = parse_report(dict(state, signature="00" * SIGNATURE_BYTES))
    parsed["signature"] = hmac.new(
        key.encode("utf-8"), report_digest(parsed).encode("ascii"), hashlib.sha256
    ).hexdigest()
    return parsed


def verify_signature(report, key):
    """Verify the HMAC signature of a parsed report."""
    if not isinstance(key, str) or not key:
        raise ValueError("signing key must be a non-empty string")
    if not isinstance(report, dict):
        raise ValueError("report must be a mapping")
    parsed = parse_report(report)
    expected = hmac.new(
        key.encode("utf-8"), report_digest(parsed).encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(parsed["signature"], expected):
        raise ValueError("report signature does not match")
    return True


def open_verify(raw, expected, key):
    """Open a verification session in the received stage."""
    if not isinstance(raw, dict):
        raise ValueError("report must be a mapping")
    if not isinstance(expected, dict) or set(expected) - _EXPECTED_KEYS:
        raise ValueError("expectations have unknown fields")
    if not isinstance(key, str) or not key:
        raise ValueError("signing key must be a non-empty string")
    return {
        "stage": "received",
        "raw": copy.deepcopy(raw),
        "expected": copy.deepcopy(expected),
        "key": key,
        "report": None,
        "measured": False,
        "signed": False,
        "trusted": False,
    }


def advance_verify(session, stage, payload=None):
    """Move a verification session exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live verification")
    if payload is not None:
        raise ValueError("verification stages take no payload")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("verification stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "parsed":
        state["report"] = parse_report(state["raw"])
    elif stage == "measured":
        report = state.get("report")
        if not isinstance(report, dict):
            raise ValueError("the report must be parsed first")
        expected = state["expected"]
        check_policy(report, expected.get("policy", {}))
        if "report_data" in expected and _hex_field(
            expected["report_data"], "expected report data", REPORT_DATA_BYTES
        ) != report["report_data"]:
            raise ValueError("report data does not match")
        if "measurement" in expected and _hex_field(
            expected["measurement"], "expected measurement", MEASUREMENT_BYTES
        ) != report["measurement"]:
            raise ValueError("measurement does not match")
        state["measured"] = True
    elif stage == "signed":
        report = state.get("report")
        if not isinstance(report, dict):
            raise ValueError("the report must be parsed first")
        verify_signature(report, state["key"])
        state["signed"] = True
    else:
        if not (state["measured"] and state["signed"]):
            raise ValueError("the report must be measured and signed first")
        state["trusted"] = True
    state["stage"] = stage
    return state


def verify_report(raw, expected, key):
    """Run the whole attestation pipeline in one call."""
    session = open_verify(raw, expected, key)
    session = advance_verify(session, "parsed")
    session = advance_verify(session, "measured")
    session = advance_verify(session, "signed")
    session = advance_verify(session, "trusted")
    report = session["report"]
    return {
        "trusted": True,
        "version": report["version"],
        "vmpl": report["vmpl"],
        "measurement": report["measurement"],
        "abi_minor": report["policy"]["abi_minor"],
        "digest": report_digest(report),
    }
