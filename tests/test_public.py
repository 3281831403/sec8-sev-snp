"""Public contract tests for SEV-SNP attestation verification."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from sevsnp import (
    advance_verify,
    check_policy,
    open_verify,
    parse_policy,
    parse_report,
    report_digest,
    sign_report,
    verify_report,
    verify_signature,
)

KEY = "snp-test-key"
EMPTY_POLICY = {
    "abi_major": 1,
    "abi_minor": 50,
    "smt": True,
    "migration": False,
    "debug": False,
    "single_socket": False,
}


def make_raw(**overrides):
    base = {
        "version": 3,
        "vmpl": 0,
        "policy": dict(EMPTY_POLICY),
        "measurement": "ab" * 48,
        "report_data": "cd" * 64,
        "build_id": "ef" * 32,
    }
    base.update(overrides)
    return base


def digest_of(report):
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


def signed(**overrides):
    body = make_raw(**overrides)
    signature = hmac.new(KEY.encode("utf-8"), digest_of(body).encode("ascii"), hashlib.sha256).hexdigest()
    return dict(body, signature=signature)


def test_report_fields_and_widths() -> None:
    raw = signed()
    parsed = parse_report(raw)
    assert parsed["measurement"] == raw["measurement"]
    assert parsed["vmpl"] == 0
    assert parsed["signature"] == raw["signature"]
    with pytest.raises(ValueError):
        parse_report(dict(raw, measurement="ab" * 47))
    with pytest.raises(ValueError):
        parse_report(dict(raw, measurement="ab" * 49))
    with pytest.raises(ValueError):
        parse_report(dict(raw, report_data="CD" * 64))
    with pytest.raises(ValueError):
        parse_report(dict(raw, vmpl=4))
    with pytest.raises(ValueError):
        parse_report(dict(raw, version=1))
    with pytest.raises(ValueError):
        parse_report(dict(raw, extra=1))


def test_policy_parsing_and_defaults() -> None:
    assert parse_policy({"abi_minor": 55})["abi_minor"] == 55
    assert parse_policy({})["smt"] is False
    with pytest.raises(ValueError):
        parse_policy({"abi_major": 2})
    with pytest.raises(ValueError):
        parse_policy({"abi_minor": 56})
    with pytest.raises(ValueError):
        parse_policy({"abi_minor": True})
    with pytest.raises(ValueError):
        parse_policy({"smt": 1})
    with pytest.raises(ValueError):
        parse_policy({"debug": "no"})


def test_policy_checks_cover_debug_and_migration() -> None:
    plain = parse_report(signed())
    assert check_policy(plain, {}) is True
    debug = parse_report(signed(policy=dict(EMPTY_POLICY, debug=True)))
    with pytest.raises(ValueError):
        check_policy(debug, {})
    assert check_policy(debug, {"allow_debug": True}) is True
    migrating = parse_report(signed(policy=dict(EMPTY_POLICY, migration=True)))
    with pytest.raises(ValueError):
        check_policy(migrating, {})
    assert check_policy(migrating, {"allow_migration": True}) is True
    with pytest.raises(ValueError):
        check_policy(plain, {"min_abi_minor": 51})
    no_smt = parse_report(signed(policy=dict(EMPTY_POLICY, smt=False)))
    with pytest.raises(ValueError):
        check_policy(no_smt, {"require_smt": True})


def test_digest_and_signature_agree() -> None:
    raw = signed()
    parsed = parse_report(raw)
    assert sign_report(KEY, make_raw()) == raw
    assert report_digest(parsed) == digest_of(parsed)
    assert verify_signature(parsed, KEY) is True
    with pytest.raises(ValueError):
        verify_signature(parsed, "another-key")
    tampered = dict(parsed, report_data="00" * 64)
    with pytest.raises(ValueError):
        verify_signature(tampered, KEY)
    upper = dict(parsed, signature=parsed["signature"].upper())
    with pytest.raises(ValueError):
        verify_signature(upper, KEY)


def test_verification_pipeline_is_staged_and_atomic() -> None:
    raw = signed()
    expected = {
        "measurement": raw["measurement"],
        "report_data": raw["report_data"],
        "policy": {"min_abi_minor": 50, "require_smt": True},
    }
    session = open_verify(raw, expected, KEY)
    with pytest.raises(ValueError):
        advance_verify(session, "measured")
    with pytest.raises(ValueError):
        advance_verify(session, "trusted")
    parsed = advance_verify(session, "parsed")
    with pytest.raises(ValueError):
        advance_verify(parsed, "signed")
    with pytest.raises(ValueError):
        advance_verify(parsed, "parsed")
    measured = advance_verify(parsed, "measured")
    signed_state = advance_verify(measured, "signed")
    trusted = advance_verify(signed_state, "trusted")
    assert trusted["trusted"] is True
    assert session["stage"] == "received"
    assert session["report"] is None
    result = verify_report(raw, expected, KEY)
    assert result["trusted"] is True
    assert result["digest"] == digest_of(parsed["report"])
    with pytest.raises(ValueError):
        verify_report(raw, dict(expected, measurement="ff" * 48), KEY)