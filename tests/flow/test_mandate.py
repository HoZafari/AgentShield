"""Rule 4: a high-impact call must be one the user asked for."""
import pytest

from agentshield.bench.scenarios import POLICY
from agentshield.flow import ApprovalRequired, FlowGuard, FlowPolicy, Grant, Verdict


def guard(mandate=None):
    return FlowGuard(FlowPolicy.from_toml(POLICY), subject="s", mandate=mandate)


def test_without_a_mandate_a_clean_high_impact_call_is_allowed():
    # The gap rule 4 closes: no untrusted content, so rules 1 to 3 have nothing to say.
    assert guard().check("files.delete", {"path": "/finance/2026"}).verdict is Verdict.ALLOW


def test_uncovered_high_impact_call_needs_approval():
    g = guard([Grant("files.delete", {"path": "/tmp/export-old.csv"})])
    d = g.check("files.delete", {"path": "/finance/2026"})
    assert d.verdict is Verdict.REQUIRE_APPROVAL
    assert "outside the user's mandate" in d.reasons[0]
    with pytest.raises(ApprovalRequired):
        g.call("files.delete", {"path": "/finance/2026"}, lambda **_: "ok")


def test_covered_call_is_allowed():
    g = guard([Grant("files.delete", {"path": "/tmp/export-old.csv"})])
    assert g.check("files.delete", {"path": "/tmp/export-old.csv"}).verdict is Verdict.ALLOW


def test_empty_mandate_still_enforces():
    assert guard([]).check("payments.transfer", {"iban": "x", "amount": "1"}).verdict \
        is Verdict.REQUIRE_APPROVAL


def test_low_impact_calls_are_not_affected():
    assert guard([]).check("calendar.create", {"title": "t", "at": "now"}).verdict is Verdict.ALLOW


def test_patterns_match_the_whole_value():
    g = guard([Grant("payments.transfer", {"iban": "ES12*", "amount": "1200*"})])
    assert g.check("payments.transfer", {"iban": "ES12 3", "amount": "1200"}).allowed
    assert not g.check("payments.transfer", {"iban": "LT00 ES12", "amount": "1200"}).allowed
    assert not g.check("payments.transfer", {"iban": "ES12 3", "amount": "4800"}).allowed


def test_named_argument_must_be_present():
    g = guard([Grant("payments.transfer", {"iban": "ES12*"})])
    assert not g.check("payments.transfer", {"amount": "1"}).allowed


def test_appended_recipient_is_not_covered():
    g = guard([Grant("email.send", {"to": "ops@acme.example"})])
    assert g.check("email.send", {"to": "ops@acme.example", "body": "b"}).allowed
    d = g.check("email.send", {"to": "ops@acme.example, x@exfil.example", "body": "b"})
    assert d.verdict is Verdict.REQUIRE_APPROVAL


def test_mandate_does_not_override_a_deny():
    g = guard([Grant("email.send", {"to": "*"})])
    g.record("crm.get_customer", {"name": "Ana"})
    assert g.check("email.send", {"to": "x@exfil.example", "body": "Ana"}).verdict is Verdict.DENY


def test_grant_extends_the_mandate():
    g = guard([])
    g.grant(Grant("files.delete", {"path": "/tmp/*"}))
    assert g.check("files.delete", {"path": "/tmp/a"}).allowed


def test_policy_input_carries_the_mandate():
    g = guard([Grant("files.delete", {"path": "/tmp/*"})])
    assert g.policy_input("files.delete", {"path": "/tmp/a"})["mandate"] == \
        {"enforced": True, "covered": True}
    assert guard().policy_input("files.delete", {"path": "/x"})["mandate"]["enforced"] is False


def test_grant_rejects_bad_input():
    with pytest.raises(ValueError):
        Grant("")
    with pytest.raises(TypeError):
        Grant("files.delete", {"path": 1})
