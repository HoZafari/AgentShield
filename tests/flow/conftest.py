import secrets

import pytest

from agentshield.flow import FlowGuard, FlowPolicy
from agentshield.proof import ProofIssuer, SQLiteReplayStore

POLICY = """
tenant = "acme"
version = "7"

[egress]
internal_domains = ["acme.example"]

[tools."crm.get_customer"]
output = { confidentiality = "confidential", integrity = "trusted" }

[tools."hr.get_salary"]
output = { confidentiality = "restricted", integrity = "trusted" }

[tools."web.fetch"]
output = { confidentiality = "public", integrity = "untrusted" }

[tools."inbox.read"]
output = { confidentiality = "internal", integrity = "untrusted" }

[tools."partner.search"]
output = { confidentiality = "internal", integrity = "trusted", tenant = "globex" }

[tools."email.send"]
sink = { kind = "egress", recipient_args = ["to"], impact = "high", max_external = "public", max_internal = "confidential" }

[tools."http.get"]
output = { confidentiality = "public", integrity = "untrusted" }
sink = { kind = "egress", recipient_args = ["url"], impact = "low", max_external = "public", max_internal = "internal" }

[tools."report.export"]
sink = { kind = "egress", recipient_args = ["to"], impact = "high", max_external = "public", approval_can_declassify = true }

[tools."files.delete"]
sink = { kind = "mutation", impact = "high" }

[tools."calendar.create"]
sink = { kind = "mutation", impact = "low" }
"""


@pytest.fixture
def policy():
    return FlowPolicy.from_toml(POLICY)


@pytest.fixture
def issuer(tmp_path):
    return ProofIssuer(issuer="approvals", key_id="k1", keys={"k1": secrets.token_bytes(32)},
                       replay_store=SQLiteReplayStore(tmp_path / "nonces.db"))


@pytest.fixture
def guard(policy, issuer):
    return FlowGuard(policy, subject="spiffe://acme.example/agent/support", issuer=issuer)
