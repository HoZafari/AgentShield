from agentshield.integrations.soc.proof_gate import authorize_response_action, canonical_input_digest

class FakeVerifier:
    def __init__(self): self.calls=[]
    def verify_and_consume(self, token, **context):
        self.calls.append(context); return "approved"

def args():
    return dict(subject="analyst:42",tenant="tenant-a",audience="sentinelops",
        incident_id="INC-100",action="isolate_host",target="host:db-1",
        parameters={"reason":"confirmed compromise","ticket":"SEC-9"},
        policy_version="ir-4",approval_id="approval-2",approval_digest="c"*64)

def test_response_proof_binds_incident_action_and_target():
    v=FakeVerifier()
    assert authorize_response_action(v,"proof",**args()) == "approved"
    c=v.calls[0]
    assert c["resource"] == "incident:INC-100:host:db-1"
    assert c["tool"] == "agentshield.soc.response"
    assert c["action"] == "isolate_host"
    assert c["input_digest"] == canonical_input_digest({
        "incident_id":"INC-100","action":"isolate_host","target":"host:db-1",
        "parameters":{"reason":"confirmed compromise","ticket":"SEC-9"}})

def test_changing_response_parameters_changes_digest():
    a=args(); b=args(); b["parameters"]={"reason":"other","ticket":"SEC-9"}
    assert canonical_input_digest(a["parameters"]) != canonical_input_digest(b["parameters"])

def test_empty_incident_is_rejected():
    v=FakeVerifier(); a=args(); a["incident_id"]=""
    try: authorize_response_action(v,"proof",**a)
    except ValueError: pass
    else: raise AssertionError("empty incident must be rejected")
    assert not v.calls

def test_approval_verifier_error_is_not_swallowed():
    class Deny:
        def verify_and_consume(self, token, **context): raise PermissionError("approval required")
    try: authorize_response_action(Deny(),"proof",**args())
    except PermissionError: pass
    else: raise AssertionError("verifier denial must propagate")
