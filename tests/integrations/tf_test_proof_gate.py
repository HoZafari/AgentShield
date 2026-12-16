import hashlib
from agentshield.integrations.terraform.proof_gate import authorize_cloud_change, canonical_input_digest

class FakeVerifier:
    def __init__(self): self.calls=[]
    def verify_and_consume(self, token, **context):
        self.calls.append(context); return "grant"

def args():
    return dict(subject="pipeline:prod",tenant="tenant-a",audience="cloudsentinel",
        provider="aws",account_id="123456789012",region="eu-west-1",
        action="terraform.apply",resource_ids=["sg-123","iam-456"],
        plan_digest=hashlib.sha256(b"terraform-plan").hexdigest(),
        policy_version="cloud-12",approval_id="change-77",approval_digest="d"*64)

def test_cloud_proof_binds_account_region_resources_and_plan():
    v=FakeVerifier()
    assert authorize_cloud_change(v,"proof",**args()) == "grant"
    c=v.calls[0]
    assert c["resource"] == "cloud://aws/123456789012/eu-west-1"
    assert c["tool"] == "agentshield.terraform.apply"
    assert c["action"] == "terraform.apply"
    assert len(c["input_digest"]) == 64

def test_resource_substitution_changes_digest():
    a=args(); b=args(); b["resource_ids"]=["sg-999","iam-456"]
    assert canonical_input_digest(a) != canonical_input_digest(b)

def test_invalid_plan_digest_fails_closed():
    v=FakeVerifier(); a=args(); a["plan_digest"]="not-a-digest"
    try: authorize_cloud_change(v,"proof",**a)
    except ValueError: pass
    else: raise AssertionError("invalid plan digest must be rejected")
    assert not v.calls

def test_empty_resource_list_fails_closed():
    v=FakeVerifier(); a=args(); a["resource_ids"]=[]
    try: authorize_cloud_change(v,"proof",**a)
    except ValueError: pass
    else: raise AssertionError("empty resource list must be rejected")
    assert not v.calls
