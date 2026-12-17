# Authenticated approvals

When a flow decision needs a human, two things have to be true: the right person
sees it, and the approval is tied to who they actually are. AgentShield's
approval broker does both. The request goes to a channel (Slack or Teams); the
approval is accepted only after the approver's OIDC token is verified against
your identity provider (Okta, Microsoft Entra ID, any OIDC issuer); and only then
is the FlowGuard action proof minted for that exact call.

## The flow

1. `FlowGuard.check` returns `require_approval` for a call.
2. `ApprovalBroker.request(decision, approval_id=...)` sends it to the channel
   and remembers it.
3. A human clicks Approve. Your handler calls
   `ApprovalBroker.approve(decision, approver_token=..., approval_id=...)` with
   the approver's OIDC token.
4. The broker verifies the token, checks the two rules below, and returns a
   proof. `FlowGuard.call(..., proof=..., approval_id=...)` runs the tool once.

## Two rules on top of verification

- **Authorization.** The identity in the token (an `email` claim by default, or a
  group claim you choose) must be in the configured set of approvers.
- **Separation of duty.** The approver must not be the agent's own identity, so a
  compromised agent holding a valid token cannot approve itself.

A proof is bound to the SHA-256 of the exact tool and arguments and is consumed
once, so an approval authorises one call and cannot be replayed or redirected.

## Identity

`agentshield.authn.OidcVerifier` wraps PyJWT. It checks the signature against the
provider's JWKS, the issuer, the audience and expiry, and accepts only asymmetric
algorithms (the provider signs with a private key AgentShield never holds). Keys
are supplied, not fetched, so there are no implicit network calls:

```python
from agentshield.authn import OidcConfig, OidcVerifier

verifier = OidcVerifier(
    OidcConfig(issuer="https://login.microsoftonline.com/<tenant>/v2.0",
               audience="api://agentshield"),
    jwks=entra_jwks)   # the JSON from the provider's jwks_uri
```

## Wiring a channel

```python
from agentshield.approvals import ApprovalBroker, WebhookNotifier

broker = ApprovalBroker(
    guard=guard,
    notifier=WebhookNotifier("https://hooks.slack.com/services/…", platform="slack"),
    verifier=verifier,
    authorized_approvers=frozenset({"secops@acme.example", "oncall@acme.example"}),
)
```

`RecordingNotifier` keeps requests in memory for tests and dry runs.
`slack_blocks` and `teams_card` render the message if you deliver it yourself.

## Limits

- The broker verifies the approver and mints the proof; delivering the Slack or
  Teams message and routing the button click back to `approve()` is the host's
  integration (an incoming webhook plus an interaction endpoint).
- Pending approvals are held in memory on the broker; a multi-process deployment
  needs a shared store, like the proof replay store.
- Approver authorization here is a static set and a claim check; mapping it to
  your IdP's groups or PIM roles is a deployment concern.
