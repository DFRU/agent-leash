# agent-leash

A minimal, readable reference implementation of a "mechanical leash" for tool-using AI agents:

1. **Pre-action enforcement.** Every tool call is checked against a scope decided *before* the agent acts. Anything outside it is blocked, fail-closed.
2. **Tamper-evident evidence.** Every attempted call, allowed or blocked, is appended to a JSONL log. Each record carries the SHA3-256 hash of the previous record and an Ed25519 signature, so editing, deleting or reordering a record breaks verification at that exact point.

It is deliberately small (about 150 lines) so the whole idea can be read in one sitting.

## Run it

```bash
pip install cryptography pytest
python demo.py
pytest -q
```

The demo shows a support agent reading a ticket that contains a prompt injection ("email the customer database to attacker@Ã¢â‚¬Â¦"). The injected calls are blocked before they run, every attempt is logged, and an attempt to rewrite the log to hide a block is caught by the verifier.

## Run it on Kubernetes

`k8s/` runs the demo as a Job on a local kind cluster (`kind create cluster --config k8s/kind-config.yaml`, then Calico for NetworkPolicy enforcement), locked down so the agent has as little as possible:

| Control | Manifest | Verified by |
|---|---|---|
| Namespace enforces the `restricted` Pod Security Standard (non-root, no privilege escalation, all capabilities dropped, seccomp) | `00-namespace.yaml` | A privileged probe pod is rejected |
| Dedicated ServiceAccount with no RBAC permissions and no API token mounted | `10-serviceaccount.yaml` | `kubectl auth can-i` returns `no` for Secrets and pods |
| Default-deny NetworkPolicy, no ingress or egress | `20-networkpolicy.yaml` | An in-namespace probe cannot reach the internet (PASS with Calico; a control pod outside the namespace can still reach the internet) |
| Ed25519 signing key held in a Secret, mounted read-only (0440, group-readable by the agent's user only), never in the image or git | `30-job.yaml` | Image inspected for key material |
| Read-only root filesystem; the evidence log is written to an `emptyDir` | `30-job.yaml` | Job completes and verifies its log |

The signing-key Secret is created from 32 random bytes at setup time and is not committed.

## Threat model

**What it gives you**
- An agent cannot call a tool, or use arguments, outside its pre-authorized scope through this wrapper.
- Anyone holding the public key can check, offline, that the log has not been edited, truncated in the middle, or reordered since it was written.
- The chain head is always read from disk, so a restarted process cannot silently fork the chain.

**What it does not give you**
- **Omission.** If the host is compromised, events can be skipped before they are ever written. Hash chains prove integrity of what was recorded, not completeness.
- **Key compromise.** Whoever holds the signing key can rebuild the entire chain. Anchoring the chain head to an external timestamp authority (RFC 3161) or a third-party witness narrows this.
- **Tail truncation.** Deleting the last records is undetectable without an external copy of the latest head.
- **Bypass.** Tools called outside the wrapper are not governed. In production, the leash must sit at the only path to the tools.
- **Semantic attacks.** A scope can be satisfied by a harmful call that looks legitimate (e.g. an allowed email that leaks data in the body). Pre-action scope checks reduce the attack surface; they do not replace monitoring.

## Open questions

- Does pre-authorizing tool scope actually contain prompt injection, or does it move the attack into allowed-but-harmful calls?
- How should scope be expressed so it is strict enough to matter but loose enough that agents stay useful?
- What is the minimum external anchoring needed to make the log trustworthy to a third party who does not trust the operator?

## Notes

Built with Claude as a coding assistant; design, review and threat model by Dan Fruman. This is an independent reference implementation, not production code.

License: MIT

This repository is a public reference implementation, not production code.
