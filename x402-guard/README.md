# x402-guard

A local pre-payment guard for x402 agents. It runs on the payer's own
machine, makes no network calls, and calls no vendor service. Before a
wallet signs a payment, the guard checks the request against a policy
the operator set in advance, and fails closed on anything missing or
malformed.

Python 3.9 or later, standard library only. MIT licensed, see the
repository LICENSE file.

## What it checks

- Amount ceiling, compared as integers in atomic units. Float amounts
  are rejected, so rounding cannot slip past the ceiling.
- Payee allowlist, case-insensitive for addresses. An empty allowlist
  blocks every payment.
- Network and asset allowlists, when configured. A configured check
  with a missing field blocks.
- Resource URL, when hosts are allowlisted: https only, no embedded
  credentials, host must match.
- Expiry (`validBefore`): must be in the future and, by default, no
  more than one hour out.
- Replay: a unique nonce is required, checked against a caller-owned
  set of seen nonces, and recorded only on ALLOW.
- Pin drift: record the payee, network, asset, and maximum a seller
  advertised at discovery time, and a later request that changes any
  of them is blocked.

Every failure is returned with a stable code, and all failures are
collected in one decision rather than stopping at the first.

## What it does not do

It does not verify payment signatures, settle payments, or screen a
counterparty against threat intelligence. It is a policy check in
front of a wallet, not a replacement for wallet approval. Hosted
counterparty screening is a separate RelayShield service at
https://relayshield.net and is not required to use this library.

## Use

Copy this folder into your project, then:

```python
import time
from guard import Policy, evaluate

policy = Policy(
    max_amount=1_000_000,  # 1 USDC in atomic units
    allowed_payees=frozenset({"0xabc0000000000000000000000000000000000001"}),
    allowed_networks=frozenset({"base"}),
    allowed_resource_hosts=frozenset({"api.example.com"}),
)

seen_nonces = set()  # persist this across restarts for replay protection
request = {
    "amount": "500000",
    "payTo": "0xAbC0000000000000000000000000000000000001",
    "nonce": "unique-per-payment",
    "network": "base",
    "resource": "https://api.example.com/report",
    "validBefore": int(time.time()) + 600,
}

decision = evaluate(request, policy, seen_nonces)
if not decision.allowed:
    raise SystemExit("payment blocked: " + "; ".join(decision.reasons))
# sign and send the payment here
```

A nonce is recorded on ALLOW. If an allowed payment is then not sent,
use a fresh nonce for the retry.

For a minimal ceiling, allowlist, and replay check, `check(request,
ceiling, allowlist, seen)` returns the string `ALLOW` or
`BLOCK <code>: <detail>`.

## Test

```bash
python3 -m unittest discover -s x402-guard -v
python3 x402-guard/example.py
```

Try RelayShield free, and star the repo if useful: https://github.com/relayshield/relayshield-firewall
