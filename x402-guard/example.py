"""Run: python3 example.py"""

import time

from guard import Policy, evaluate

policy = Policy(
    max_amount=1_000_000,  # 1 USDC in atomic units
    allowed_payees=frozenset({"0xabc0000000000000000000000000000000000001"}),
    allowed_networks=frozenset({"base"}),
    allowed_resource_hosts=frozenset({"api.example.com"}),
)

seen_nonces = set()
request = {
    "amount": "500000",
    "payTo": "0xAbC0000000000000000000000000000000000001",
    "nonce": "example-nonce-1",
    "network": "base",
    "resource": "https://api.example.com/report",
    "validBefore": int(time.time()) + 600,
}

print(evaluate(request, policy, seen_nonces))
print(evaluate(request, policy, seen_nonces))  # replay: same nonce again
