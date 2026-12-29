"""Local pre-payment guard for x402 agents.

Runs entirely on the payer's machine. No network calls, no vendor service,
no dependencies beyond the Python 3.9+ standard library.

The guard answers one question before a wallet signs: does this payment
request match the policy the operator set in advance? It fails closed:
a missing or malformed field blocks the payment instead of passing it.

It does not verify signatures, settle payments, or screen a counterparty
against threat intelligence. It is a policy check, not a wallet and not
a fraud score.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Mapping, MutableSet, Optional
from urllib.parse import urlparse

__all__ = ["Policy", "Decision", "evaluate", "check"]


@dataclass(frozen=True)
class Policy:
    """Operator-set limits a payment request must satisfy.

    max_amount is in atomic units (for example 1000000 for 1 USDC at
    6 decimals), matching how x402 quotes amounts. Amounts are compared
    as integers, never floats, so there is no rounding path around the
    ceiling.

    An empty allowed_payees set blocks every payment. The other allowlists
    are opt-in: when a set is non-empty the request must carry that field
    and match it; when it is empty that field is not checked.

    pin records what a seller advertised at discovery time, with any of
    the keys "payee", "network", "asset", and "max_amount". A later
    payment request that drifts from the pin is blocked.
    """

    max_amount: int
    allowed_payees: frozenset
    allowed_networks: frozenset = frozenset()
    allowed_assets: frozenset = frozenset()
    allowed_resource_hosts: frozenset = frozenset()
    max_validity_seconds: Optional[int] = 3600
    require_nonce: bool = True
    require_expiry: bool = False
    pin: Optional[Mapping] = None


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reasons: tuple = field(default_factory=tuple)

    def __str__(self) -> str:
        if self.allowed:
            return "ALLOW"
        return "BLOCK " + "; ".join(self.reasons)


def _first(request: Mapping, names) -> object:
    for name in names:
        if name in request and request[name] is not None:
            return request[name]
    return None


def _parse_atomic(value: object) -> Optional[int]:
    """Parse an atomic-unit integer from an int or a digit string.

    Floats and booleans are rejected: a float amount has already lost
    exactness, and True is not an amount.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _norm(value: object) -> Optional[str]:
    if isinstance(value, str) and value.strip():
        return value.strip().lower()
    return None


def evaluate(
    request: Mapping,
    policy: Policy,
    seen_nonces: Optional[MutableSet] = None,
    now: Optional[int] = None,
) -> Decision:
    """Check a payment request against policy.

    request keys (x402 names and plain names both accepted):
      amount / maxAmountRequired / value   atomic units, int or digit string
      payee / payTo                        recipient address or identifier
      nonce                                unique per payment
      network, asset                       optional, checked if allowlisted
      resource / resource_url / url        optional, checked if allowlisted
      expires_at / validBefore / expiry    unix seconds

    seen_nonces is the caller's replay store. A nonce is recorded only
    when the decision is ALLOW, so a blocked attempt does not burn it.
    If the payment is allowed but then not sent, use a fresh nonce for
    the retry. Persist the set across restarts if replay protection must
    survive them.

    All failures are collected and returned together, each prefixed with
    a stable code, so a caller can log or branch on the code.
    """
    if not isinstance(request, Mapping):
        return Decision(False, ("malformed_request: request is not a mapping",))
    if now is None:
        now = int(time.time())

    reasons = []

    amount = _parse_atomic(_first(request, ("amount", "maxAmountRequired", "value")))
    if amount is None:
        reasons.append("malformed_amount: amount must be an integer in atomic units")
    elif amount <= 0:
        reasons.append("malformed_amount: amount must be positive")
    elif amount > policy.max_amount:
        reasons.append(
            "amount_above_ceiling: %d exceeds ceiling %d" % (amount, policy.max_amount)
        )

    payee = _norm(_first(request, ("payee", "payTo")))
    if payee is None:
        reasons.append("missing_payee: no payee or payTo in request")
    elif payee not in {str(p).strip().lower() for p in policy.allowed_payees}:
        reasons.append("payee_not_allowed: %s is not on the allowlist" % payee)

    network = _norm(request.get("network"))
    if policy.allowed_networks:
        if network is None:
            reasons.append("missing_network: policy requires a network")
        elif network not in {str(n).strip().lower() for n in policy.allowed_networks}:
            reasons.append("network_not_allowed: %s" % network)

    asset = _norm(request.get("asset"))
    if policy.allowed_assets:
        if asset is None:
            reasons.append("missing_asset: policy requires an asset")
        elif asset not in {str(a).strip().lower() for a in policy.allowed_assets}:
            reasons.append("asset_not_allowed: %s" % asset)

    resource = _first(request, ("resource", "resource_url", "url"))
    if policy.allowed_resource_hosts and resource is None:
        reasons.append("missing_resource: policy requires a resource URL")
    if resource is not None:
        parsed = urlparse(resource) if isinstance(resource, str) else None
        if parsed is None or parsed.scheme != "https" or not parsed.hostname:
            reasons.append("malformed_resource: resource must be an https URL")
        elif parsed.username or parsed.password:
            reasons.append("malformed_resource: resource URL must not embed credentials")
        elif policy.allowed_resource_hosts and parsed.hostname.lower() not in {
            str(h).strip().lower() for h in policy.allowed_resource_hosts
        }:
            reasons.append("resource_host_not_allowed: %s" % parsed.hostname.lower())

    expiry_raw = _first(request, ("expires_at", "validBefore", "expiry"))
    if expiry_raw is None:
        if policy.require_expiry:
            reasons.append("missing_expiry: policy requires an expiry")
    else:
        expiry = _parse_atomic(expiry_raw)
        if expiry is None:
            reasons.append("malformed_expiry: expiry must be unix seconds")
        elif expiry <= now:
            reasons.append("expired: expiry %d is not after now %d" % (expiry, now))
        elif (
            policy.max_validity_seconds is not None
            and expiry - now > policy.max_validity_seconds
        ):
            reasons.append(
                "expiry_too_far: valid for %d seconds, policy allows %d"
                % (expiry - now, policy.max_validity_seconds)
            )

    if policy.pin:
        pin = policy.pin
        pinned_payee = _norm(pin.get("payee", pin.get("payTo")))
        if pinned_payee is not None and payee is not None and payee != pinned_payee:
            reasons.append("pin_drift_payee: payee changed since discovery")
        pinned_network = _norm(pin.get("network"))
        if pinned_network is not None and network != pinned_network:
            reasons.append("pin_drift_network: network changed since discovery")
        pinned_asset = _norm(pin.get("asset"))
        if pinned_asset is not None and asset != pinned_asset:
            reasons.append("pin_drift_asset: asset changed since discovery")
        pinned_max = _parse_atomic(pin.get("max_amount"))
        if pinned_max is not None and amount is not None and amount > pinned_max:
            reasons.append(
                "pin_drift_amount: %d exceeds advertised maximum %d"
                % (amount, pinned_max)
            )

    nonce = request.get("nonce")
    if policy.require_nonce:
        if not isinstance(nonce, str) or not nonce.strip():
            reasons.append("missing_nonce: a unique nonce is required")
        elif seen_nonces is None:
            reasons.append("missing_nonce_store: pass a seen_nonces set for replay checks")
        elif nonce in seen_nonces:
            reasons.append("replay_nonce: nonce has already been used")

    if reasons:
        return Decision(False, tuple(reasons))

    if policy.require_nonce and seen_nonces is not None:
        seen_nonces.add(nonce)
    return Decision(True, ())


def check(request: Mapping, ceiling: int, allowlist, seen: MutableSet) -> str:
    """Small convenience wrapper: amount ceiling, payee allowlist, replay.

    Returns "ALLOW" or "BLOCK <code>: <detail>". Use evaluate() with a
    Policy for network, asset, resource-host, expiry, and pin checks.
    """
    policy = Policy(max_amount=ceiling, allowed_payees=frozenset(allowlist))
    return str(evaluate(request, policy, seen))
