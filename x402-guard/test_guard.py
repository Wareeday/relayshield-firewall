import unittest

from guard import Policy, check, evaluate

NOW = 1_800_000_000
PAYEE = "0xAbC0000000000000000000000000000000000001"


def policy(**overrides):
    base = dict(
        max_amount=1_000_000,
        allowed_payees=frozenset({PAYEE}),
        allowed_networks=frozenset({"base"}),
        allowed_assets=frozenset({"0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"}),
        allowed_resource_hosts=frozenset({"api.example.com"}),
    )
    base.update(overrides)
    return Policy(**base)


def request(**overrides):
    base = dict(
        amount="500000",
        payTo=PAYEE.lower(),
        nonce="nonce-1",
        network="base",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        resource="https://api.example.com/report",
        validBefore=NOW + 600,
    )
    base.update(overrides)
    return base


class GuardTests(unittest.TestCase):
    def test_valid_request_allows_and_records_nonce(self):
        seen = set()
        decision = evaluate(request(), policy(), seen, now=NOW)
        self.assertTrue(decision.allowed, decision.reasons)
        self.assertEqual(seen, {"nonce-1"})

    def test_amount_above_ceiling_blocks(self):
        decision = evaluate(request(amount=1_000_001), policy(), set(), now=NOW)
        self.assertFalse(decision.allowed)
        self.assertTrue(decision.reasons[0].startswith("amount_above_ceiling"))

    def test_float_and_bool_amounts_block(self):
        for bad in (10.0, True, "10.5", "-5", 0, None):
            decision = evaluate(request(amount=bad), policy(), set(), now=NOW)
            self.assertFalse(decision.allowed, bad)

    def test_payee_not_on_allowlist_blocks_case_insensitively(self):
        decision = evaluate(
            request(payTo="0x0000000000000000000000000000000000000002"),
            policy(),
            set(),
            now=NOW,
        )
        self.assertFalse(decision.allowed)
        self.assertTrue(any(r.startswith("payee_not_allowed") for r in decision.reasons))

    def test_empty_allowlist_blocks_everything(self):
        decision = evaluate(
            request(), policy(allowed_payees=frozenset()), set(), now=NOW
        )
        self.assertFalse(decision.allowed)

    def test_network_and_asset_mismatch_block(self):
        decision = evaluate(
            request(network="ethereum", asset="0xdead"), policy(), set(), now=NOW
        )
        codes = [r.split(":")[0] for r in decision.reasons]
        self.assertIn("network_not_allowed", codes)
        self.assertIn("asset_not_allowed", codes)

    def test_resource_host_and_scheme_block(self):
        for bad in ("https://evil.example.net/x", "http://api.example.com/x",
                    "https://user:pass@api.example.com/x"):
            decision = evaluate(request(resource=bad), policy(), set(), now=NOW)
            self.assertFalse(decision.allowed, bad)

    def test_expired_and_far_expiry_block(self):
        expired = evaluate(request(validBefore=NOW - 1), policy(), set(), now=NOW)
        self.assertTrue(any(r.startswith("expired") for r in expired.reasons))
        far = evaluate(request(validBefore=NOW + 7200), policy(), set(), now=NOW)
        self.assertTrue(any(r.startswith("expiry_too_far") for r in far.reasons))

    def test_replay_blocks_and_blocked_attempt_keeps_nonce(self):
        seen = {"nonce-1"}
        replay = evaluate(request(), policy(), seen, now=NOW)
        self.assertTrue(any(r.startswith("replay_nonce") for r in replay.reasons))

        seen = set()
        blocked = evaluate(request(amount=9_999_999), policy(), seen, now=NOW)
        self.assertFalse(blocked.allowed)
        self.assertEqual(seen, set())

    def test_missing_nonce_or_store_blocks(self):
        no_nonce = request()
        del no_nonce["nonce"]
        self.assertFalse(evaluate(no_nonce, policy(), set(), now=NOW).allowed)
        self.assertFalse(evaluate(request(), policy(), None, now=NOW).allowed)

    def test_pin_drift_blocks(self):
        pinned = policy(
            pin={"payee": PAYEE, "network": "base", "max_amount": 400_000}
        )
        decision = evaluate(request(), pinned, set(), now=NOW)
        self.assertTrue(
            any(r.startswith("pin_drift_amount") for r in decision.reasons)
        )
        drifted = evaluate(
            request(payTo="0x0000000000000000000000000000000000000003"),
            policy(pin={"payee": PAYEE}),
            set(),
            now=NOW,
        )
        self.assertTrue(
            any(r.startswith("pin_drift_payee") for r in drifted.reasons)
        )

    def test_all_reasons_collected(self):
        decision = evaluate(
            request(amount=9_999_999, network="solana"), policy(), set(), now=NOW
        )
        self.assertGreaterEqual(len(decision.reasons), 2)

    def test_check_wrapper(self):
        seen = set()
        self.assertEqual(
            check({"amount": 10, "payee": "a", "nonce": "1"}, 100, {"a"}, seen),
            "ALLOW",
        )
        self.assertTrue(
            check({"amount": 200, "payee": "a", "nonce": "2"}, 100, {"a"}, seen)
            .startswith("BLOCK amount_above_ceiling")
        )


if __name__ == "__main__":
    unittest.main()
