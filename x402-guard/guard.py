def check(req, ceiling, allowlist, seen):
    if req["amount"] > ceiling: return "BLOCK amount"
    if req["payee"] not in allowlist: return "BLOCK payee"
    if req["nonce"] in seen: return "BLOCK replay"
    seen.add(req["nonce"]); return "ALLOW"
