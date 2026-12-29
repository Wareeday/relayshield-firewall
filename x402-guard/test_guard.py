from guard import check
def test():
    assert check({"amount":10,"payee":"a","nonce":"1"},100,{"a"},set())=="ALLOW"
    assert check({"amount":200,"payee":"a","nonce":"2"},100,{"a"},set()).startswith("BLOCK")
