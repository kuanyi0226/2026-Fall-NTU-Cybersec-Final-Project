from rlsentry.policy import ExpectedPolicy


def test_conservative_default():
    p = ExpectedPolicy().for_object("notes", ["id", "user_id", "body"])
    assert p.owner_column == "user_id"
    assert not p.allows("anon", "select", "all")
    assert p.allows("authenticated", "select", "own") and not p.allows("authenticated", "select", "all")


def test_file_overrides(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text("""
tables:
  products: {owner_column: null, anon: {select: all}}
  profiles: {owner_column: id, protected_columns: [is_admin]}
rpc:
  stats: {anon: all}
""")
    pol = ExpectedPolicy.load(f)
    products = pol.for_object("products", ["id", "name"])
    assert products.allows("anon", "select", "all") and not products.allows("anon", "insert", "all")
    assert pol.for_object("profiles", ["id", "is_admin"]).protected_columns == ["is_admin"]
    assert pol.for_rpc("stats").anon == "all" and pol.for_rpc("other").anon == "none"


def test_owner_column_inferred_from_auth_users_fk():
    from rlsentry.policy import ExpectedPolicy
    p = ExpectedPolicy.load(None)
    # a profiles table keyed by id -> auth.users(id): no conventional owner column name
    assert p.for_object("profiles", ["id", "username"]).owner_column is None
    assert p.for_object("profiles", ["id", "username"], fk_owner="id").owner_column == "id"
    # an explicit owner_column in the policy file still wins
    assert p.for_object("profiles", ["id", "user_id"], fk_owner="id").owner_column == "user_id"
