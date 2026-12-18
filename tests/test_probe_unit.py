from rlsentry.probe import parse_count, privileged_value


def test_parse_count():
    assert parse_count("0-4/5") == 5
    assert parse_count("*/0") == 0
    assert parse_count("0-4/*") is None
    assert parse_count(None) is None


def test_privileged_value():
    assert privileged_value("boolean") is True
    assert privileged_value("text") == "admin"


def test_arg_names_from_signature():
    from rlsentry.probe import _arg_names
    assert _arg_names("target uuid, amount integer") == ["target", "amount"]
    assert _arg_names("") == []
    assert _arg_names("IN email text") == ["email"]
    assert _arg_names("integer") == ["arg1"]
