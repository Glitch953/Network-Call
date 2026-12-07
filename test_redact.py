from redact import REDACTED, redact_in_place, redact_text


def test_form_query_and_json_values_are_hidden():
    assert redact_text("user=a&password=Hunter2&x=1") == \
        f"user=a&password={REDACTED}&x=1"
    assert redact_text('{"token": "abc.def", "ok": true}') == \
        f'{{"token": "{REDACTED}", "ok": true}}'
    assert redact_text("GET /a?api_key=K1&q=2") == \
        f"GET /a?api_key={REDACTED}&q=2"


def test_lookalike_words_are_left_alone():
    for text in ("compass=north", "bypass=1", "nothing here", "", "author=bob"):
        assert redact_text(text) == text


def test_nested_structures_are_cleaned_and_other_types_kept():
    data = {"a": [{"body": "password=x"}], "n": 5, "t": None, "ok": "hello"}
    redact_in_place(data)
    assert data["a"][0]["body"] == f"password={REDACTED}"
    assert data["n"] == 5 and data["t"] is None and data["ok"] == "hello"
