"""Embedded text that cannot be read as JSON is scanned as text, and that scan finds what reading it would."""

from __future__ import annotations

import json
from typing import Any

import pytest

from n8n_doctor.explain import outline
from n8n_doctor.lint import run
from n8n_doctor.rules import known_secrets
from n8n_doctor.workflow import from_data

from .conftest import node, trigger, workflow

SECRET = "Qz7vK2mPx9Lw4Tb"


def _http(*entries: dict[str, Any]) -> dict[str, Any]:
    return node("Call", "httpRequest", {"url": "https://x.example.com", "headerParameters": {"parameters": list(entries)}}, 4.2)


def _outer(text: Any) -> dict[str, Any]:
    return workflow([trigger(), node("Sub", "executeWorkflow", {"source": "parameter", "workflowJson": text}, 1.2)])


def _secrets(text: Any) -> tuple[list[str], list[str]]:
    flow = from_data(_outer(text), "x.json")[0]
    reported = [f.message for f in run([flow]) if f.rule.id == "N8D101" and f.severity.label == "error"]
    return reported, known_secrets(flow)


def _assert_found(text: Any, secret: str = SECRET) -> None:
    reported, known = _secrets(text)
    assert reported, text
    assert secret in known, (secret, known)
    assert secret not in outline(from_data(_outer(text), "x.json")[0])


AUTH = {"name": "Authorization", "value": SECRET}
INNER = workflow([trigger("In"), _http(AUTH), node("Note", "stickyNote", {"content": f"Header to send:\nAuthorization: {SECRET}"})])


def test_pretty_printed_text_that_does_not_parse() -> None:
    text = json.dumps(INNER, indent=2)[:-3]
    with pytest.raises(ValueError):
        json.loads(text)
    _assert_found(text)


@pytest.mark.parametrize("indent", [4, 8, 40])
def test_deep_indents(indent: int) -> None:
    _assert_found(json.dumps(INNER, indent=indent)[:-3])


def test_a_sticky_note_of_the_outer_workflow_repeating_it_is_masked() -> None:
    data = _outer(json.dumps(INNER, indent=2)[:-3])
    data["nodes"].append(node("Mine", "stickyNote", {"content": f"# the key is {SECRET} ok"}))
    flow = from_data(data, "x.json")[0]
    assert SECRET not in outline(flow)
    assert SECRET in known_secrets(flow)


def test_unquoted_expression_breaking_the_parse() -> None:
    text = json.dumps(INNER, indent=2).replace('"name": "Test"', '"name": {{ $json.a }}')
    with pytest.raises(ValueError):
        json.loads(text)
    _assert_found(text)
    compact = json.dumps(INNER).replace('"name": "Test"', '"name": {{ $json.a }}')
    _assert_found(compact)


def test_scan_of_long_whitespace_is_linear() -> None:
    import time

    text = ('"name"' + " " * 500 + ":") * 30_000 + ('"value"' + " " * 500 + ":") * 30_000
    started = time.perf_counter()
    _secrets(text)
    assert time.perf_counter() - started < 20


def _cut(*entries: dict[str, Any]) -> str:
    return json.dumps(workflow([trigger("In"), _http(*entries)]))[:-3]


def test_bearer_with_a_short_token() -> None:
    _assert_found(_cut({"name": "Authorization", "value": "Bearer abc123xy"}), "abc123xy")
    _assert_found('{"headers": {"X": "Bearer abc123xy"}, ', "abc123xy")


def test_bearer_before_a_word_is_prose() -> None:
    assert _secrets('{"note": "Bearer token", ')[0] == []


def test_cookie_entry() -> None:
    _assert_found(_cut({"name": "Cookie", "value": f"sid={SECRET}; lang=en"}))


def test_a_key_between_name_and_value() -> None:
    _assert_found(_cut({"name": "Authorization", "type": "header", "enabled": True, "value": SECRET}))
    _assert_found(_cut({"value": SECRET, "type": "header", "name": "Authorization"}))


def test_escaped_names() -> None:
    _assert_found(_cut(AUTH).replace('"Authorization"', '"\\u0041uthorization"'))
    _assert_found(_cut(AUTH).replace('"name"', '"n\\u0061me"'))


def test_sticky_labels() -> None:
    inner = workflow([trigger("In"), node("Note", "stickyNote", {"content": f"password: {SECRET}\nthanks"})])
    _assert_found(json.dumps(inner)[:-3])


def test_entries_in_text_inside_text() -> None:
    inner = json.dumps(workflow([trigger("In"), _http(AUTH)]))
    middle = workflow([node("Deep", "executeWorkflow", {"source": "parameter", "workflowJson": inner}, 1.2)])
    _assert_found(json.dumps(middle)[:-3])


def test_duplicate_keys_scan_the_earlier_value() -> None:
    other = "Different9Value2Here"
    text = json.dumps(INNER).replace(f'"value": "{SECRET}"', f'"value": "{SECRET}", "value": "{other}"')
    assert json.loads(text)  # it parses: only the last value is kept
    reported, known = _secrets(text)
    assert reported and SECRET in known and other in known


def test_duplicate_password_key() -> None:
    other = "Different9Value2Here"
    inner = workflow([trigger("In"), node("S", "set", {"password": other})])
    text = json.dumps(inner).replace(f'"password": "{other}"', f'"password": "{SECRET}", "password": "{other}"')
    reported, known = _secrets(text)
    assert reported and SECRET in known and other in known


@pytest.mark.parametrize(
    "literal",
    [
        json.dumps(INNER),
        "{name: 'Authorization', value: '" + SECRET + "'}",
        "{'name': 'Authorization', 'value': '" + SECRET + "'}",
    ],
    ids=["json", "bare", "single"],
)
def test_embedded_as_an_expression(literal: str) -> None:
    _assert_found("={{ JSON.stringify(" + literal + ") }}")


def test_an_expression_field_with_no_secret_is_quiet() -> None:
    assert _secrets("={{ $json.workflow }}")[0] == []
    assert _secrets('={{ JSON.stringify({"name": "Authorization", "value": $json.token}) }}')[0] == []


@pytest.mark.parametrize("gap", [600, 5000], ids=["600", "5000"])
def test_whitespace_runs_longer_than_the_pattern_reads(gap: int) -> None:
    text = _cut(AUTH).replace('"value":', " " * gap + '"value":' + "\n" + " " * gap)
    with pytest.raises(ValueError):
        json.loads(text)
    _assert_found(text)


def test_squeezing_long_whitespace_is_linear() -> None:
    import time

    from n8n_doctor.rules import _RAW_LONG_WS

    started = time.perf_counter()
    for text in ((" " * 512 + "x") * 20_000, " " * 10_000_000, ("x" + " " * 600) * 15_000):
        _RAW_LONG_WS.sub(" ", text)
    assert time.perf_counter() - started < 5


def test_explain_masks_entries_n8d101_does_not_report() -> None:
    note = 'Example:\n{\n        "name": "Authorization",\n                        "value": "Bearer ' + SECRET + '"\n}'
    flow = from_data(workflow([trigger(), node("Note", "stickyNote", {"content": note})]), "x.json")[0]
    shown = outline(flow)
    assert SECRET not in shown and '"value": "***"' in shown


ENTRY_MESSAGES = [
    '{"name": "Authorization", "value": "' + SECRET + '"}',
    "{\n" + " " * 40 + '"name": "Authorization",\n' + " " * 700 + '"type": "header",\n' + " " * 40 + '"value": "' + SECRET + '"}',
    '{"value": "' + SECRET + '", "type": "x", "name": "X-Api-Key"}',
    "{name: 'x-auth-token', value: '" + SECRET + "'}",
    '{"name": "\\u0041uthorization", "value": "' + SECRET + '"}',
]


@pytest.mark.parametrize("message", ENTRY_MESSAGES)
def test_execution_messages_mask_entries_named_for_a_secret(message: str) -> None:
    from n8n_doctor.executions import mask_message

    assert SECRET not in mask_message(message)


@pytest.mark.parametrize(
    "message",
    [
        '{"name": "Content-Type", "value": "application/json"}',
        '[{"name": "Authorization"}, {"value": "notPaired123"}]',  # two objects
        '{"myname": "Authorization", "value": "keptValue123"}',
    ],
)
def test_execution_messages_keep_other_entries(message: str) -> None:
    from n8n_doctor.executions import mask_message

    assert mask_message(message) == message


def test_masking_entries_is_linear() -> None:
    import time

    from n8n_doctor.rules import mask_entries

    texts = [
        '{"name":"Authorization","a":"b","value":"d",' * 20_000,
        ('{"name": "Authorization",' + " " * 500) * 2_000 + '"value"',
        ('"value":"' + "a" * 1100) * 1_000,
        "name" * 200_000 + "value",
    ]
    started = time.perf_counter()
    for text in texts:
        mask_entries(text)
    assert time.perf_counter() - started < 20
