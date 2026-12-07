"""
Network-Call - secret redaction

Reports are shared, attached to tickets and e-mailed. A report that contains
the plaintext passwords found in the traffic is a second leak, so by default
the VALUE of credential-like fields (password=..., "token": "...") is replaced
with [REDACTED] in every report. The packets still hold the original value
for the investigator; use --show-secrets to keep the values in the reports.
"""

import re

_KEYS = (
    r"password|passwd|passphrase|pwd|pass|token|access_token|refresh_token|"
    r"secret|client_secret|api[_-]?key|apikey|authorization|auth|session[_-]?id|"
    r"sessionid|sid|cookie"
)

# key, separator (= or :), optional quote, value up to the next delimiter
_PATTERN = re.compile(
    rf"""(?P<key>(?<![A-Za-z0-9])(?:{_KEYS})["']?\s*[=:]\s*["']?)"""
    rf"""(?P<value>[^&\s"',;}}\]]+)""",
    re.IGNORECASE,
)

REDACTED = "[REDACTED]"


def redact_text(text):

    if not isinstance(text, str) or not text:
        return text

    return _PATTERN.sub(lambda m: m.group("key") + REDACTED, text)


def redact_in_place(data):
    """Redact every string inside lists / dicts (modifies and returns data)."""

    if isinstance(data, dict):

        for key, value in list(data.items()):

            if isinstance(value, str):
                data[key] = redact_text(value)
            elif isinstance(value, (dict, list)):
                redact_in_place(value)

    elif isinstance(data, list):

        for index, value in enumerate(data):

            if isinstance(value, str):
                data[index] = redact_text(value)
            elif isinstance(value, (dict, list)):
                redact_in_place(value)

    return data
