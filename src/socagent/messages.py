"""Reading text out of a model's message, and printing
text the model or the alert may have written."""
from __future__ import annotations

import unicodedata


def message_text(message) -> str:
    """A message's text as a plain string.

    `.content` is a string with some providers and a
    list of content blocks with others (Gemini 3.x), so
    code that treats it as text breaks depending on the
    configured model."""
    content = message.content
    if isinstance(content, list):
        return " ".join(
            block.get("text", "")
            for block in content
            if isinstance(block, dict)
        ).strip()
    return str(content).strip()


def as_data(text: str) -> str:
    """`text`, safe to print on one line of a terminal.

    A terminal interprets what it prints. A newline
    starts a line that can pass for one of the
    program's own; an escape sequence can move the
    cursor and overwrite a line already shown; a
    bidirectional override reorders what follows it.
    The model's text, and every argument it chose, can
    carry such characters from the attacker's alert.
    Every character in a Unicode control or format
    category becomes a visible escape such as \\u001b
    (Module 4; the approval prompt from then on too)."""
    return "".join(
        f"\\u{ord(ch):04x}"
        if unicodedata.category(ch)[0] == "C"
        else ch
        for ch in text
    )


def quoted(text: str, indent: str) -> list[str]:
    """Multi-line text for reading, one printed line
    per line of the text, each behind `| ` and shown as
    data: no line of it can pass for a line of the
    program's own output."""
    return [
        f"{indent}| {as_data(line)}"
        for line in text.split("\n")
    ]
