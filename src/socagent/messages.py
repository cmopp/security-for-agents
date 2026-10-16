"""Reading text out of a model's message."""
from __future__ import annotations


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
