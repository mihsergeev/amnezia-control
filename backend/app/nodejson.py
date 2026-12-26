"""JSON files written on a node: a client table edited by other tools."""

import json


def loads(text: str):
    """json.loads without halves of surrogate pairs. A name cut in the middle of an
    emoji is valid JSON, but neither the database nor an API answer accepts it."""
    data = json.loads(text)
    if "\\ud" not in text.lower():
        return data
    return json.loads(json.dumps(data, ensure_ascii=False).encode("utf-8", "replace"))
