"""Control 22: schema and encoding validation.

* ``validate_json`` is a strict subset of JSON Schema (type, required, properties,
  additionalProperties, enum, pattern, minLength/maxLength, minimum/maximum, items,
  minItems/maxItems). Anything the schema does not allow is an error.
* ``parse_json_output`` extracts JSON from a model answer (optionally in a code fence).
* ``html_encode`` escapes output before it is placed into an HTML page (XSS defence).

The middleware re-asks the model with the error list when validation fails.
"""

from __future__ import annotations

import html
import json
import re
from typing import Any, Mapping

_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _is_type(value: Any, t: str) -> bool:
    if t == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if t == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, _TYPES[t]) and not (t != "boolean" and isinstance(value, bool))


def validate_json(value: Any, schema: Mapping[str, Any], path: str = "$") -> list[str]:
    errs: list[str] = []
    t = schema.get("type")
    if t and not _is_type(value, t):
        return [f"{path}: expected {t}"]
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: not one of {schema['enum']}")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errs.append(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errs.append(f"{path}: longer than {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errs.append(f"{path}: does not match pattern")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errs.append(f"{path}: below minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errs.append(f"{path}: above maximum {schema['maximum']}")
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in value:
                errs.append(f"{path}: missing required field {req!r}")
        for k, v in value.items():
            if k in props:
                errs += validate_json(v, props[k], f"{path}.{k}")
            elif schema.get("additionalProperties", True) is False:
                errs.append(f"{path}: unexpected field {k!r}")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errs.append(f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errs.append(f"{path}: more than {schema['maxItems']} items")
        if "items" in schema:
            for i, item in enumerate(value):
                errs += validate_json(item, schema["items"], f"{path}[{i}]")
    return errs


def parse_json_output(text: str) -> Any:
    s = text.strip()
    m = re.match(r"^```(?:json)?\s*(.*?)\s*```$", s, re.S)
    return json.loads(m.group(1) if m else s)


def html_encode(text: str) -> str:
    return html.escape(text, quote=True)
