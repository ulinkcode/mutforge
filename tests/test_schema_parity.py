#!/usr/bin/env python3
"""Verify parity between docs/framespec.schema.json and the native MutForge CLI validator."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


def resolve_ref(root: dict[str, Any], ref: str) -> dict[str, Any]:
    assert ref.startswith("#/"), f"unsupported $ref: {ref}"
    cur: Any = root
    for part in ref[2:].split("/"):
        cur = cur[part]
    return cur


def validate_against_schema(root: dict[str, Any], schema: dict[str, Any], inst: Any, path: str = "$") -> list[str]:
    if "$ref" in schema:
        schema = resolve_ref(root, schema["$ref"])
    errs: list[str] = []

    if "const" in schema and inst != schema["const"]:
        errs.append(f"{path}: expected const {schema['const']!r}, got {inst!r}")
    if "enum" in schema and inst not in schema["enum"]:
        errs.append(f"{path}: value {inst!r} not in enum {schema['enum']!r}")

    expected_type = schema.get("type")
    if expected_type == "object" and not isinstance(inst, dict):
        return [f"{path}: expected object"]
    if expected_type == "array" and not isinstance(inst, list):
        return [f"{path}: expected array"]
    if expected_type == "string" and not isinstance(inst, str):
        return [f"{path}: expected string"]
    if expected_type == "integer" and (not isinstance(inst, int) or isinstance(inst, bool)):
        return [f"{path}: expected integer"]

    if isinstance(inst, dict):
        for req in schema.get("required", []):
            if req not in inst:
                errs.append(f"{path}: missing required key {req!r}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for k in inst:
                if k not in props:
                    errs.append(f"{path}: disallowed additional property {k!r}")
        for k, sub_schema in props.items():
            if k in inst and sub_schema:
                errs.extend(validate_against_schema(root, sub_schema, inst[k], f"{path}.{k}"))
    elif isinstance(inst, list):
        if "minItems" in schema and len(inst) < schema["minItems"]:
            errs.append(f"{path}: array length {len(inst)} < minItems {schema['minItems']}")
        if "items" in schema:
            for idx, item in enumerate(inst):
                errs.extend(validate_against_schema(root, schema["items"], item, f"{path}[{idx}]"))
    elif isinstance(inst, str):
        if "minLength" in schema and len(inst) < schema["minLength"]:
            errs.append(f"{path}: string shorter than {schema['minLength']}")
    elif isinstance(inst, int) and not isinstance(inst, bool):
        if "minimum" in schema and inst < schema["minimum"]:
            errs.append(f"{path}: {inst} < minimum {schema['minimum']}")
        if "maximum" in schema and inst > schema["maximum"]:
            errs.append(f"{path}: {inst} > maximum {schema['maximum']}")

    if "not" in schema:
        if not validate_against_schema(root, schema["not"], inst, path):
            errs.append(f"{path}: matched disallowed 'not' schema")
    if "anyOf" in schema:
        if not any(not validate_against_schema(root, sub, inst, path) for sub in schema["anyOf"]):
            errs.append(f"{path}: matched no 'anyOf' schema")
    if "oneOf" in schema:
        matches = sum(1 for sub in schema["oneOf"] if not validate_against_schema(root, sub, inst, path))
        if matches != 1:
            errs.append(f"{path}: expected exactly 1 oneOf match, got {matches}")

    if "if" in schema and "then" in schema:
        if not validate_against_schema(root, schema["if"], inst, path):
            errs.extend(validate_against_schema(root, schema["then"], inst, path))
        elif "else" in schema:
            errs.extend(validate_against_schema(root, schema["else"], inst, path))

    for sub in schema.get("allOf", []):
        if "if" in sub and "then" in sub:
            if not validate_against_schema(root, sub["if"], inst, path):
                errs.extend(validate_against_schema(root, sub["then"], inst, path))
            elif "else" in sub:
                errs.extend(validate_against_schema(root, sub["else"], inst, path))
        else:
            errs.extend(validate_against_schema(root, sub, inst, path))

    return errs


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: test_schema_parity.py <path-to-mutforge-bin>", file=sys.stderr)
        return 2

    mf_bin = Path(sys.argv[1]).resolve()
    repo = Path(__file__).resolve().parent.parent
    schema = json.loads((repo / "docs" / "framespec.schema.json").read_text(encoding="utf-8"))

    # 1. Every bundled spec MUST pass both JSON Schema and native CLI validate.
    bundled = [repo / "targets" / "demo_proto" / "demo_proto.spec.json", *sorted((repo / "examples").glob("*.spec.json"))]
    for sp in bundled:
        doc = json.loads(sp.read_text(encoding="utf-8"))
        s_errs = validate_against_schema(schema, schema, doc)
        assert not s_errs, f"schema rejected valid bundled spec {sp}: {s_errs}"
        rc = subprocess.run([str(mf_bin), "validate", str(sp)], capture_output=True, text=True, check=False).returncode
        assert rc == 0, f"CLI rejected valid bundled spec {sp}"

    # 2. Positive & negative parity matrix: schema and runtime MUST agree on every case!
    cases: list[tuple[str, bool, dict[str, Any]]] = [
        (
            "valid_uint_with_width",
            True,
            {"name": "ok1", "fields": [{"name": "a", "type": "uint", "width": 2, "endian": "be"}]},
        ),
        (
            "valid_chunk_list_with_layout",
            True,
            {"name": "ok2", "fields": [{"name": "c", "type": "chunk_list", "layout": "tlvc", "checksum": "crc32_ieee"}]},
        ),
        (
            "invalid_uint_missing_width",
            False,
            {"name": "bad_uint_no_width", "fields": [{"name": "v", "type": "uint"}]},
        ),
        (
            "invalid_u8_with_width",
            False,
            {"name": "bad_u8_width", "fields": [{"name": "a", "type": "u8", "width": 2}]},
        ),
        (
            "invalid_tlv_list_with_layout",
            False,
            {"name": "bad_tlv_layout", "fields": [{"name": "t", "type": "tlv_list", "layout": "tlv"}]},
        ),
        (
            "invalid_tlv_list_with_checksum",
            False,
            {"name": "bad_tlv_csum", "fields": [{"name": "t", "type": "tlv_list", "checksum": "xor8"}]},
        ),
        (
            "invalid_u8_enum_256",
            False,
            {"name": "bad_u8_enum", "fields": [{"name": "a", "type": "u8", "enum": [256]}]},
        ),
        (
            "invalid_root_typo",
            False,
            {"name": "bad_typo", "max_frame_szie": 1024, "fields": [{"name": "a", "type": "u8"}]},
        ),
        (
            "invalid_const_bytes_both_hex_and_ascii",
            False,
            {"name": "bad_const", "fields": [{"name": "m", "type": "const_bytes", "hex": "41", "ascii": "A"}]},
        ),
        (
            "invalid_empty_root_name",
            False,
            {"name": "", "fields": [{"name": "a", "type": "u8"}]},
        ),
        (
            "invalid_non_string_description",
            False,
            {"name": "bad_desc", "description": 123, "fields": [{"name": "a", "type": "u8"}]},
        ),
        (
            "valid_cstring_varint_repeat_defs",
            True,
            {
                "name": "ok_v2",
                "$defs": {"kv": [{"name": "k", "type": "cstring", "max_len": 8}, {"name": "v", "type": "varint", "encoding": "uleb128"}]},
                "fields": [
                    {"name": "cnt", "type": "count_of", "width": 1, "target": "items"},
                    {"name": "items", "type": "repeat", "count_field": "cnt", "min_items": 0, "max_items": 4, "item_ref": "kv"},
                ],
            },
        ),
        (
            "invalid_varint_length_of_with_width",
            False,
            {
                "name": "bad_vlen",
                "fields": [
                    {"name": "len", "type": "length_of", "encoding": "mqtt", "width": 2, "target": "b"},
                    {"name": "b", "type": "bytes", "length_field": "len"},
                ],
            },
        ),
        (
            "invalid_repeat_both_inline_and_ref",
            False,
            {
                "name": "bad_rep",
                "$defs": {"x": [{"name": "a", "type": "u8"}]},
                "fields": [
                    {"name": "r", "type": "repeat", "item_ref": "x", "item_fields": [{"name": "a", "type": "u8"}]}
                ],
            },
        ),
        (
            "invalid_count_of_missing_target",
            False,
            {"name": "bad_cnt", "fields": [{"name": "c", "type": "count_of", "width": 1}]},
        ),
        (
            "valid_bytes_charset_alnum",
            True,
            {
                "name": "ok_bytes_cs",
                "fields": [
                    {"name": "len", "type": "length_of", "width": 1, "target": "label"},
                    {"name": "label", "type": "bytes", "length_field": "len", "min_len": 1, "max_len": 8, "charset": "alnum"},
                ],
            },
        ),
        (
            "valid_cstring_charset_hex",
            True,
            {
                "name": "ok_cstr_cs",
                "fields": [{"name": "tok", "type": "cstring", "min_len": 2, "max_len": 8, "charset": "hex"}],
            },
        ),
        (
            "invalid_bytes_charset",
            False,
            {"name": "bad_bytes_cs", "fields": [{"name": "b", "type": "bytes", "charset": "latin1"}]},
        ),
    ]

    with tempfile.TemporaryDirectory(prefix="mf_schema_parity_") as tmp:
        for label, expect_ok, doc in cases:
            s_ok = len(validate_against_schema(schema, schema, doc)) == 0
            p = Path(tmp) / f"{label}.json"
            p.write_text(json.dumps(doc), encoding="utf-8")
            cli_ok = subprocess.run([str(mf_bin), "validate", str(p)], capture_output=True, text=True, check=False).returncode == 0
            assert s_ok == expect_ok, f"{label}: schema expected {expect_ok}, got {s_ok}"
            assert cli_ok == expect_ok, f"{label}: CLI expected {expect_ok}, got {cli_ok}"

    print(f"SCHEMA_PARITY_PASS ({len(bundled)} bundled + {len(cases)} matrix cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
