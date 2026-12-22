# FrameSpec Reference

A FrameSpec is a strict JSON file describing the wire layout of a binary message or multi-frame stream. Unknown keys and out-of-range integer constants are rejected at load time. Machine-readable schema: [framespec.schema.json](framespec.schema.json).

## Root Object

| Key | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `name` | string | no | Spec identifier (default `"unnamed_frame"`) |
| `max_frame_size` | uint > 0 | no | Maximum generated frame bytes (default `4096`) |
| `fields` | array | yes | Ordered list of field objects |
| `$defs` | object | no | Reusable named field arrays referenced by `ref` or `repeat.item_ref` |
| `$schema`, `description` | string | no | Optional editor/documentation metadata |

## Field Types

### `const_bytes`
Fixed magic or header bytes. Provide exactly one of `ascii` or `hex` (even-length hex; spaces/`_`/`:`/`0x` ignored).

### `u8` / `u16` / `u32` / `u64` / `uint`
Unsigned integer (`width`: `1|2|4|8` required only for `uint`).
- `endian`: `"be"` (default) or `"le"`
- `min`, `max`: inclusive bounds within the integer width
- `enum`: array of valid values within the integer width (preferred 80% of the time during mutation)

### `varint`
Variable-length unsigned integer (`encoding`: `"uleb128"` default, `"mqtt"`, or `"vlq"`).
Supports `min`, `max`, and `enum` within encoding capacity (`268435455` for `mqtt`, `UINT64_MAX` for `uleb128`/`vlq`).

### `bitfield`
MSB-to-LSB packed bit sub-fields inside an integer of `width` (`1|2|4|8`) bytes. Sum of `parts[*].bits` must equal `width * 8`.
Each part supports: `name`, `bits` (1–64), `const`, `min`, `max`, `enum`, `length_of` (auto-repaired byte length of a target field), `count_of` (auto-repaired item count of a `repeat`/`tlv_list`/`chunk_list` field), `bias`.

### `bytes`
Variable-length byte slice (`min_len`, `max_len`, optional `charset`: `"any"` default / `"ascii"` / `"printable"` / `"alnum"` / `"hex"`, optional `length_field` referencing an earlier `uint`/`length_of`/`count_of`/`varint` or `bitfield` part).

### `cstring`
Terminated string (`min_len`, `max_len`, `terminator`: `0..255` default `0`, `charset`: `"printable"` default / `"ascii"` / `"alnum"` / `"hex"` / `"any"`, optional `length_field`).

### `length_of`
Automatically recomputed byte length:
- `encoding`: `"fixed"` (default, requires `width` `1|2|4|8` and optional `endian`), `"uleb128"`, `"mqtt"`, or `"vlq"` (varint encodings disallow `width`/`endian` and adjust frame offsets automatically).
- `target`: field name or array of field names (omit to measure all remaining bytes after this field)
- `bias`: signed offset added to byte length (e.g. `+4` for header-inclusive length, `-1` for N-1 encodings)

### `count_of`
Fixed-width integer (`width`, `endian`, required `target`, optional `bias`) automatically recomputed to the item count of a `repeat`, `tlv_list`, or `chunk_list` field.

### `checksum`
Automatically recomputed over inclusive field range `[from .. to]` (defaults: first field through previous field). If the range covers the checksum field itself (e.g. ICMP/IPv4 `inet_csum16`), its bytes are zeroed before hashing.
- `algo`: `crc32_ieee` (4B), `crc16_modbus` (2B), `adler32` (4B), `sum16` (2B), `inet_csum16` (2B), `xor8` (1B)
- `endian`: `"be"` (default) or `"le"`

### `tlv_list` / `chunk_list`
Repeated structured items (`min_items`, `max_items`, `min_val_len`, `max_val_len`, `tag_width`, `len_width`, `endian`, `tags`, `tags_ascii`, optional `length_field`).
`chunk_list` adds:
- `layout`: `"ltvc"` (default, PNG `[len][tag][val][crc]`), `"tlvc"`, `"ltv"`, `"tlv"`
- `checksum`: any checksum `algo`
- `checksum_scope`: `"tag_and_value"` (default), `"value"`, `"header_and_value"`

### `switch`
Conditional tagged-union dispatched on an earlier scalar (`uint`/`length_of`/`count_of`/`varint`) or `bitfield` part (`discriminator`), with optional `length_field`:
- `cases`: array of `{ "when": <uint | uint[]>, "fields": [ ... ] }` (nesting up to depth 4)
- `default`: optional fallback `fields` array

### `repeat`
Repeated array of structured frames or records (`min_items`, `max_items`, optional `count_field` or `length_field`, and exactly one of `item_fields` or `item_ref` referencing `$defs`).
When `count_field` is set or `max_items > 1` without `length_field`, the item layout must be self-delimited so consecutive items parse unambiguously.

### `struct` / `ref`
Nested record grouping (`struct` with inline `fields`; `ref` expanding a named entry from root `$defs` with cycle detection), optionally bounded by `length_field`.

## Validating Against Real Samples

`docs/framespec.schema.json` provides structural and type pre-checks for editors and CI; full semantic validation (bitfield bit sums, cross-field references, `$defs` cycle checks, `min_encoded_size <= max_frame_size`, and strict sample verification) is enforced by `mutforge validate`.

Self-roundtrip checks only verify internal consistency. Always validate a new spec against real captured frames when available — `--sample` and `--sample-dir` run strict validation (checking every constraint, charset, length, item count, and checksum, plus reporting `pass_rate` and `failure_clusters`):

```bash
./build/mutforge validate my_proto.spec.json --sample-dir ./captures
./build/mutforge inspect my_proto.spec.json capture1.bin --repair fixed1.bin
```

To bootstrap a skeleton from C/C++ source structs (`draft` is a heuristic wire-skeleton generator, not an exact Clang ABI record-layout translator — it detects `packed` attributes and basic bitfield storage units and warns about alignment padding, bitfield order, pointers, unions, and nested structs):

```bash
./build/mutforge draft path/to/parser.c --struct MyHeader -o my_proto.spec.json
```

## Runtime Mutator Environment Controls

| Variable | Default | Description |
| :--- | ---: | :--- |
| `MUTFORGE_SPEC` | *(required)* | Path to FrameSpec JSON (fails closed at process startup if invalid) |
| `MUTFORGE_DICT` | *(unset)* | Optional LibFuzzer/AFL++ `.dict` file injected into `bytes`/`cstring`/TLV mutations |
| `MUTFORGE_BAD_LENGTH_PCT` | `3` | Percentage (`0..100`) of mutations that intentionally corrupt a `length_of`/`count_of` field to test error paths |
| `MUTFORGE_BAD_CHECKSUM_PCT` | `3` | Percentage (`0..100`) of mutations that intentionally corrupt a checksum field |
| `MUTFORGE_RAW_FALLBACK_PCT` | `5` | Percentage (`0..100`) of mutations delegated directly to raw `LLVMFuzzerMutate` |
| `MUTFORGE_AFL_HAVOC_PCT` | `50` | Percentage (`0..100`) returned by `afl_custom_havoc_mutation_probability` |
