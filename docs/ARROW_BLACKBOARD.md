# `GLAWARRW` v2 Arrow Blackboard Contract

Status: **Contract (spec only — not yet wired into `anti-llm-cheat-lsp` runtime).**

Defines the fixed-width, little-endian columnar mapping from `anti-llm-cheat-lsp`
diagnostics (`AntiLlmDiagnostic`) onto a `GLAWARRW` v2 egress slab compatible with
`ArrowEgressHeader` in `graphlaw` (`src/egress/arrow.rs`).

## 1. Source Types Cited

| Concern | File | Symbol |
| --- | --- | --- |
| Diagnostic record | `src/core.rs` | `diagnostics::AntiLlmDiagnostic` (lines 690–701) |
| LSP severity mapping | `src/core.rs` | `AntiLlmDiagnostic::to_lsp` (lines 704–731) |
| Canonical deduplication | `src/core.rs` | `ocel::detections_to_ocel` (lines 892–950) |
| Innovation code examples | `src/core.rs` | `innovations::ANTI_*` (lines 744–757) |
| Rule evaluation entrypoints | `src/engine.rs` | `evaluate_diagnostics`, `evaluate_diagnostics_with_config` (lines 904–955) |
| Rule packs | `src/rules/mod.rs` | `core_rules`, `domain_rules` |
| LSP & CLI callers | `src/server.rs` (line 271), `src/main.rs` (line 174), `src/nouns/server.rs` (line 62) | `engine::evaluate_diagnostics_with_config` |
| Safe-Rust constraint | `Cargo.toml` | `[lints.rust] unsafe_code = "forbid"` |
| Wire header authority | `../graphlaw/src/egress/arrow.rs` | `ArrowEgressHeader`, `ArrowEgressHeaderError`, `canon_arrow_empty_v1` |

Because `Cargo.toml` forbids `unsafe`, any writer/reader in `anti-llm-cheat-lsp`
must encode and decode integers via `to_le_bytes` / `from_le_bytes` on byte slices
(no pointer casts or `transmute`).

## 2. Slab Envelope (128B Header + Payload + 64B Pad)

```text
+-----------------------------------+  offset 0
| GLAWARRW v2 Header (128 bytes)    |
+-----------------------------------+  offset 128 (payload_offset)
| Columnar Payload (payload_byte_len|
| bytes, 64-byte aligned buffers)   |
+-----------------------------------+  offset 128 + payload_byte_len
| Trailing zero padding (64 bytes)  |
+-----------------------------------+  offset total_byte_len
```

Invariant: `total_byte_len == payload_byte_len + 128 + 64` (checked `u64` addition).

### Exact 128-Byte Header Layout (Wire Form)

All integer fields are little-endian on the wire. Note that `ArrowEgressHeader`
in `graphlaw/src/egress/arrow.rs` is `#[repr(C, align(64))]` and carries 4 bytes
of natural alignment padding between `payload_offset: u32` and `payload_byte_len: u64`
in memory, so its Rust struct declares `reserved: [u8; 24]`. The canonical wire
form produced by `to_bytes()` / consumed by `from_bytes()` is tightly packed with
28 zero-filled reserved bytes at offsets `100..128`.

| Wire Offset | Size | Field | Wire Value / Semantics |
| --- | --- | --- | --- |
| `0..8` | 8 | `magic` | `b"GLAWARRW"` |
| `8..10` | 2 | `schema_version` | `0x0002` (`u16` LE) |
| `10..12` | 2 | `flags` | `u16` LE; defined bits only (`FLAGS_MASK = 0x0007`) |
| `12..16` | 4 | `batch_count` | `u32` LE; number of record batches in payload |
| `16..20` | 4 | `payload_offset` | `u32` LE; MUST be `128` |
| `20..28` | 8 | `payload_byte_len` | `u64` LE; byte length of payload region |
| `28..36` | 8 | `total_byte_len` | `u64` LE; `payload_byte_len + 128 + 64` |
| `36..68` | 32 | `triples_digest` | `SHA-512[..32]` over triples/OCEL witness (`canon_arrow_empty_v1()` if empty) |
| `68..100` | 32 | `columnar_digest` | `SHA-512[..32]` over `bytes[128..128 + payload_byte_len]` |
| `100..128` | 28 | `reserved` | MUST be all `0x00` |

### Defined `flags` Bits

| Bit | Constant | Value | Blackboard Rule |
| --- | --- | --- | --- |
| `0` | `FLAG_HAS_NULLS` | `0x0001` | Set iff any validity bit in the batch is `0` |
| `1` | `FLAG_BIG_ENDIAN` | `0x0002` | MUST be `0` (wire contract is little-endian) |
| `2` | `FLAG_STRICT_PROJECTION_ORDER` | `0x0004` | Set to `1`; columns appear in exact order defined in §3 |
| `3..15` | — | — | Reserved; MUST be `0` |

### Header Refusal Conditions

Match `ArrowEgressHeaderError` exactly:

- `BadMagic`: `bytes[0..8] != b"GLAWARRW"`
- `BadSchemaVersion(u16)`: `schema_version != 0x0002`
- `BadFlags(u16)`: `flags & !0x0007 != 0`
- `BadPayloadOffset(u32)`: `payload_offset != 128`
- `BadTotalLen { payload_byte_len, total_byte_len }`: `payload_byte_len.checked_add(192) != Some(total_byte_len)`
- `ReservedNotZero`: any byte in `bytes[100..128]` is non-zero

For zero-row scans (`row_count == 0`), `batch_count = 0`, `payload_byte_len = 0`,
`total_byte_len = 192`, `columnar_digest = SHA-512[..32](b"CANON_ARROW_EMPTY_V1")`.

## 3. Column Mapping (`AntiLlmDiagnostic` -> Slab Columns)

Projection order is fixed (`FLAG_STRICT_PROJECTION_ORDER = 1`). Every row `i` in
`0..row_count` corresponds to one `AntiLlmDiagnostic` emitted by
`engine::evaluate_diagnostics_with_config` (`src/engine.rs`).

Each buffer starts on a 64-byte boundary relative to `payload_offset` (zero-padded
between buffers).

| # | Column | Arrow Type | Width | Source Field (`src/core.rs`) | Mapping Rule |
| --- | --- | --- | --- | --- | --- |
| 0 | `file_id` | `UInt32` | 4 B | `file_path: String` | Dense `0..F` index in `BTreeMap` lexicographical order of distinct `file_path` values (matches `ocel::detections_to_ocel` deduplication). Null (`valid = 0`) if `file_path.is_empty()`. |
| 1 | `rule_id` | `UInt32` | 4 B | `code: String` | Dense `0..R` index in `BTreeMap` lexicographical order of distinct `code` values (e.g., `ANTI-LLM-STREAM-001` from `innovations`). Null (`valid = 0`) if `code.is_empty()`. |
| 2 | `line` | `UInt32` | 4 B | `line: usize` | Saturated conversion: `u32::try_from(d.line).unwrap_or(u32::MAX)`. Preserves `AntiLlmDiagnostic`'s 1-based line number (note: `to_lsp()` subtracts 1 for LSP 0-based `Position`). Null (`valid = 0`) if `d.line == 0` (synthetic/file-level diagnostic with no line anchor). |
| 3 | `severity` | `UInt8` | 1 B | `blocking: bool` | Matches `AntiLlmDiagnostic::to_lsp`: `true -> 1` (`DiagnosticSeverity::ERROR`), `false -> 2` (`DiagnosticSeverity::WARNING`). Value `0` is invalid/reserved; `3` (`INFORMATION`) and `4` (`HINT`) are reserved for future non-blocking tiers. |

### Validity Bitmap

Per Apache Arrow columnar convention, each nullable column has an LSB-first packed
validity bitmap of length `ceil(row_count / 8)` bytes, padded with zero bytes to
the next 64-byte boundary:

- Bit `i` = `(bitmap[i / 8] >> (i % 8)) & 1`.
- `1` = valid (value present); `0` = null (slot bytes MUST be `0`).
- `FLAG_HAS_NULLS` (header `flags` bit 0) is set iff any column bitmap has a `0` bit
  for any `i < row_count`.
- Trailing bits `i >= row_count` in the final bitmap byte MUST be `0`.

When all diagnostics are well-formed (non-empty `file_path`, non-empty `code`,
`line >= 1`, `severity in {1, 2}`), all validity bits for `i < row_count` are `1`
and `FLAG_HAS_NULLS` is `0`.

### Canonical Row Ordering

Rows within a batch are sorted by the tuple `(file_id, line, rule_id, severity)`
ascending so that `columnar_digest` is deterministic across runs regardless of
rule-evaluator execution order in `src/engine.rs`.

## 4. Non-Goals / Out of Scope for v2 Slab

The following `AntiLlmDiagnostic` fields are not stored in the fixed-width v2
blackboard slab and remain in the full JSON/LSP/OCEL projections:

- `category: String` (available via `ocel::detections_to_ocel` `LawAxis` objects)
- `column: usize`
- `message: String`
- `forbidden_implication: String`
- `required_correction: String`
- `required_next_proof: String`

Dictionary side-tables mapping `file_id -> file_path` and `rule_id -> code` are
out-of-band relative to the fixed-width slab header; consumers resolve IDs using
the same sorted `BTreeMap` key lists produced for the scan.
