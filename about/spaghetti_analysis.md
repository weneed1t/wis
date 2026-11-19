# Spaghetti Code Analysis — Wis Library

## Overview

This document lists duplicated logic, near-identical methods, and code smells found
in the Wis P2P mesh networking library source files. All findings include file paths,
line ranges, and severity ratings.

---

## 1. Three Send Methods — Identical Control Flow Pattern

**Files:** `src/t5connecta.rs` (lines 64–106, 283–321, 364–378)

```
send_data()    → check splitter empty → get ctr → add_two(ctr) → send_any_pack → update ctr → return
send_fback()   → check fback empty    → get ctr → add_two(ctr) → send_any_pack → update ctr → return
send_resending() → check wait queue   → get ctrs → add_two(ctr) → send_any_pack per packet → update ctrs → return
```

All three methods follow the exact same template:
1. Check if source is empty → return `Ok(None)`
2. Acquire current counter
3. Compute `next_ctr` via `add_two`
4. Call `send_any_pack` with a payload closure
5. Update counter to `next_ctr`
6. Return `Ok(Some(outcome))`

**`send_data` and `send_fback`** differ only in the emptiness check and the
`PayloadSource` variant passed to `send_any_pack`. These two could be unified
into a single generic method.

**Severity:** 🔴 High

---

## 2. Three `fill_from_*` Functions — Duplicate Length Validation

**File:** `src/t5packets.rs` (lines 150–223)

```rust
// fill_from_file (line 159–163)
if gate.len() > available { return Err(PayloadErr::GateTooLong {...}); }

// fill_from_fback (line 186–196)
if gate.len() < available { return Err(PayloadErr::GateTooShort {...}); }
if gate.len() > available { return Err(PayloadErr::GateTooLong {...}); }

// fill_from_resend (line 208–218)
if gate.len() < payload.len() { return Err(PayloadErr::GateTooShort {...}); }
if gate.len() > payload.len() { return Err(PayloadErr::GateTooLong {...}); }
```

`fill_from_fback` and `fill_from_resend` are **byte-for-byte identical logic**
with only variable names differing. `fill_from_file` is the same pattern plus
an extra `available == 0` guard. A single helper `validate_gate_length(source_len, gate_len)`
would eliminate all three.

**Severity:** 🟡 Medium

---

## 3. `impl_ws_connection!` Split Across 6 Files

**Files:** `src/t5conn_new.rs`, `src/t5connecta.rs`, `src/t5packets.rs`, `src/t5recv.rs`

Each of these four files contains two `impl_ws_connection! { ... }` blocks.
The entire `WsConnection` implementation is scattered across **4 files**.
To understand what methods exist on `WsConnection`, you must read all four files
and mentally merge them.

**Severity:** 🔴 High

---

## 4. Double Capacity Check in `send_data`

**File:** `src/t5connecta.rs` (lines 84, 100)

```rust
self.ensure_wait_queue_has_space()?;   // line 84 — manual capacity check
// ...
self.push_wait_packet(packet_ctr, p_order, packet)?;  // line 100 — WSWaitQueue::push also checks capacity
```

`ensure_wait_queue_has_space` computes `capacity - elems_in_me` and rejects if zero.
`push_wait_packet` calls `WSWaitQueue::push` which also checks `ptr >= data.len()`.
The double-check is redundant — either `ensure_wait_queue_has_space` can be removed
or `push_wait_packet` should trust the caller.

**Severity:** 🟡 Medium

---

## 5. `get_queque_process` — Silent Failure Path

**File:** `src/t5connecta.rs` (lines 443–465)

```rust
if self.fback_queue.free_space()? > 0 {
    if WSQueueState::ElemIdIsBig != self.udp_queue.insert(ctr, &data_pack) {
        self.fback_queue.push(ctr, ctr_p)?;
        return Ok(PackAddedStatus::WasAdded);
    }
    return Ok(PackAddedStatus::UdpQueueCtrIsBig);  // packet not inserted anywhere!
}
Ok(PackAddedStatus::FbackQueueIsfull)
```

If `udp_queue.insert` returns `ElemIdIsBig`, the packet is **not inserted into any
queue**, yet the method returns `Ok(PackAddedStatus::UdpQueueCtrIsBig)` — a silent
failure with no error propagated. The caller has no way to know the packet was dropped.
Also: typo in function name ("queque" instead of "queue").

**Severity:** 🟡 Medium

---

## 6. `send_any_pack` — 70 Lines, Too Many Responsibilities

**File:** `src/t5packets.rs` (lines 482–549)

This function:
- Builds a `SendPlan`
- Resolves topology from tricky byte
- Computes free payload zone
- Calls `capped_real_payload_len`
- Calls `get_pack_len_and_is_fake` (external module `t5coon_d3_rand`)
- Mutates `self` fields
- Calls `paste_and_send`
- Returns `SendOutcome`

It takes `&mut self` and mutates internal state while doing all computation inline.
A 70-line function with 7+ distinct responsibilities is a candidate for extraction
into smaller, testable steps.

**Severity:** 🟡 Medium

---

## 7. `WSFbackQueue` and `WSUdpLike` — Duplicated Queue Interface

**File:** `src/t1queues.rs`

Both types implement identical methods with the same logic:

| Method | WSFbackQueue | WSUdpLike |
|--------|-------------|-----------|
| `free_space()` | `data.len() - ptr` | `data.len() - in_queue` |
| `is_empty()` | `ptr == 0` | `in_queue == 0` |
| `capacity()` | `data.len()` | `data.len()` |
| `push()` | `ptr >= data.len()` check + slot write + ptr update | same pattern |

The code is duplicated almost verbatim. A generic queue abstraction or shared trait
would eliminate this.

**Severity:** 🔴 High

---

## 8. `payload_sls` and `payload_sls_mut` — Mirror Duplication

**File:** `src/t1fields.rs` (lines 24–72)

```rust
pub fn payload_sls_mut<'a>(pack: &'a mut [u8], ...) -> Result<&'a mut [u8], WTypeErr>
pub fn payload_sls<'a>(pack: &'a [u8], ...) -> Result<&'a [u8], WTypeErr>
```

Identical body with only `&mut` vs `&` differing. A single generic method or a macro
would eliminate this.

**Severity:** 🟢 Low

---

## 9. Duplicate CRC Check Logic

**Files:** `src/t5pack_flds.rs` (lines 39–51) and `src/t1queues.rs` (lines 393–430)

Both functions perform the same CRC validation pattern:
1. Create closure `|data, out| crc.gen_crc(data, out)`
2. Call `set_get_head_crc(false, pack, topology, lbo)`
3. Check result

This is the same logic repeated in two different files.

**Severity:** 🟡 Medium

---

## 10. `WSUdpLike` Split Across Two `impl_ws_connection!` Blocks

**File:** `src/t1queues.rs`

The `WSUdpLike` struct has two separate `impl_ws_connection!` blocks (one starting at
line ~1200, another at ~1800+), each adding methods. This is consistent with finding #3 —
the same `impl_ws_connection!` fragmentation pattern appears within a single file.

**Severity:** 🟡 Medium

---

## 11. `get_all_pub_info_of_package` — 100+ Lines Monolith

**File:** `src/t5pack_flds.rs` (lines 26–122)

This function:
1. Validates head CRC
2. Reads packet length
3. Reads sender/receiver IDs
4. Reads connection ID
5. Reads TTL
6. Reads tricky byte
7. Truncates pack slice

100 lines doing seven distinct parsing steps sequentially. Each step could be a
separate function.

**Severity:** 🟡 Medium

---

## 12. `init_all_pack_to_send` — Mirror of `get_all_pub_info_of_package`

**File:** `src/t5pack_flds.rs` (lines 151–288)

Same seven-step pattern for **writing** packet fields:
1. Set head byte
2. Set IDs
3. Set length
4. Set counter
5. Set TTL
6. Set user fields
7. Set tricky byte
8. Encrypt
9. Set head CRC

288 lines total for this file, with `init_all_pack_to_send` being the second monolith.

**Severity:** 🟡 Medium

---

## 13. `WSWaitQueue` — Complex Linked-List Removal

**File:** `src/t1queues.rs` (lines ~1100–1350)

The `remove` method implements a doubly-linked list traversal with `prev_id` and
`next_id` fields. The logic is complex (150+ lines) for a simple "remove by key"
operation. The `get_removed_elem` helper alone is ~100 lines of linked-list navigation.

**Severity:** 🟡 Medium

---

## 14. `recv_data` — Multiple Responsibilities

**File:** `src/t5recv.rs` (lines 62–156)

This single method:
1. Destructures `ParsedPacket`
2. Validates counter and pack_type presence
3. Truncates packet slice
4. Creates deferred packet copy (for retry)
5. Calls `decrypt_incoming`
6. Handles defer-on-auth-failure
7. Reads head byte
8. Validates flags
9. Dispatches to `recv_fback_packet` or `recv_data_packet`
10. Checks gap in queue
11. Sets outcome fields
12. Returns outcome

12 distinct responsibilities in one function.

**Severity:** 🟡 Medium

---

## 15. `drain_udp_queue` / `drain_udp_queue_inner` — Buffer Pattern Duplication

**Files:** `src/t5recv.rs` (lines 326–364) and `src/t5connecta.rs` (lines 381–437)

Both methods follow the same reusable-buffer pattern:
```rust
let mut drained = std::mem::take(&mut self.prealoc_buf_xxx);
let result = self.inner(&mut drained, ...);
drained.clear();
self.prealoc_buf_xxx = drained;
result
```

This pattern is repeated in `resend_due_packets` as well. A generic helper could
elimify this boilerplate.

**Severity:** 🟢 Low

---

## 16. `get_tb` and `get_send_plan` — Indirect Duplication

**File:** `src/t5packets.rs` (lines 624–664)

`get_send_plan` calls `get_tb` which does:
```rust
if let Some(x) = &self.tricky_byter {
    Some(x.get_tricky_byte(pack_type, pack_ctr, m_ub))
} else {
    debug_assert!(self.tricky_byter.is_none());
    None
}
```

This `Option::is_some` + `.get()` + `debug_assert` pattern is repeated in multiple
locations throughout the codebase.

**Severity:** 🟢 Low

---

## 17. `add_two` — Magic Number

**File:** `src/t5conn_new.rs` (lines 428–434)

```rust
pub fn add_two(num: &mut u64) -> Result<(), String> {
    *num = num.checked_add(2).ok_or("...")?;
    Ok(())
}
```

Used in `send_data` (line 88) and `send_fback` (line 299) to advance counters by 2
(even/odd parity separation). The magic number `2` and the string error message are
duplicated in both callers. A constant `CTR_STEP = 2` would help.

**Severity:** 🟢 Low

---

## 18. `"pack len non correct"` — Repeated 15 Times in One File

**File:** `src/t1fields.rs` (15 occurrences)

The exact error string `"pack len non correct"` is used in 15 different functions:
`set_tricky_byte`, `set_get_head_crc`, `set_ttl`, `set_len`, `set_id_conn`,
`set_id_sender_and_recv`, `set_counter`. Each function repeats the same check:

```rust
if pack.len() <= encrypt_start_pos || pack.len() <= end {
    return Err(WTypeErr::LenSizeErr("pack len non correct".to_string()));
}
```

This is a code smell — a shared helper like `check_pack_len(pack, topology)` would
centralize the validation.

**Severity:** 🟡 Medium

---

## 19. `"pack len is less than tag_len"` — Duplicated Between `payload_sls` and `payload_sls_mut`

**File:** `src/t1fields.rs` (lines 31, 58)

Both functions use the identical error message and check:

```rust
// payload_sls_mut (line 31)
let end_pos = pack.len().checked_sub(topology.tag_len())
    .ok_or_else(|| WTypeErr::LenSizeErr("pack len is less than tag_len".to_string()))?;

// payload_sls (line 58)
let end_pos = pack.len().checked_sub(topology.tag_len())
    .ok_or_else(|| WTypeErr::LenSizeErr("pack len is less than tag_len".to_string()))?;
```

This confirms the mirror-duplication pattern: the entire body of both functions is
identical except for `&mut` vs `&`. A single generic function or a macro would
eliminate both error messages and the duplicated logic.

**Severity:** 🟢 Low

---

## 20. `"Calculated payload range is out of pack bounds"` — Duplicated Between `payload_sls` and `payload_sls_mut`

**File:** `src/t1fields.rs` (lines 41, 68)

Same mirror-duplication: both functions have:

```rust
let in_me = pack.get(start_pos..end_pos).ok_or_else(|| {
    WTypeErr::LenSizeErr("Calculated payload range is out of pack bounds".to_string())
})?;
```

This is the second duplicated error message in the same two functions, reinforcing
that a single generic implementation is the right fix.

**Severity:** 🟢 Low

---

## 21. `map_err(WTypeErr::WorkTimeErr)` — Blind Wrapping in 21+ Locations

**Files:** `src/t5connecta.rs`, `src/t1fields.rs`, `src/t5recv.rs`, `src/t5packets.rs`

The pattern `.map_err(WTypeErr::WorkTimeErr)` is used 21+ times across the codebase
to blindly convert `String`-returning functions into `WTypeErr`. In `t1fields.rs` alone,
`bytes_to_u64` and `u64_to_1_8bytes` are called with this wrapper 12+ times:

```rust
w1utils::bytes_to_u64(ttl_slice).map_err(WTypeErr::WorkTimeErr)?;
w1utils::u64_to_1_8bytes(temp, ttl_slice).map_err(WTypeErr::WorkTimeErr)?;
```

The wrapper discards the original `String` error message, replacing it with a
generic `WTypeErr::WorkTimeErr` that adds no context. Either:
- Wrap with context: `.map_err(|e| WTypeErr::WorkTimeErr(format!("{field}: {e}")))`
- Or change `bytes_to_u64` / `u64_to_1_8bytes` to return `WTypeErr` directly.

**Severity:** 🟡 Medium

---

## 22. `map_err(|error| WTypeErr::WorkTimeErr(format!("…: {error:?}")))` — Inconsistent Context

**Files:** `src/t5connecta.rs` (lines 166, 250, 253, 260)

Some callers add context to the error message, others don't:

```rust
// With context (line 166)
.wait_queue.push(ctr, p_order).map_err(|error| WTypeErr::WorkTimeErr(format!("wait_queue.push: {error:?}")))

// Without context (line 250)
.handshake.send().map_err(|error| WTypeErr::WorkTimeErr(format!("handshake.send: {error}")))?
```

The inconsistency makes debugging harder — sometimes the original error is preserved,
sometimes it's not. A convention (e.g., always include context) would help.

**Severity:** 🟢 Low

---

## Summary Table

| # | Problem | File(s) | Severity |
|---|---------|---------|----------|
| 1 | Three send methods — identical control flow | `t5connecta.rs` | 🔴 High |
| 2 | Three fill functions — duplicate validation | `t5packets.rs` | 🟡 Medium |
| 3 | `impl_ws_connection!` split across 4 files | 4 files | 🔴 High |
| 4 | Double capacity check | `t5connecta.rs` | 🟡 Medium |
| 5 | `get_queque_process` — silent failure | `t5connecta.rs` | 🟡 Medium |
| 6 | `send_any_pack` — 70 lines, too many responsibilities | `t5packets.rs` | 🟡 Medium |
| 7 | `WSFbackQueue` / `WSUdpLike` — duplicate queue interface | `t1queues.rs` | 🔴 High |
| 8 | `payload_sls` / `payload_sls_mut` — mirror duplication | `t1fields.rs` | 🟢 Low |
| 9 | Duplicate CRC check logic | `t5pack_flds.rs`, `t1queues.rs` | 🟡 Medium |
| 10 | `WSUdpLike` split across impl blocks | `t1queues.rs` | 🟡 Medium |
| 11 | `get_all_pub_info_of_package` — 100+ line monolith | `t5pack_flds.rs` | 🟡 Medium |
| 12 | `init_all_pack_to_send` — 140+ line monolith | `t5pack_flds.rs` | 🟡 Medium |
| 13 | `WSWaitQueue` — complex linked-list removal | `t1queues.rs` | 🟡 Medium |
| 14 | `recv_data` — 12 responsibilities in one function | `t5recv.rs` | 🟡 Medium |
| 15 | Drain buffer pattern duplicated 3 times | `t5recv.rs`, `t5connecta.rs` | 🟢 Low |
| 16 | `Option::is_some` + debug_assert pattern repeated | multiple | 🟢 Low |
| 17 | Magic number `2` for counter step | `t5conn_new.rs` | 🟢 Low |
| 18 | `"pack len non correct"` repeated 15 times | `t1fields.rs` | 🟡 Medium |
| 19 | `"pack len is less than tag_len"` duplicated in `payload_sls` / `payload_sls_mut` | `t1fields.rs` | 🟢 Low |
| 20 | `"Calculated payload range is out of pack bounds"` duplicated in `payload_sls` / `payload_sls_mut` | `t1fields.rs` | 🟢 Low |
| 21 | `map_err(WTypeErr::WorkTimeErr)` blind wrapping in 21+ locations | multiple | 🟡 Medium |
| 22 | Inconsistent error context wrapping | `t5connecta.rs`, `t1fields.rs` | 🟢 Low |

---

## Recommendations (Priority Order)

1. **Consolidate `impl_ws_connection!`** — merge all impl blocks into a single file or
   use `#[path = "..."]` includes to group related methods.
2. **Extract generic queue type** — `WSFbackQueue` and `WSUdpLike` share 80% of their
   interface. A single generic struct with type parameters for element and priority
   would eliminate hundreds of lines.
3. **Unify three send methods** — create a generic `send_from_source` method that takes
   a source enum and emptiness predicate.
4. **Break up monoliths** — `get_all_pub_info_of_package`, `init_all_pack_to_send`,
   and `send_any_pack` should each be split into 4–6 smaller functions.
5. **Fix silent failure** in `get_queque_process` — either return `Err` or document
   the semantics clearly.
6. **Centralize packet length checks** — extract a `check_pack_len(pack, topology)`
   helper to replace the 15+ occurrences of `"pack len non correct"` and
   `"pack len is less than tag_len"`.
7. **Fix mirror duplication** — `payload_sls` and `payload_sls_mut` should be a single
   generic function or a macro.
8. **Standardize error wrapping** — either always include context
   (`WTypeErr::WorkTimeErr(format!("{fn}: {e}")))`) or change low-level functions
   (`bytes_to_u64`, `u64_to_1_8bytes`) to return `WTypeErr` directly.
