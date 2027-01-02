# Overlay: `unsafe` and FFI

**Load this overlay for** any crate that needs `unsafe`: FFI bindings, firmware and
bare-metal crates (together with `embedded-no-std.md`), allocator or smart-pointer
implementations. A crate that does not load it stays on `unsafe_code = "forbid"`.

**The one override this overlay grants.** `unsafe_code` may be lowered from `forbid` to
`deny` in that crate's manifest. Every `unsafe` block, `unsafe fn`, `unsafe impl` and unsafe
attribute then carries `#[expect(unsafe_code, reason = "...")]` on the narrowest item, plus
a `// SAFETY:` comment justifying the invariant. Every other lint of the core profile stays
as it is. `undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`,
`unnecessary_safety_comment`, `unnecessary_safety_doc`, the pointer lints, and
`raw_borrows_via_references` all become live here.

**Miri runs on every such crate** where the target permits (core Section 12, and the
caveats below).

## Rules

### DO: Use `ptr::read_unaligned` (never `ptr::read` or `*ptr`) for multi-byte reads through raw pointers

Unlike x86, several targets do **not** guarantee that unaligned loads work -
RISC-V and some ARM configurations among them. Depending on the CPU, an
unaligned multi-byte load either traps and is emulated by an exception handler
(10-100x slower) or raises a misaligned-load fault and panics. Safe Rust never
produces unaligned loads because references are always aligned; the hazard
appears **only in `unsafe` code that casts a `*const u8` to
`*const u16`/`u32`/etc.**

```rust
// BAD: undefined behaviour on an alignment-strict target if
// buf.as_ptr().add(2) is not 2-aligned. `*const u16` deref and
// `ptr::read::<u16>` BOTH require T-alignment, and `&[u8]` is only 1-byte
// aligned. This compiles, runs on x86, and traps elsewhere.
let value: u16 = unsafe { *(buf.as_ptr().add(2) as *const u16) };
let value: u16 = unsafe { core::ptr::read(buf.as_ptr().add(2) as *const u16) };

// GOOD: when slice-to-array conversion is awkward (e.g. C FFI struct copy-out),
// `read_unaligned` is the unsafe escape hatch. It explicitly tolerates any
// alignment. SAFETY: comment must justify provenance and bounds.
// SAFETY: `buf` is &[u8; >=4] from a validated frame, `offset+2 <= len`.
let value: u16 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(2) as *const u16) };
```

Rules:

- **Prefer the safe idiom first.** For multi-byte reads out of `&[u8]` buffers, use
  `u16::from_le_bytes(...)` (or `from_be_bytes`) over a bounds-checked slice (core
  Section 4). Raw pointers are for the cases that idiom cannot express.
- If you must use raw pointers (FFI struct read-out, `repr(C)` overlay),
  use `core::ptr::read_unaligned` - never `ptr::read` or `*ptr` on a
  cast pointer.
- **Rust 1.98+ removed two former excuses for reaching into `unsafe` here.**
  If the goal was recovering a sub-slice's offset in its parent, use
  `subslice_range` / `substr_range`. If the goal was viewing a plain buffer as
  atomics, use `Atomic::from_mut_slice`. Both are in core Section 4 and are safe.
- This bug class is **invisible on x86 CI**. Unaligned loads succeed silently on
  host machines; the trap only fires on the target, so code review and this
  guideline are the primary defenses. Miri does not help either - it targets the
  host (core Section 12).
- Typical sites: multi-byte fields pulled out of `&[u8]` wire frames, image or
  header parsing over a streamed buffer, packet-length prefixes read from a
  receive buffer, and any FFI boundary where C writes into Rust-owned memory.
- `bytemuck::pod_read_unaligned` is a safe wrapper for `Pod` types if you
  want zero `unsafe`; pulling the dep in is acceptable when the parsing
  surface area grows.

### DON'T: Match a union field in the same pattern as its tag (Rust 1.99 release notes)

Applies only to crates that permit `unsafe` (reading a union field is
`unsafe`); under `unsafe_code = "forbid"` it is unrepresentable.

The Rust Reference used to *recommend* matching a C-style tagged union's tag
and payload in a single pattern. It now
[warns against exactly that](https://github.com/rust-lang/reference/pull/2303):
the order in which subpatterns are tested is unspecified, so "a union field
named in a pattern may be read even when the pattern as a whole does not
match". With an or-pattern on the tag, rustc really does read the field first
([rust#158387](https://github.com/rust-lang/rust/issues/158387)) - undefined
behaviour whenever the field does not hold a valid value of its type.

```rust
#[repr(u8)]
#[derive(Clone, Copy)]
enum Tag { Integer1, Integer2, Float }

#[repr(C)]
#[derive(Clone, Copy)]
union Data { integer: i64, float: f32 }

#[repr(C)]
#[derive(Clone, Copy)]
struct Value { tag: Tag, data: Data }

// BAD: tag and union field in one pattern. `data.integer` may be read before
// (or without) the tag test. Compiles with no warning.
fn is_integer_zero(v: Value) -> bool {
    unsafe { matches!(v, Value { tag: Tag::Integer1 | Tag::Integer2, data: Data { integer: 0 } }) }
}
```

```rust
// GOOD: test the tag, then read the field inside the matched arm.
fn is_integer_zero(v: Value) -> bool {
    match v.tag {
        // SAFETY: Integer1/Integer2 values are always constructed with `data.integer`.
        Tag::Integer1 | Tag::Integer2 => unsafe { v.data.integer == 0 },
        Tag::Float => false,
    }
}
```

Rules:

- Never name a union field in a pattern that also tests its discriminant -
  including `matches!`, `if let`, `let ... else`, and nested struct patterns.
  Match on the tag; read the field in the arm.
- No rustc or Clippy lint catches this; the BAD form compiles warning-free on
  1.99. It is a review rule. Miri (core Section 12) catches the resulting UB in
  host-testable code.
- Typical sites: hand-written mirrors of C structs (`struct { int kind; union
  { ... } u; }`), wrappers over `bindgen` output, protocol overlays.

### DO: Hand owned allocations across raw pointers with `into_non_null` / `into_parts` - never "unleak" (Rust 1.99+)

Applies only to crates that permit `unsafe` (FFI, firmware). Under
`unsafe_code = "forbid"` none of this is reachable.

Rust 1.99 stabilized `Box::into_non_null` / `Box::from_non_null` and
`Vec::into_parts` / `Vec::from_parts`, and in the same release
[changed the `Box::leak` documentation](https://github.com/rust-lang/rust/pull/160323)
to warn against reconstructing ("unleaking") a `Box` from the reference that
`leak` returns: it "is only possible if the allocator is `Global`, and even
then it is a grey area ... many seemingly harmless ways of doing it are
undefined behavior". The release announcement applies this to every `leak`
function in `std` (`Vec::leak`, `String::leak`, ...).

```rust
// BAD: an `unsafe` block for something the type system already guarantees.
// Clippy 1.99 `nonnull_unchecked_on_box_ptr` (complexity, so denied by
// `clippy::all = "deny"`) suggests exactly the rewrite below.
let p: NonNull<Ctx> = unsafe { NonNull::new_unchecked(Box::into_raw(ctx)) };

// BAD: leak now, free later. "Unleaking" is the grey area the docs tell you to
// avoid - for Box, Vec, and String alike.
let r: &'static mut Ctx = Box::leak(ctx);
// ... later ...
drop(unsafe { Box::from_raw(r) });

// GOOD: memory that will be freed travels as an owning pointer and comes back
// exactly once.
let p: NonNull<Ctx> = Box::into_non_null(ctx);
// ... hand `p` to C as the callback context ...
// SAFETY: `p` came from Box::into_non_null and is reconstructed exactly once.
let ctx = unsafe { Box::from_non_null(p) };

// GOOD: a Vec buffer whose ownership crosses FFI (C keeps it until it calls
// back into Rust to release it)
let (ptr, len, cap) = buf.into_parts();
let raw: *mut u8 = ptr.as_ptr();
// ... hand `raw`, `len`, `cap` to C; C hands all three back unchanged ...
// SAFETY: the parts came from Vec::into_parts of this Vec<u8>; if C
// initialized more elements, pass that new length (<= cap) instead of `len`.
let buf = unsafe { Vec::from_parts(ptr, len, cap) };
```

Rules:

- `Box::leak` / `Vec::leak` / `String::leak` only for allocations that live
  until the process exits. If anything will ever free the memory, use
  `into_non_null` / `into_parts` (or `into_raw`) instead.
- `into_non_null` / `into_parts` are for **ownership transfer**. For a
  synchronous call where Rust keeps ownership (C only reads, or fills the
  buffer before returning), transfer nothing: pass `buf.as_mut_ptr()` or
  `buf.spare_capacity_mut()`, then `set_len` the initialized count.
- Reconstruct exactly once, with the matching constructor. A second
  `from_non_null` / `from_parts` on the same pointer is a double free.
- `Vec::from_parts` needs the global allocator, the **same** alignment,
  allocation size (`size_of::<T>() * capacity`) and capacity the pointer was
  allocated with, and `len` initialized elements. Do not use it to reinterpret
  `Vec<u16>` as `Vec<u8>` (the docs call that out); reinterpret a *view* with
  `NonNull::slice_from_raw_parts` instead.
- MSRV: these are 1.99 APIs; `nonnull_unchecked_on_box_ptr` is MSRV-aware and
  stays quiet until `rust-version` reaches 1.99.
- Rust 1.100 made `Box` and `Vec` generic over custom allocators. A buffer from a non-`Global`
  allocator is rebuilt only with the `_in` constructors (`Box::from_raw_in`,
  `Box::from_non_null_in`, `Vec::from_parts_in`, `Vec::from_raw_parts_in`) and the **same**
  allocator; the allocator-less constructors assume `Global`.

### DO: Implement `Allocator` only against its whole contract (Rust 1.100+)

Rust 1.100 stabilized `core::alloc::Allocator` for `Vec` and `Box` (`Vec::new_in`,
`Box::new_in`). `unsafe impl Allocator` is an unsafe item, so it lives only in crates that load
this overlay. The core's rule still applies: an arena keeps freed memory alive, so secrets keep
value-attached zeroization (core Section 10).

The trait's `# Safety` section, condensed:
- a block stays valid until it is deallocated or invalidated, including through allocator
  equivalences (clones) the implementor controls;
- blocks are wholly disjoint, and for a block at `p` of size `n`, `p as usize + n <=
  usize::MAX`;
- **no allocating or deallocating method may unwind**, and neither may dropping the
  allocator: no `panic!`, `expect` or indexing inside them;
- the allocator never reads, writes or frees memory that is currently allocated to the user;
- layouts are respected, zeroing methods zero, and a failed reallocation leaves the old block
  valid.

Rules:
- Implement it on `&Arena`, a ZST or a smart pointer, never on a movable owning type. The docs:
  "an allocator of the type `MyAlloc([u8; N])` cannot be soundly created without being pinned
  or otherwise immovable".
- Every method carries a `// SAFETY:` comment naming the clauses it relies on, and the
  allocator has a Miri test (core Section 12).
- Only `Vec` and `Box` accept custom allocators on stable 1.100; `String`, `Rc`, `Arc` and
  the other collections do not.

### DO: Conjure zero-sized values with `conjure_zst` inside a `const` block (Rust 1.100+)

`core::mem::conjure_zst::<T>()` is the sanctioned way to create a value of a zero-sized type
when no safe constructor (`Default`, a literal) is available. It replaces `mem::zeroed()`,
`MaybeUninit::uninit().assume_init()` and `transmute(())` for ZSTs.

```rust
// SAFETY: `Marker` is an inhabited ZST with no safety invariant: it is not a token
// that proves some state was established.
let marker: Marker = const { unsafe { core::mem::conjure_zst::<Marker>() } };
```

- Its `# Safety`: `T` must be inhabited (never `!` or an empty enum), and the value must not
  violate any safety invariant of `T`. Never conjure a capability or proof token from another
  crate (a lock-held marker, an initialization witness).
- It panics when `size_of::<T>() != 0`. Inside a `const` block that panic is a compile error
  (E0080), reported by `cargo build` / `cargo test`, not by `cargo check` / `cargo clippy`.

### Rust 1.100 notes for unsafe code

- `UnsafeCell::replace`, `UnsafeCell::as_ref_unchecked` and `UnsafeCell::as_mut_unchecked`
  replace `&*cell.get()` / `&mut *cell.get()` and a manual `ptr::replace`. The safety
  obligations are unchanged (no live aliasing reference, no data race); the raw-pointer step
  disappears.
- `dropping_references`, `dropping_copy_types` and `undropped_manually_drops` now also check
  `ptr::drop_in_place`.
- `aligned_fields_in_packed` (deny-by-default, formerly a hard error) flags a `repr(C, align)`
  type nested in a `repr(C, packed)` type, whose layout is not always C-compatible. Treat a
  hit as a layout bug in the FFI mirror.
- `x86_softfloat_sse` (new) and `aarch64_softfloat_neon` (now deny) are future-incompatibility
  lints for soft-float targets. Do not lower them.
- `extern "custom"` is stable: a function with a custom ABI must be `#[unsafe(naked)]` and
  `unsafe`, has no parameters or return type, and cannot be called from Rust. Use it only for
  entry and interrupt stubs; each one is an unsafe item under this overlay's rules.

### DO: Treat a C-variadic definition as an FFI trust boundary (Rust 1.99+)

Applies only to FFI / firmware crates that permit reviewed `unsafe` -
normally `unsafe_code = "deny"` plus a per-item
`#[expect(unsafe_code, reason = "...")]` (see the header of this overlay). A C-variadic
definition must be an `unsafe extern "C"` (or `"C-unwind"`) fn, so under
`unsafe_code = "forbid"` it is rejected.

Rust 1.99 lets Rust *define* C-variadic functions, not just call them. The
callee cannot know how many arguments it received, or of which types; reading
one too many, or with the wrong type, is undefined behaviour - the same bug
class as a C `printf` format-string attack. Nothing but the function's
`# Safety` contract stands between the caller and that UB.

```rust
use core::ffi::{CStr, VaList, c_char, c_int};

unsafe extern "C" {
    fn vsnprintf(buf: *mut c_char, size: usize, fmt: *const c_char, ap: VaList<'_>) -> c_int;
}

// BAD: re-implements printf in Rust. Any mistake in this parser - `%%`, `%ld`,
// `%f` promotion, a format with more conversions than the caller passed -
// becomes an out-of-contract `next_arg` read: UB.
unsafe extern "C" fn log_cb(c_level: c_int, fmt: *const c_char, mut args: ...) {
    let fmt = unsafe { CStr::from_ptr(fmt) }.to_bytes();
    for pair in fmt.windows(2) {
        if pair == b"%d" { let n = unsafe { args.next_arg::<c_int>() }; /* ... */ }
        if pair == b"%s" { let s = unsafe { args.next_arg::<*const c_char>() }; /* ... */ }
    }
}
```

```rust
// GOOD: implementing a C-mandated printf-style callback. Forward the VaList to
// C, which applies its own promotion rules, into a bounded buffer.
/// # Safety
/// Same contract as C `printf`: `fmt` is a valid NUL-terminated format string
/// whose conversions match the variadic arguments.
unsafe extern "C" fn log_cb(c_level: c_int, fmt: *const c_char, args: ...) {
    let mut buf: [c_char; 512] = [0; 512];
    // SAFETY: `buf` is valid for `buf.len()` bytes; `fmt`/`args` are the caller's contract.
    let written = unsafe { vsnprintf(buf.as_mut_ptr(), buf.len(), fmt, args) };
    if written < 0 {
        return;
    }
    // SAFETY: vsnprintf NUL-terminates within `size` when size > 0.
    let msg = unsafe { CStr::from_ptr(buf.as_ptr()) };
    tracing::info!(c_level, message = %msg.to_string_lossy(), "c library log");
}
```

Rules:

- Define a C-variadic fn only to implement a signature C dictates (callbacks,
  symbol shims). Rust-to-Rust APIs take slices or fixed parameters.
- The `# Safety` section states how many arguments, of which C types, and who
  guarantees it. The count comes from a fixed parameter or from a format
  string that **C** interprets - never from data that arrived over the network.
- Never hand-parse a format string to drive `next_arg`; forward the `VaList` to
  the C `v*` function, and only to bounded ones (`vsnprintf`, never `vsprintf`).
  This does not make a format string attacker-proof - the C library must still
  never pass untrusted data as `fmt` - it only avoids adding a second parser.
- Read only the documented C types: `c_int`, `c_long`, `c_longlong`, their
  unsigned forms, `c_double`, raw pointers. `VaArgSafe` rejects promoted types
  (`i8`, `i16`, `f32`, ...) at compile time; `i32`/`usize` impls exist but the
  docs say not to rely on them; `i128`/`u128` are unstable in 1.99; the trait
  itself cannot be named on stable, so generic readers are impossible.
- Treat the formatted output as untrusted text: log it as a structured field
  (core Section 10), never as a format string or a raw log line.
- `VaList::clone` is `va_copy`, drop is `va_end`. Never `mem::forget` a
  `VaList` (already denied by `mem_forget`).
- Availability: definitions are rejected on `bpf` and `spirv` and still unstable
  on `avr`, `msp430`, `m68k`, `sparc`, `riscv32e-unknown-none-elf`, and custom
  `target.json` targets - firmware crates there cannot use this yet.
- Defining a variadic libc name (e.g. `open`) is symbol interposition - see
  "Runtime Symbol Definition Lints" (below).

### DON'T: Call `Pin::new_unchecked` on a custom pointer type unless it upholds the `PinSafePointer` contract (Rust 1.99)

Applies only to unsafe-library crates that implement smart pointers or expose
pinning APIs. Ordinary `Box::pin`, `pin!`, `Pin<Box<T>>`, and `Pin<&mut T>` use
is unaffected.

Rust 1.99 tightened the safety contract of `Pin::new_unchecked`
([PR #156935](https://github.com/rust-lang/rust/pull/156935)): the pointer type
`Ptr` "must abide by the safety requirements" of the `PinSafePointer` trait. The
trait itself is unstable (`pin_coerce_unsized_trait`), so stable code cannot
implement it - but its requirements still bind every custom `Ptr` you pass to
`Pin::new_unchecked`:

- `deref` / `deref_mut` always return the same object, and unsizing or dynamic
  dispatch never changes its concrete type;
- `DerefMut::deref_mut` and the pointer's `Drop` behave as if they received
  `Pin<&mut Self>` - they never move out of the pointee (no `swap`, no `take`);
- if the pointer treats `&Ptr` as evidence that the pointee is unpinned (as
  `Arc::get_mut` does), it must not treat the `&self` passed to `Clone`,
  `Debug`, `Display`, or `Pointer` as such evidence;
- `Clone` returns a value that is sound to re-pin: cloning a `Pin<Ptr>` passes
  the clone straight to `Pin::new_unchecked`.

Audit all of those impls together before exposing an unsafe pin constructor for
a custom pointer type; otherwise expose none and let callers use `Box::pin` /
`pin!`.

### Runtime Symbol Definition Lints (Rust 1.98+, extended in 1.99)

Rust 1.98 added two lints that check definitions of symbols the standard
library itself calls: the `core` runtime symbols `memcpy`, `memmove`,
`memset`, `memcmp`, `bcmp`, and `strlen`. **Rust 1.99 extended them to the
POSIX symbols `open`, `read`, `write`, `close`, `malloc`, `realloc`, `free`,
and `exit`**, checked whenever `std` is linked on a Unix-like target
([PR #158522](https://github.com/rust-lang/rust/pull/158522)). Rust 1.98 also
added a lint for `core::ffi::c_void` used as a return type.

| Lint | Default | In `warnings` group? | Covered by `-D warnings` / `build.warnings`? |
|------|---------|----------------------|-----------------------------------------------|
| `invalid_runtime_symbol_definitions` | **deny** | **no** | n/a - already error-level |
| `suspicious_runtime_symbol_definitions` | warn | yes | yes |
| `c_void_returns` | warn | yes | yes |

Sources: [PR #155521](https://github.com/rust-lang/rust/pull/155521),
[PR #158522](https://github.com/rust-lang/rust/pull/158522),
[PR #156379](https://github.com/rust-lang/rust/pull/156379).

**They check signatures; they do not ban the symbols.**

- `invalid_runtime_symbol_definitions` fires on a significant mismatch - wrong
  ABI, variadic-ness, argument count, or missing return type
  (`#[unsafe(no_mangle)] pub extern "C" fn free() {}` is an error on 1.99).
- `suspicious_runtime_symbol_definitions` fires on near misses such as a wrong
  pointee type (`write(fd, *mut f32, len)`).
- A **signature-compatible** definition is not linted at all. A correctly
  typed `#[unsafe(no_mangle)] pub unsafe extern "C" fn malloc(..)` - or, now
  that Rust can define C-variadic functions (above), `open(path, flags, ...)` -
  compiles silently and replaces the libc symbol **for the whole process**,
  including every call `std` itself makes. That is how
  `#[no_mangle] fn open() {}` makes `cargo test` hang.

Rules:

- Never define these symbols in a crate that links `std`. To replace the
  allocator use `#[global_allocator]`, not a `malloc` definition. An
  `LD_PRELOAD`-style interposer is its own reviewed `cdylib`, never part of an
  application or library crate.
- `no_std` / firmware crates that must provide `memcpy`/`memset` keep the exact
  C signature and a `// SAFETY:` comment; the lints then confirm the signature
  instead of blocking the build.

These matter mainly for `no_std` / firmware crates and anything doing FFI.
Pure-Rust server crates with `unsafe_code = "forbid"` will never trip them:
exporting an unmangled symbol needs an unsafe attribute, which that setting
rejects (Rust 1.98+, core Section 9). Note the same `warnings`-group asymmetry
documented for `linker_messages` in core Section 9: `invalid_runtime_symbol_definitions`
is deny-by-default and sits **outside** the `warnings` group, so its level must
be changed explicitly rather than via a blanket warnings policy.

### Unsafe attributes (extends core Section 9, "Crate-level safety lints")

- Embedded / FFI relevance: `#[unsafe(link_section)]` and
  `#[unsafe(no_mangle)]` are common in bare-metal code for placing data in
  specific memory regions and for exporting interrupt/entry symbols. Such crates
  should be on `unsafe_code = "deny"` (not `forbid`) precisely so these
  attributes remain expressible with a `// SAFETY:` justification.

### Miri for unsafe and FFI crates (extends core Section 12, "Miri caveats")

- **FFI support is experimental and incomplete.** Miri added partial FFI via
  `-Zmiri-native-lib` (Unix-only, 2024-2025). It can pass integer/pointer
  arguments to C functions and trace some memory accesses, but does NOT
  support function pointers passed to C, memory allocated by C and returned
  to Rust, or non-Unix hosts. A crate calling into a C TLS or codec library
  *might* work for narrow cases but should not be assumed to. Treat FFI-heavy
  crates as Miri-untested unless someone has explicitly validated the specific
  call pattern.

`cargo-careful` (`cargo install cargo-careful`) is an intermediate option
that enables extra debug checks in std without Miri's interpreter overhead.
It supports FFI but catches a narrower class of bugs. Optional, not
required.

## Checklist (in addition to the core checklist)

- [ ] `unsafe_code = "deny"` (never lower) with `#[expect(unsafe_code, reason = "...")]` and a `// SAFETY:` comment on every unsafe item
- [ ] Multi-byte reads through raw pointers use `ptr::read_unaligned`; the safe `from_{le,be}_bytes` idiom used wherever it can express the read
- [ ] No `std`-linked crate defines `memcpy`-family or (Rust 1.99+) POSIX `open`/`read`/`write`/`close`/`malloc`/`realloc`/`free`/`exit` symbols; `invalid_runtime_symbol_definitions` (deny, NOT in the `warnings` group) is a signature check, not a ban - compatible definitions compile silently
- [ ] (unsafe crates) No union field named in the same pattern as its tag - match the tag, read the field in the arm (Reference change recorded in the Rust 1.99 notes)
- [ ] (unsafe crates) Memory that will be freed crosses raw pointers via `Box::into_non_null` / `Vec::into_parts` (Rust 1.99+) and is rebuilt exactly once; no `leak` + `from_raw` "unleaking"
- [ ] (FFI crates) Every C-variadic definition (Rust 1.99+) implements a C-mandated signature, documents argument count/types in `# Safety`, reads only C types, and forwards formats to bounded C `v*` functions instead of parsing them in Rust
- [ ] (unsafe-library crates) Any custom pointer type passed to `Pin::new_unchecked` is audited against the `PinSafePointer` contract (Rust 1.99); otherwise no unsafe pin constructor is exposed
- [ ] (allocator crates) Every `unsafe impl Allocator` sits on `&Arena`, a ZST or a smart pointer, never unwinds, carries per-method `// SAFETY:` comments and a Miri test; non-`Global` buffers are rebuilt only with the `_in` constructors and the same allocator (Rust 1.100+)
- [ ] (unsafe crates) ZST values created with `const { unsafe { conjure_zst::<T>() } }` and a `// SAFETY:` naming both preconditions, never `mem::zeroed` / `assume_init` / `transmute(())`, never for another crate's token types (Rust 1.100+)
- [ ] (FFI crates) No `aligned_fields_in_packed` hit lowered; `extern "custom"` used only for naked entry/interrupt stubs (Rust 1.100+)
- [ ] `cargo +nightly miri test` runs on every host-testable module with `unsafe`; FFI-heavy paths recorded as Miri-untested unless validated
