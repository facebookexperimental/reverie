/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Source guard #2 (since W1 K1): one unit test that reads every module
//! of this crate as text and checks where the calls that can kill,
//! detach, wait on, raw-ptrace, single-step or call by number a thread
//! may appear, and that no module can rename, hide or bring in such a
//! call past the scan.
//!
//! The rules, over every module the crate declares:
//! - the kill and detach tokens (`KILL`) appear only in `owned.rs` and
//!   `remote/seams.rs`;
//! - the wait tokens (`WAIT`) only in `owned.rs`, `tracee.rs` and
//!   `remote/seams.rs`;
//! - the raw ptrace tokens (`PTRACE`; a numeric request, 8 to kill or
//!   17 to detach, needs one) only in `tracee.rs`, `owned.rs` and
//!   `remote/seams.rs`;
//! - the single-step token (`STEP`) only in `tracee.rs` (the trait and
//!   its implementations), and exactly `CHECKED_STEP` times in
//!   `remote/checked.rs` (the checked seam's forwarding method and its
//!   table test); `remote.rs` holds none, because it runs each original
//!   instruction to a planted int3 (I11's one counted path is pinned by
//!   the plant rule instead);
//! - the libc call-by-number token (`SYSCALL`) only in
//!   `remote/seams.rs`, and exactly once in `exec.rs` (its CET
//!   shadow-stack status probe, pinned at `EXEC_SYSCALL`);
//! - `IMPORT`: no module imports from libc by group, by glob or under
//!   another crate name, so no import can rename a listed call;
//! - `INCLUDE`: no module brings in text by a path attribute (plain or
//!   inside `cfg_attr`), by the textual include macro, or by that macro
//!   renamed;
//! - `EXTERN`: no module declares a foreign block or a link name,
//!   except `exec.rs`'s pinned ones (`EXEC_EXTERN`);
//! - `ASM`: no module holds inline or global assembly, or the assembly
//!   macro renamed, except `exec.rs`'s pinned three (`EXEC_ASM`): a raw
//!   syscall instruction needs one, and would pass every rule above;
//! - `MACRO`: no module defines a local macro, which could assemble any
//!   token from pieces;
//! - `DYNAMIC`: no module looks a symbol up at run time;
//! - `o1.rs`, the independent O1 oracle, holds the kill, wait and raw
//!   ptrace groups at exactly its pinned counts (`O1_KILL`, `O1_WAIT`,
//!   `O1_PTRACE`);
//! - W1 K1': the plant call exactly once in
//!   `remote.rs` (`PLANT`); a raw `/proc/<pid>/mem` open only in
//!   `tracee.rs` (`PROCMEM`); no discarded memory result anywhere
//!   (`SWALLOW`); the one unchecked owned-child exit in `owned.rs`
//!   (`ESCAPE`); the EXITKILL option and its one use in `remote.rs`
//!   (`EXITKILL`, `OWNED_OPTIONS`); no std `Child` wait outside the
//!   oracle's pinned two (`CHILD_WAIT`); `owned.rs`'s two pidfd raw
//!   syscalls (`OWNED_SYSCALL`); the engine's one release call and one
//!   finish call on an owned child, each pinned in `remote.rs`
//!   (`RELEASE_REAPED`, `OWNED_FINISH`); and exact-text pins
//!   (`PINNED_TEXT`): the custody's drop link, the pidfd kill, the two
//!   memory-classifier call sites, and `exec.rs`'s three assembly items,
//!   two foreign blocks and one call by number, each present exactly
//!   once, so an edit inside one is caught even when no count moves;
//! - `TRANSLATOR`: the translator's modules name only one another and a few
//!   `std` paths, so none of them can name a module that drives a process;
//! - the modules the scan reads are exactly the modules the crate
//!   declares: `lib.rs` plus every file module (`mod NAME;`, a raw
//!   identifier included) that any scanned file declares, so a new
//!   module cannot escape the scan.
//!
//! What it proves, and what it does not. The scan reads
//! rustfmt-formatted source as text; it is not a parser. Each token is
//! counted twice, and the larger count wins: in the text as written,
//! and in the file's canonical token text (`lex`) plus its mentions in
//! the file's comments. The canonical text is the file in Rust's
//! lexical context with every comment and every character Rust lexes as
//! whitespace dropped, each raw identifier's prefix dropped, literals
//! kept as written, and, where two identifier characters would
//! otherwise touch, one space where whitespace was, or where comments
//! alone were a join that a token matches as a space or as nothing
//! (`Sym::Join`, a symbol of its own, so no source character can read
//! as one); each token is matched in the same spelling
//! (`canonical_token`). So, in source rustc lexes, no comment, no
//! whitespace (non-ASCII included) and no raw-identifier spelling
//! splits or hides a listed token, alone or combined; two identifiers
//! apart are never fused (a comment alone between them also matches
//! as nothing, which can only add a match); a stray `/*` in a literal
//! opens no comment; and a mention in a comment is counted beside the
//! code, never in place of it. It catches the
//! listed spellings; every libc import form that could rename them;
//! every foreign block, every inline or global assembly and every
//! textual include; every renaming import of the assembly or include
//! macro; every local macro; a run-time symbol lookup through the three
//! dynamic-loader calls; every kill by libc's queued-signal call and
//! every reap through libc's wait family, the import form included; and
//! every raw-identifier module. A change inside `o1.rs`'s or
//! `remote.rs`'s existing items that keeps the pinned count is not
//! caught; those files hold no raw syscall instruction and no foreign
//! block. Out of its reach, by name:
//! - spawning a kill program, or any program, through
//!   `std::process::Command`;
//! - symbol resolution by other means: `dl_iterate_phdr`, an ELF walk
//!   of `/proc/self/maps`, or arithmetic on a permitted libc function
//!   pointer;
//! - wrappers in other crates;
//! - raw machine bytes executed through the crate's own exec path (the
//!   translator emits and runs guest code by design);
//! - a method or trait that a module outside `TRANSLATOR` gives a translator
//!   type: the translator can call it without naming that module.
//!
//! Every token and every planted or pinned text is built with
//! `concat!`, so this file holds no token literally, and it is scanned
//! like every other module. The checking logic is one function over
//! (file, text) pairs, so the test runs it on planted inputs before it
//! runs it on the crate.

use std::collections::BTreeSet;

/// The kill and detach tokens. The libc kill path is the third: the
/// planted inputs name it as `KILL[2]`.
const KILL: &[&str] = &[
    concat!("PTRACE_", "KILL"),
    concat!("PTRACE_", "DETACH"),
    concat!("libc::", "kill"),
    concat!("SYS_", "tkill"),
    concat!("SYS_", "tgkill"),
    concat!("tg", "kill("),
    concat!("pidfd_", "send_signal"),
    concat!("libc::", "tgkill"),
    concat!("libc::", "sigqueue"),
];

/// The wait call tokens. The waitpid call is the first: the planted
/// inputs build their wait calls from `WAIT[0]`. (No token is spelled
/// out in a comment here: the file is scanned too.)
const WAIT: &[&str] = &[
    concat!("wait", "pid("),
    concat!("wait", "4("),
    concat!("wait", "id("),
];

/// The libc path prefix of the whole wait family, so an import or a
/// function pointer of any of them is caught too. It is its own rule,
/// pinned apart from the call tokens, so each pin counts reaps in one
/// spelling and a trade between spellings breaks both.
const WAIT_PATH: &[&str] = &[concat!("libc::", "wait")];

/// The raw ptrace tokens, as paths without the call's parenthesis, so
/// an import or a function pointer is caught too.
const PTRACE: &[&str] = &[concat!("libc::", "ptrace"), concat!("nix::sys::", "ptrace")];

/// The single-step token.
const STEP: &[&str] = &[concat!("single_", "step(")];

/// The libc call-by-number token, as a path, so an import is caught
/// too. A call by number through libc (the kill, thread-kill, ptrace,
/// wait4 or waitid numbers, ...) needs it, and would pass every kill,
/// wait and ptrace rule. The other route to a call by number, a raw
/// syscall instruction, needs assembly, which `ASM` forbids outside
/// `exec.rs`'s pinned items. (This comment names no token: the file is
/// scanned too.)
const SYSCALL: &[&str] = &[concat!("libc::", "syscall")];

/// The libc import forms that could rename a listed call: a group, a
/// glob, and the crate under another name.
const IMPORT: &[&str] = &[
    concat!("libc::", "{"),
    concat!("libc::", "*"),
    concat!("libc ", "as"),
];

/// The textual include routes: the path attribute (plain, or inside
/// `cfg_attr` after its predicate, in any layout: the canonical text
/// joins rustfmt's vertical form of a long `cfg_attr` too), the include
/// macro with any of its three delimiters, and that macro renamed by
/// import. The second form also reads as an include a named format
/// argument `path = ...` after a comma; that fails closed: rename it.
const INCLUDE: &[&str] = &[
    concat!("#[", "path"),
    concat!(", path", " ="),
    concat!("include", "!"),
    concat!("include", " as"),
];

/// The foreign-block tokens. Edition 2024 requires every foreign block,
/// of every ABI, to be marked unsafe, so the first token covers them
/// all; the second is a link name, which renames a foreign symbol.
const EXTERN: &[&str] = &[concat!("unsafe ", "extern"), concat!("link_", "name")];

/// The assembly tokens: the macro (global assembly included) and the
/// macro renamed by import (the global and naked forms included).
const ASM: &[&str] = &[concat!("as", "m!"), concat!("asm", " as")];

/// A local macro definition.
const MACRO: &[&str] = &[concat!("macro_", "rules")];

/// The run-time symbol lookups.
const DYNAMIC: &[&str] = &[
    concat!("dl", "sym"),
    concat!("dl", "vsym"),
    concat!("dl", "open"),
];

// `owned.rs`'s pinned count of the raw syscall token (W1 K1'): exactly
// its two pidfd calls, `pidfd_open` at spawn and the kill through the
// pidfd. Nothing else may enter.
const OWNED_SYSCALL: usize = 2;

/// The plant call (W1 I11 at the new base): the one
/// original-step path, pinned at exactly one site in remote.rs.
const PLANT: &[&str] = &[concat!("planted::", "plant(")];

/// Tracee resume call sites outside `tracee.rs`, pinned by exact count so no
/// unreviewed native or syscall resume can enter the engine silently.
const CONT: &[&str] = &[concat!(".co", "nt(")];
const CONT_SYSCALL: &[&str] = &[concat!("cont_", "syscall(")];

/// A raw `/proc/<pid>/mem` open (W1 K1'): code writes go
/// through the tracee's `write_code`, the only place that opens it.
const PROCMEM: &[&str] = &[concat!("/", "mem\"")];

/// A discarded memory result (W1 K1', crate-wide):
/// a memory error is never thrown away.
const SWALLOW: &[&str] = &[
    concat!("let _ = ", "write_mem("),
    concat!("let _ = ", "write_code("),
    concat!("let _ = ", "read_mem("),
];

/// An exit from an owned child with no kill and reap (W1 K1'):
/// exactly the one `release_without_reap` in owned.rs.
const ESCAPE: &[&str] = &[concat!("Manually", "Drop"), concat!("mem::", "forget")];

/// The translator: `engine` and every module it names, closed under naming.
/// None of them reaches a process, a file or the kernel.
const TRANSLATOR: &[&str] = &[
    "decode",
    "engine",
    "fixtures",
    "pcmap",
    "refuse",
    "state",
    "translate",
    "types",
];

/// The words a path out of a translator module must start with (this crate's
/// own name is one in test builds, through the self dev-dependency), each with
/// the texts that may hold it besides `crate::<translator module>::`. Any other
/// use is a violation: a glob, a group, a rename and an outer `super` included.
const TRANSLATOR_WORDS: &[(&str, &[&str])] = &[
    ("crate", &["(crate)"]),
    ("super", &["mod tests{use super::*;"]),
    ("std", &["std::collections::", "std::error::", "std::mem::"]),
    ("libc", &[]),
    (concat!("liteinst", "_jit"), &[]),
];

/// The EXITKILL option and its one use at the owned spawn (W1 K1').
/// o1.rs and tracee.rs (the oracle's and the test-seams
/// attach's own requests) may name the option freely.
const EXITKILL: &[&str] = &[concat!("PTRACE_O_", "EXITKILL")];
const OWNED_OPTIONS: &[&str] = &[concat!("set_options(", "OWNED_PTRACE_OPTIONS)")];

/// A `Child::wait` on a std handle (W1 K1'): after a raw
/// reap it could wait on a free pid. owned.rs holds none. o1.rs, the
/// independent oracle, keeps its two at exactly this count (its own
/// spawned child, reaped by its own waitpid first).
const CHILD_WAIT: &[&str] = &[concat!("child.", "wait(")];
const O1_CHILD_WAIT: usize = 2;

/// The engine's two ways to end an owned child (W1 K1'): the
/// release after the engine's own reap, and the finish the custody's
/// drop decides. Both are crate-visible, so each is pinned at its one
/// call site in remote.rs; owned.rs defines them; no other module may
/// name either. (This comment names neither token: the file is scanned
/// too.)
const RELEASE_REAPED: &[&str] = &[concat!("release_", "reaped(")];
const OWNED_FINISH: &[&str] = &[concat!(".finish(", "crate::owned::")];

/// The checked seam's pinned count of the single-step token (W1 K1'):
/// its forwarding `Tracee` method (the signature and the forwarded
/// call) and the #12x table test's one request. Nothing else may enter.
const CHECKED_STEP: usize = 3;

// The exact texts of `exec.rs`'s pinned items, each the whole of the
// stated lines (unchanged since 750d3672), final
// newline included. Each must occur EXACTLY ONCE in `exec.rs`: an edit
// inside one makes it occur 0 times.

/// `exec.rs` lines 38-102: the entry bridge, global assembly.
const EXEC_ASM_BRIDGE: &str = concat!(
    "core::arch::global_as",
    "m!(\n",
    "    \".global liteinst_jit_enter\",\n",
    "    \"liteinst_jit_enter:\",\n",
    "    \"mov [rdi + {host_rsp}], rsp\",\n",
    "    \"mov [rdi + {host_rbx}], rbx\",\n",
    "    \"mov [rdi + {host_rbp}], rbp\",\n",
    "    \"mov [rdi + {host_r12}], r12\",\n",
    "    \"mov [rdi + {host_r13}], r13\",\n",
    "    \"mov [rdi + {host_r14}], r14\",\n",
    "    \"mov [rdi + {host_r15}], r15\",\n",
    "    // Build the iret frame on the HOST stack (SS, guest RSP, guest\n",
    "    // RFLAGS, CS, entry) so entry writes no guest memory at all,\n",
    "    // including the red zone below guest RSP.\n",
    "    \"xor eax, eax\",\n",
    "    \"mov ax, ss\",\n",
    "    \"push rax\",\n",
    "    \"push qword ptr [rdi + {rsp}]\",\n",
    "    \"push qword ptr [rdi + {flags}]\",\n",
    "    \"xor eax, eax\",\n",
    "    \"mov ax, cs\",\n",
    "    \"push rax\",\n",
    "    \"push rsi\",\n",
    "    \"mov rax, [rdi + {rax}]\",\n",
    "    \"mov rbx, [rdi + {rbx}]\",\n",
    "    \"mov rcx, [rdi + {rcx}]\",\n",
    "    \"mov rdx, [rdi + {rdx}]\",\n",
    "    \"mov rsi, [rdi + {rsi}]\",\n",
    "    \"mov rbp, [rdi + {rbp}]\",\n",
    "    \"mov r8, [rdi + {r8}]\",\n",
    "    \"mov r9, [rdi + {r9}]\",\n",
    "    \"mov r10, [rdi + {r10}]\",\n",
    "    \"mov r11, [rdi + {r11}]\",\n",
    "    \"mov r12, [rdi + {r12}]\",\n",
    "    \"mov r13, [rdi + {r13}]\",\n",
    "    \"mov r14, [rdi + {r14}]\",\n",
    "    \"mov r15, [rdi + {r15}]\",\n",
    "    \"mov rdi, [rdi + {rdi}]\",\n",
    "    \"iretq\",\n",
    "    \".global liteinst_jit_enter_end\",\n",
    "    \"liteinst_jit_enter_end:\",\n",
    "    host_rsp = const OFF_HOST_RSP,\n",
    "    host_rbx = const OFF_HOST_RBX,\n",
    "    host_rbp = const OFF_HOST_RBP,\n",
    "    host_r12 = const OFF_HOST_R12,\n",
    "    host_r13 = const OFF_HOST_R13,\n",
    "    host_r14 = const OFF_HOST_R14,\n",
    "    host_r15 = const OFF_HOST_R15,\n",
    "    flags = const OFF_STATE + ST_RFLAGS,\n",
    "    rsp = const OFF_STATE + ST_RSP,\n",
    "    rax = const OFF_STATE + ST_RAX,\n",
    "    rbx = const OFF_STATE + ST_RBX,\n",
    "    rcx = const OFF_STATE + ST_RCX,\n",
    "    rdx = const OFF_STATE + ST_RDX,\n",
    "    rsi = const OFF_STATE + ST_RSI,\n",
    "    rdi = const OFF_STATE + ST_RDI,\n",
    "    rbp = const OFF_STATE + ST_RBP,\n",
    "    r8 = const OFF_STATE + ST_R8,\n",
    "    r9 = const OFF_STATE + ST_R9,\n",
    "    r10 = const OFF_STATE + ST_R10,\n",
    "    r11 = const OFF_STATE + ST_R11,\n",
    "    r12 = const OFF_STATE + ST_R12,\n",
    "    r13 = const OFF_STATE + ST_R13,\n",
    "    r14 = const OFF_STATE + ST_R14,\n",
    "    r15 = const OFF_STATE + ST_R15,\n",
    ");\n",
);

/// `exec.rs` lines 333-342: the PMU ioctl, the crate's one raw syscall
/// instruction, with RAX fixed at the ioctl number.
const EXEC_ASM_PMU_IOCTL: &str = concat!(
    "        core::arch::as",
    "m!(\n",
    "            \"syscall\",\n",
    "            inlateout(\"rax\") libc::SYS_ioctl => _,\n",
    "            in(\"rdi\") i64::from(fd),\n",
    "            in(\"rsi\") req,\n",
    "            in(\"rdx\") 0u64,\n",
    "            lateout(\"rcx\") _,\n",
    "            lateout(\"r11\") _,\n",
    "            options(nostack),\n",
    "        );\n",
);

/// `exec.rs` line 529: the direction-flag clear.
const EXEC_ASM_CLD: &str = concat!("        core::arch::as", "m!(\"cld\");\n");

/// `exec.rs` lines 104-107: the foreign block of the entry bridge's two
/// symbols.
const EXEC_EXTERN_BRIDGE: &str = concat!(
    "unsafe ext",
    "ern \"C\" {\n",
    "    fn liteinst_jit_enter(data: *mut JitData, entry: *const u8);\n",
    "    fn liteinst_jit_enter_end();\n",
    "}\n",
);

/// `exec.rs` lines 482-486: the foreign block of the sigjmp pair, one
/// of them by link name.
const EXEC_EXTERN_SIGJMP: &str = concat!(
    "unsafe ext",
    "ern \"C\" {\n",
    "    #[link_",
    "name = \"__sigsetjmp\"]\n",
    "    fn sigsetjmp_raw(env: *mut u8, savemask: i32) -> i32;\n",
    "    fn siglongjmp(env: *mut u8, val: i32) -> !;\n",
    "}\n",
);

/// `exec.rs` lines 898-902: the one call by number,
/// `cet_shadow_stack_active`'s `arch_prctl` status query. Its number
/// cannot be edited in place unnoticed.
const EXEC_SYSCALL_CET: &str = concat!(
    "        libc::sys",
    "call(\n",
    "            libc::SYS_arch_prctl,\n",
    "            ARCH_SHSTK_STATUS,\n",
    "            core::ptr::addr_of_mut!(features),\n",
    "        )\n",
);

/// Exact texts that must each occur exactly once in their file when the
/// file is scanned: a NEW guard rule kind at W1 K1'.
/// An exact-text pin fails closed when the code is reformatted; that is
/// accepted. `(check, file, text)`.
const PINNED_TEXT: &[(&str, &str, &str)] = &[
    // The custody's drop runs the one cleanup decision.
    (
        "drop-link",
        "remote.rs",
        concat!(
            "owned.finish(",
            "crate::owned::cleanup(self.tracee.state()));"
        ),
    ),
    // The lost-wait cleanup kills through the pidfd.
    (
        "pidfd-kill",
        "owned.rs",
        concat!("Cleanup::KillByPidfd", " => {"),
    ),
    (
        "pidfd-kill",
        "owned.rs",
        concat!("libc::SYS_pidfd_", "send_signal,"),
    ),
    // The indirect resolve's and the RETURN exit's read faults go
    // through their one classifier each, whose own tests are
    // #12v and #12w: a site that bypasses it breaks the pin.
    (
        "mem-classify",
        "remote.rs",
        concat!("return Err(indirect_read_fault(", "failed, addr))"),
    ),
    (
        "mem-classify",
        "remote.rs",
        concat!("let slot = self.read_return_slot(", "state.rsp)?;"),
    ),
    // `exec.rs`'s three assembly items, two foreign blocks and one call
    // by number, each by its exact text, so an edit inside one is caught
    // even when no count moves.
    ("asm", "exec.rs", EXEC_ASM_BRIDGE),
    ("asm", "exec.rs", EXEC_ASM_PMU_IOCTL),
    ("asm", "exec.rs", EXEC_ASM_CLD),
    ("extern", "exec.rs", EXEC_EXTERN_BRIDGE),
    ("extern", "exec.rs", EXEC_EXTERN_SIGJMP),
    ("syscall", "exec.rs", EXEC_SYSCALL_CET),
];

// `exec.rs`'s pinned count of the raw syscall token: its one call is
// `cet_shadow_stack_active`, an `arch_prctl(ARCH_SHSTK_STATUS)` query that
// reads the CET shadow-stack state into a local and can kill, wait on or
// trace nothing. Pinned at exactly this count (since W1 K1), so a
// second raw syscall cannot enter `exec.rs` unnoticed. Its text is
// pinned too (`EXEC_SYSCALL_CET`).
const EXEC_SYSCALL: usize = 1;

// `exec.rs`'s pinned count of the foreign-block tokens: its two foreign
// blocks, one declaring the entry bridge's two symbols, which this
// crate's own global assembly defines, and one declaring the sigjmp
// pair, which the libc crate does not export (one of the two by link
// name): two block markers and one link name. None of them can kill,
// wait on or trace a thread. Their texts are pinned too.
const EXEC_EXTERN: usize = 3;

// `exec.rs`'s pinned count of the assembly tokens: the entry bridge
// (global assembly; register save and restore, no syscall instruction),
// the PMU ioctl (the crate's one raw syscall instruction, with RAX fixed
// at the ioctl number on a caller-owned perf fd; test seams only) and the
// direction-flag clear. None of them can kill, wait on or trace a
// thread. Their texts are pinned too.
const EXEC_ASM: usize = 3;

// `o1.rs`'s pinned counts of the kill, wait and raw ptrace groups, each
// group's tokens counted together, comments included. The O1 oracle
// makes its own ptrace, wait and kill calls on purpose: tracee.rs lines
// 14-15 (its module doc) state that the oracle does not use the tracee
// seam, so that it stays independent of the code it checks. So `o1.rs`
// is allowed these three groups BY NAME and at EXACTLY these counts
// (since W1 K1), and nothing new can enter it unnoticed. Read
// from `o1.rs` as it stands at liteinst2 main f09e8b50: the kill group
// is three process kills by ptrace request (one at the end of each run
// function, and one in the step-by-breakpoint failure path that
// 2ea49630 added) and one arrival signal; the wait calls are its eight
// reaps (2ea49630 added two), and the libc wait path is in exactly those
// eight calls, each pinned apart (`O1_WAIT`, `O1_WAIT_PATH`); the raw ptrace token is its one
// local request wrapper. Re-declared at W1 K1' and K2' from the counts
// of main's o1.rs: raised by new oracle calls; the wait path is a second,
// separate pin. Not loosened.
const O1_KILL: usize = 4;
const O1_WAIT: usize = 8;
const O1_WAIT_PATH: usize = 8;
const O1_PTRACE: usize = 1;

/// One token rule. A file in `allowed` may hold the tokens freely; a
/// file in `pinned` must hold them, counted together, exactly the
/// pinned number of times; every other scanned file must hold none.
struct Rule {
    /// The check's name, as in `ASSERT[#2:<check>]`.
    check: &'static str,
    tokens: &'static [&'static str],
    allowed: &'static [&'static str],
    pinned: &'static [(&'static str, usize)],
}

const RULES: &[Rule] = &[
    Rule {
        check: "kill",
        tokens: KILL,
        allowed: &["owned.rs", "remote/seams.rs"],
        pinned: &[("o1.rs", O1_KILL)],
    },
    Rule {
        check: "wait",
        tokens: WAIT,
        allowed: &["owned.rs", "tracee.rs", "remote/seams.rs"],
        pinned: &[("o1.rs", O1_WAIT)],
    },
    Rule {
        check: "wait-path",
        tokens: WAIT_PATH,
        allowed: &["owned.rs", "tracee.rs", "remote/seams.rs"],
        pinned: &[("o1.rs", O1_WAIT_PATH)],
    },
    Rule {
        check: "ptrace",
        tokens: PTRACE,
        allowed: &["tracee.rs", "owned.rs", "remote/seams.rs"],
        pinned: &[("o1.rs", O1_PTRACE)],
    },
    // remote.rs makes NO single-step request: since 2ea49630 the engine
    // runs each original instruction to a planted int3 (`step_original`),
    // and the one-counted-path property (W1 I11) is carried by the plant
    // pin below. A single-step request anywhere but
    // the Tracee implementations (tracee.rs, and the checked seam in
    // remote/checked.rs, which only forwards it through its gate, pinned
    // at exactly `CHECKED_STEP`) fails this rule.
    Rule {
        check: "step",
        tokens: STEP,
        allowed: &["tracee.rs"],
        pinned: &[("remote/checked.rs", CHECKED_STEP)],
    },
    Rule {
        check: "plant-pin",
        tokens: PLANT,
        allowed: &[],
        pinned: &[("remote.rs", 1)],
    },
    Rule {
        check: "cont-pin",
        tokens: CONT,
        allowed: &["tracee.rs"],
        pinned: &[
            ("remote/checked.rs", 2),
            ("inject.rs", 1),
            ("remote.rs", 11),
            ("program.rs", 2),
        ],
    },
    Rule {
        check: "cont-syscall-pin",
        tokens: CONT_SYSCALL,
        allowed: &["tracee.rs"],
        pinned: &[
            ("remote/checked.rs", 3),
            ("remote.rs", 7),
            ("program.rs", 3),
        ],
    },
    Rule {
        check: "procmem",
        tokens: PROCMEM,
        allowed: &["tracee.rs"],
        pinned: &[],
    },
    Rule {
        check: "swallow",
        tokens: SWALLOW,
        allowed: &[],
        pinned: &[],
    },
    Rule {
        check: "escape",
        tokens: ESCAPE,
        allowed: &[],
        pinned: &[("owned.rs", 1)],
    },
    Rule {
        check: "exitkill",
        tokens: EXITKILL,
        allowed: &["o1.rs", "tracee.rs"],
        pinned: &[("remote.rs", 1)],
    },
    Rule {
        check: "exitkill-use",
        tokens: OWNED_OPTIONS,
        allowed: &[],
        pinned: &[("remote.rs", 1)],
    },
    Rule {
        check: "child-wait",
        tokens: CHILD_WAIT,
        allowed: &[],
        pinned: &[("o1.rs", O1_CHILD_WAIT)],
    },
    Rule {
        check: "release-pin",
        tokens: RELEASE_REAPED,
        allowed: &["owned.rs"],
        pinned: &[("remote.rs", 1)],
    },
    Rule {
        check: "finish-pin",
        tokens: OWNED_FINISH,
        allowed: &["owned.rs"],
        pinned: &[("remote.rs", 1)],
    },
    Rule {
        check: "syscall",
        tokens: SYSCALL,
        allowed: &["remote/seams.rs"],
        pinned: &[("exec.rs", EXEC_SYSCALL), ("owned.rs", OWNED_SYSCALL)],
    },
    Rule {
        check: "import",
        tokens: IMPORT,
        allowed: &[],
        pinned: &[],
    },
    Rule {
        check: "include",
        tokens: INCLUDE,
        allowed: &[],
        pinned: &[],
    },
    Rule {
        check: "extern",
        tokens: EXTERN,
        allowed: &[],
        pinned: &[("exec.rs", EXEC_EXTERN)],
    },
    Rule {
        check: "asm",
        tokens: ASM,
        allowed: &[],
        pinned: &[("exec.rs", EXEC_ASM)],
    },
    Rule {
        check: "macro",
        tokens: MACRO,
        allowed: &[],
        pinned: &[],
    },
    Rule {
        check: "dynamic",
        tokens: DYNAMIC,
        allowed: &[],
        pinned: &[],
    },
];

/// Every module of the crate, by its path under `src/`, as text. The
/// module-set check proves this list complete.
const MODULES: &[(&str, &str)] = &[
    ("lib.rs", include_str!("lib.rs")),
    ("attach.rs", include_str!("attach.rs")),
    ("cache.rs", include_str!("cache.rs")),
    ("decode.rs", include_str!("decode.rs")),
    ("engine.rs", include_str!("engine.rs")),
    ("exec.rs", include_str!("exec.rs")),
    ("fixtures.rs", include_str!("fixtures.rs")),
    ("handler.rs", include_str!("handler.rs")),
    ("harness.rs", include_str!("harness.rs")),
    ("indirect.rs", include_str!("indirect.rs")),
    ("inject.rs", include_str!("inject.rs")),
    ("o1.rs", include_str!("o1.rs")),
    ("owned.rs", include_str!("owned.rs")),
    ("pcmap.rs", include_str!("pcmap.rs")),
    ("placement.rs", include_str!("placement.rs")),
    ("procfs.rs", include_str!("procfs.rs")),
    ("program.rs", include_str!("program.rs")),
    ("recovery.rs", include_str!("recovery.rs")),
    ("refuse.rs", include_str!("refuse.rs")),
    ("remote.rs", include_str!("remote.rs")),
    ("remote/checked.rs", include_str!("remote/checked.rs")),
    ("remote/seams.rs", include_str!("remote/seams.rs")),
    ("source_guard.rs", include_str!("source_guard.rs")),
    ("state.rs", include_str!("state.rs")),
    ("tracee.rs", include_str!("tracee.rs")),
    ("translate.rs", include_str!("translate.rs")),
    ("types.rs", include_str!("types.rs")),
    ("unsafe.rs", include_str!("unsafe.rs")),
];

/// One broken rule.
#[derive(Debug, PartialEq, Eq)]
enum Violation {
    /// The scan does not read exactly the modules the crate declares.
    ModuleSet {
        not_scanned: Vec<String>,
        not_declared: Vec<String>,
    },
    /// `file`, which may not hold `token`, holds it `count` times.
    Forbidden {
        check: &'static str,
        file: &'static str,
        token: &'static str,
        count: usize,
    },
    /// `file` holds the rule's tokens `count` times together, not its
    /// pinned `pinned`.
    Pinned {
        check: &'static str,
        file: &'static str,
        count: usize,
        pinned: usize,
    },
    /// A translator module uses `word` `count` times outside its allowed texts.
    Outside {
        file: &'static str,
        word: &'static str,
        count: usize,
    },
    /// `file` holds the exact text `text` `count` times, not once.
    PinnedText {
        check: &'static str,
        file: &'static str,
        text: &'static str,
        count: usize,
    },
}

impl Violation {
    /// The failure text: the `ASSERT[#2:<check>]` tag, the file and
    /// the token or tokens.
    fn message(&self) -> String {
        match self {
            Violation::ModuleSet {
                not_scanned,
                not_declared,
            } => format!(
                "ASSERT[#2:modules] the scan must read exactly the declared modules: \
                 declared, not scanned {not_scanned:?}; scanned, not declared {not_declared:?}"
            ),
            Violation::Forbidden {
                check,
                file,
                token,
                count,
            } => format!(
                "ASSERT[#2:{check}] {file} holds `{token}` {count} time(s); \
                 it may appear only in {:?}",
                rule(check).allowed
            ),
            Violation::Pinned {
                check,
                file,
                count,
                pinned,
            } => format!(
                "ASSERT[#2:{check}] {file} holds {:?} {count} time(s) together; \
                 pinned at exactly {pinned}",
                rule(check).tokens
            ),
            Violation::Outside { file, word, count } => format!(
                "ASSERT[#2:translator] {file} uses `{word}` {count} time(s) to name \
                 something outside the translator ({TRANSLATOR:?})"
            ),
            Violation::PinnedText {
                check,
                file,
                text,
                count,
            } => format!(
                "ASSERT[#2:{check}] {file} holds the pinned text `{text}` {count} time(s); \
                 it must appear exactly once"
            ),
        }
    }
}

/// The rule named `check`.
fn rule(check: &str) -> &'static Rule {
    RULES
        .iter()
        .find(|r| r.check == check)
        .expect("every violation names a rule")
}

/// The file modules that `text` declares (`mod NAME;`, after any
/// attributes and visibility on the same line), by name. A raw
/// identifier (`r#` before the name) declares the module of the plain
/// name. Inline modules (`mod NAME {`) are not file modules and are
/// skipped.
fn declared_file_modules(text: &str) -> Vec<&str> {
    let mut names = Vec::new();
    for line in text.lines() {
        let mut rest = line.trim();
        while rest.starts_with("#[") {
            match rest.find(']') {
                Some(end) => rest = rest[end + 1..].trim_start(),
                None => break,
            }
        }
        if let Some(after) = rest.strip_prefix("pub") {
            if let Some(scope) = after.strip_prefix('(')
                && let Some(end) = scope.find(')')
            {
                rest = scope[end + 1..].trim_start();
            } else if after.starts_with(' ') {
                rest = after.trim_start();
            }
        }
        let Some(after) = rest.strip_prefix("mod ") else {
            continue;
        };
        let after = after.trim_start();
        let after = after.strip_prefix("r#").unwrap_or(after);
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        let (name, tail) = after.split_at(end);
        if !name.is_empty() && tail.trim_start().starts_with(';') {
            names.push(name);
        }
    }
    names
}

/// True when the byte before `i` continues an identifier.
fn ident_before(bytes: &[u8], i: usize) -> bool {
    i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_')
}

/// If a line comment, a string, a raw string (with its `b` or `c`
/// prefix) or a character literal starts at `i` (outside any block
/// comment), the index just past it, else `None`. This is Rust's own
/// lexical context, so a `/*` or `r#` inside one is text, never a
/// comment opener or a raw identifier. A line comment ends before its
/// newline. One left unterminated runs to the end of the text, which
/// rustc refuses anyway. A quote that starts no character literal is
/// a lifetime or a label.
fn literal_end(text: &str, i: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let rest = &bytes[i..];
    if rest.starts_with(b"//") {
        return Some(
            rest.iter()
                .position(|&b| b == b'\n')
                .map_or(bytes.len(), |p| i + p),
        );
    }
    let raw_open =
        if !ident_before(bytes, i) && (rest.starts_with(b"br") || rest.starts_with(b"cr")) {
            Some(i + 2)
        } else if !ident_before(bytes, i) && rest.starts_with(b"r") {
            Some(i + 1)
        } else {
            None
        };
    if let Some(j) = raw_open {
        let hashes = bytes[j..].iter().take_while(|&&b| b == b'#').count();
        if bytes.get(j + hashes) == Some(&b'"') {
            let mut close = vec![b'"'];
            close.resize(hashes + 1, b'#');
            let body = j + hashes + 1;
            return Some(
                bytes[body..]
                    .windows(close.len())
                    .position(|w| w == close.as_slice())
                    .map_or(bytes.len(), |p| body + p + close.len()),
            );
        }
    }
    match rest.first() {
        Some(b'"') => {
            let mut j = i + 1;
            while j < bytes.len() {
                match bytes[j] {
                    b'\\' => j += 2,
                    b'"' => return Some(j + 1),
                    _ => j += 1,
                }
            }
            Some(bytes.len())
        }
        Some(b'\'') if rest.get(1) == Some(&b'\\') => {
            let close = bytes[(i + 3).min(bytes.len())..]
                .iter()
                .position(|&b| b == b'\'');
            Some(close.map_or(bytes.len(), |p| i + 3 + p + 1))
        }
        Some(b'\'') => {
            let ch = text.get(i + 1..)?.chars().next()?;
            let after = i + 1 + ch.len_utf8();
            (bytes.get(after) == Some(&b'\'')).then_some(after + 1)
        }
        _ => None,
    }
}

/// True for a character Rust lexes as whitespace: the Reference's
/// Pattern_White_Space, which is the ASCII space, tab, line feed,
/// vertical tab, form feed and carriage return, and U+0085, U+200E,
/// U+200F, U+2028 and U+2029.
fn rust_space(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t'
            | '\n'
            | '\u{b}'
            | '\u{c}'
            | '\r'
            | '\u{85}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// True for a character that continues an identifier.
fn ident_char(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

/// The trivia dropped since the last piece of code.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gap {
    /// None.
    None,
    /// Comments only.
    Comment,
    /// Whitespace, with or without comments.
    Space,
}

/// One symbol of a canonical text. Its origin is part of its type, so a
/// source character (any literal character included) can never read as
/// a join, and a join is never a character.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sym {
    /// A character of the source, or the one space that stands for
    /// dropped whitespace between two identifier characters.
    Char(char),
    /// Comments that were the only trivia between two identifier
    /// characters (`Gap::Comment`). Rust reads them as a separator; the
    /// written text with the comment removed reads them as nothing (#2l
    /// row 39). A token matches a join either way (`count_canonical`),
    /// so neither reading hides a token.
    Join,
}

/// Appends `piece`, which is code and never trivia, to the canonical
/// text `out`. Between two identifier characters it first puts one
/// space after dropped whitespace, or a `Sym::Join` after dropped
/// comments alone, so two identifiers are never silently fused; it adds
/// nothing anywhere else. It is the one spelling rule, for the files
/// (`lex`) and for the tokens (`canonical_token`) alike.
fn push_canonical(out: &mut Vec<Sym>, gap: &mut Gap, piece: &str) {
    if matches!(out.last(), Some(&Sym::Char(c)) if ident_char(c))
        && piece.chars().next().is_some_and(ident_char)
    {
        match *gap {
            Gap::Space => out.push(Sym::Char(' ')),
            Gap::Comment => out.push(Sym::Join),
            Gap::None => {}
        }
    }
    out.extend(piece.chars().map(Sym::Char));
    *gap = Gap::None;
}

/// The occurrences of `token` (canonical, `canonical_token`) in the
/// canonical text `code`, counted left to right without overlap, as
/// `str::matches` counts them; a `Sym::Join` in `code` matches the
/// token's space at that point, or else nothing.
fn count_canonical(code: &[Sym], token: &[Sym]) -> usize {
    // The length of `code` that a match of `token` at its start spans.
    let span = |rest: &[Sym]| -> Option<usize> {
        let (mut c, mut t) = (0, 0);
        while t < token.len() {
            match rest.get(c) {
                Some(Sym::Join) if token[t] == Sym::Char(' ') => {
                    c += 1;
                    t += 1;
                }
                Some(Sym::Join) => c += 1,
                Some(&s) if s == token[t] => {
                    c += 1;
                    t += 1;
                }
                _ => return None,
            }
        }
        Some(c)
    };
    let (mut count, mut i) = (0, 0);
    while i < code.len() {
        match span(&code[i..]) {
            Some(n) if n > 0 && code[i] != Sym::Join => {
                count += 1;
                i += n;
            }
            _ => i += 1,
        }
    }
    count
}

/// The index just past the block comment that opens at `i`, nested
/// ones included. One left unterminated runs to the end of the text,
/// which rustc refuses anyway.
fn block_comment_end(bytes: &[u8], i: usize) -> usize {
    let mut depth = 0usize;
    let mut j = i;
    while j < bytes.len() {
        if bytes[j..].starts_with(b"/*") {
            depth += 1;
            j += 2;
        } else if bytes[j..].starts_with(b"*/") {
            depth -= 1;
            j += 2;
            if depth == 0 {
                return j;
            }
        } else {
            j += 1;
        }
    }
    bytes.len()
}

/// A file as the token rules read it, in Rust's lexical context
/// (`literal_end`). `code` is its canonical text:
/// - every comment, line or block (nested), is dropped;
/// - every character Rust lexes as whitespace (`rust_space`) is
///   dropped;
/// - a raw identifier's `r#` prefix is dropped (it reads as the plain
///   name);
/// - strings, raw strings and character literals are kept as written
///   (a `/*`, `//` or `r#` inside one is text);
/// - between two identifier characters that would otherwise touch, one
///   space goes where whitespace was, or a `Sym::Join` where comments
///   alone were (`push_canonical`).
///
/// `comments` holds each comment as written.
struct Lexed<'a> {
    code: Vec<Sym>,
    comments: Vec<&'a str>,
}

/// `text`, lexed (`Lexed`).
fn lex(text: &str) -> Lexed<'_> {
    let bytes = text.as_bytes();
    let mut code = Vec::with_capacity(text.len());
    let mut comments = Vec::new();
    let mut gap = Gap::None;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"/*") {
            let end = block_comment_end(bytes, i);
            comments.push(&text[i..end]);
            if gap == Gap::None {
                gap = Gap::Comment;
            }
            i = end;
            continue;
        }
        if let Some(end) = literal_end(text, i) {
            if bytes[i..].starts_with(b"//") {
                comments.push(&text[i..end]);
                if gap == Gap::None {
                    gap = Gap::Comment;
                }
            } else {
                push_canonical(&mut code, &mut gap, &text[i..end]);
            }
            i = end;
            continue;
        }
        if !ident_before(bytes, i)
            && bytes[i..].starts_with(b"r#")
            && bytes
                .get(i + 2)
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        {
            i += 2;
            continue;
        }
        let Some(ch) = text[i..].chars().next() else {
            break;
        };
        if rust_space(ch) {
            gap = Gap::Space;
        } else {
            push_canonical(&mut code, &mut gap, &text[i..i + ch.len_utf8()]);
        }
        i += ch.len_utf8();
    }
    Lexed { code, comments }
}

/// `token` in the canonical text's spelling (`push_canonical`): each
/// run of whitespace dropped, or kept as one space between two
/// identifier characters. (No listed token starts or ends with
/// whitespace, so no token names a layout.)
fn canonical_token(token: &str) -> Vec<Sym> {
    let mut out = Vec::with_capacity(token.len());
    let mut gap = Gap::None;
    for (i, ch) in token.char_indices() {
        if rust_space(ch) {
            gap = Gap::Space;
        } else {
            push_canonical(&mut out, &mut gap, &token[i..i + ch.len_utf8()]);
        }
    }
    out
}

/// Uses of the identifier `word` in `code` that lie in none of the `allowed`
/// canonical texts.
fn outside(code: &[Sym], word: &str, allowed: &[String]) -> usize {
    // A join separates two identifiers, as a space does.
    let code: String = code
        .iter()
        .map(|s| match s {
            Sym::Char(c) => *c,
            Sym::Join => ' ',
        })
        .collect();
    let whole = |i: usize| {
        !code[..i].chars().next_back().is_some_and(ident_char)
            && !code[i + word.len()..]
                .chars()
                .next()
                .is_some_and(ident_char)
    };
    let covered = |i: usize| {
        allowed.iter().any(|text| {
            text.match_indices(word).any(|(at, _)| {
                i.checked_sub(at)
                    .and_then(|start| code.get(start..))
                    .is_some_and(|rest| rest.starts_with(text.as_str()))
            })
        })
    };
    code.match_indices(word)
        .filter(|&(i, _)| whole(i) && !covered(i))
        .count()
}

/// Every broken rule in `files` (path under `src/`, text), in a fixed
/// order: the module set first, then each rule over each file. Empty
/// when every rule holds.
fn check(files: &[(&'static str, &str)]) -> Vec<Violation> {
    let mut found = Vec::new();
    let scanned: BTreeSet<String> = files.iter().map(|(file, _)| file.to_string()).collect();
    let mut declared = BTreeSet::from([String::from("lib.rs")]);
    for (file, text) in files {
        // A file `x.rs` other than the crate root keeps its file
        // modules in `x/`.
        let dir = match *file {
            "lib.rs" => String::new(),
            other => format!("{}/", other.trim_end_matches(".rs")),
        };
        for name in declared_file_modules(text) {
            declared.insert(format!("{dir}{name}.rs"));
        }
    }
    if declared != scanned {
        found.push(Violation::ModuleSet {
            not_scanned: declared.difference(&scanned).cloned().collect(),
            not_declared: scanned.difference(&declared).cloned().collect(),
        });
    }
    // Each token is counted in the text as written AND in the file's
    // canonical text (`lex`) plus its mentions in the file's comments,
    // and the larger count is used. A comment, whitespace or a raw
    // identifier that splits a token is caught in the canonical text,
    // and a mention in a comment is counted beside the code, so it can
    // never mask a split call. lex reads Rust's lexical context, so a
    // `/*` inside a string, character literal or line comment is text
    // and opens no comment: it cannot hide a token after it.
    let lexed: Vec<Lexed<'_>> = files.iter().map(|(_, text)| lex(text)).collect();
    let occurrences = |index: usize, token: &str| -> usize {
        let written = files[index].1.matches(token).count();
        let code = count_canonical(&lexed[index].code, &canonical_token(token));
        let mentions: usize = lexed[index]
            .comments
            .iter()
            .map(|comment| comment.matches(token).count())
            .sum();
        written.max(code + mentions)
    };
    for rule in RULES {
        for (index, &(file, _)) in files.iter().enumerate() {
            if rule.allowed.contains(&file) {
                continue;
            }
            if let Some(&(_, pinned)) = rule.pinned.iter().find(|(pin, _)| *pin == file) {
                let count: usize = rule
                    .tokens
                    .iter()
                    .map(|token| occurrences(index, token))
                    .sum();
                if count != pinned {
                    found.push(Violation::Pinned {
                        check: rule.check,
                        file,
                        count,
                        pinned,
                    });
                }
                continue;
            }
            for &token in rule.tokens {
                let count = occurrences(index, token);
                if count > 0 {
                    found.push(Violation::Forbidden {
                        check: rule.check,
                        file,
                        token,
                        count,
                    });
                }
            }
        }
    }
    for (index, &(file, _)) in files.iter().enumerate() {
        // `x.rs` and its file modules, `x/*.rs`, are the same module here.
        let top = file.trim_end_matches(".rs").split('/').next();
        if !top.is_some_and(|m| TRANSLATOR.contains(&m)) {
            continue;
        }
        for &(word, texts) in TRANSLATOR_WORDS {
            let mut allowed: Vec<String> = texts.iter().map(|t| t.to_string()).collect();
            if word == "crate" {
                allowed.extend(TRANSLATOR.iter().map(|m| format!("crate::{m}::")));
            }
            let count = outside(&lexed[index].code, word, &allowed);
            if count > 0 {
                found.push(Violation::Outside { file, word, count });
            }
        }
    }
    // Exact-text pins, for each pinned file that is scanned (the module
    // set check above already reports a declared module that is not).
    for &(check, pin_file, text) in PINNED_TEXT {
        for &(file, contents) in files {
            if file != pin_file {
                continue;
            }
            let count = contents.matches(text).count();
            if count != 1 {
                found.push(Violation::PinnedText {
                    check,
                    file,
                    text,
                    count,
                });
            }
        }
    }
    found
}

mod tests {
    use super::*;

    /// Ways out of the translator, spelled as Rust allows them and not copied
    /// from the rule: each must be one violation, and none may need a new entry.
    #[test]
    fn the_translator_names_only_itself() {
        let clean = "use std::collections::BTreeMap;\nuse crate::types::Generation;\n\
                     pub(crate) fn f(_: BTreeMap<u8, Generation>) {}\n\
                     #[cfg(test)]\nmod tests {\n    use super::*;\n}\n";
        let run = |planted: &str| {
            let text = format!("{clean}{planted}\n");
            check(&[("lib.rs", "mod engine;\n"), ("engine.rs", &text)])
        };
        assert_eq!(run(""), Vec::<Violation>::new(), "the clean text must pass");
        for (planted, word) in [
            ("use crate::tracee::Tracee;", "crate"),
            ("use crate /* c */ :: r#tracee::Tracee;", "crate"),
            ("use crate::{tracee::Tracee, types::Generation};", "crate"),
            ("mod m { use crate::*; }", "crate"),
            ("use crate as root;", "crate"),
            ("use crate::owned as o;", "crate"),
            ("fn g() { crate::o1::run_o1(); }", "crate"),
            ("pub(in crate::remote) fn g() {}", "crate"),
            ("use super::{tracee::PtraceTracee};", "super"),
            ("fn g(p: i32) { super::procfs::HostProc.maps(p); }", "super"),
            (
                "fn g() { super::program::DynamicElfExecutable::spawn(); }",
                "super",
            ),
            ("use super::*;", "super"),
            ("use self::super::inject;", "super"),
            ("fn g() { std::fs::read(\"/proc/1/maps\"); }", "std"),
            ("use std::{process, collections::BTreeSet};", "std"),
            ("use std as s;", "std"),
            ("fn g() { unsafe { libc::process_vm_writev() }; }", "libc"),
            (
                concat!("use liteinst", "_jit::tracee;"),
                concat!("liteinst", "_jit"),
            ),
        ] {
            assert_eq!(
                run(planted),
                vec![Violation::Outside {
                    file: "engine.rs",
                    word,
                    count: 1
                }],
                "ASSERT[#2:planted] `{planted}` must not pass"
            );
        }
        // A file module of a translator module is held to the same list.
        assert_eq!(
            check(&[
                ("lib.rs", "mod engine;\n"),
                ("engine.rs", "mod reach;\n"),
                ("engine/reach.rs", "use crate::tracee::Tracee;\n"),
            ]),
            vec![Violation::Outside {
                file: "engine/reach.rs",
                word: "crate",
                count: 1
            }]
        );
        // An inner module's second `super` leaves the file.
        assert_eq!(
            run("mod m { mod tests { use super::super::*; } }"),
            vec![Violation::Outside {
                file: "engine.rs",
                word: "super",
                count: 2
            }]
        );
    }

    /// The clean synthetic module of the planted cases: it passes every
    /// rule on its own.
    const CLEAN_HARNESS: &str = "fn clean(pid: i32) -> i32 {\n    pid\n}\n";

    /// #2: the I3 and I11 token rules, the import, include,
    /// foreign-block, assembly, macro and dynamic rules, and the
    /// exact-text pins hold over every module of the crate, and the scan
    /// reads exactly the modules the crate declares. Planted inputs
    /// first prove that the checking function reports a violation by
    /// file and token, that it allows by file, that `o1.rs`'s and
    /// `exec.rs`'s pins are exact, and that each route is caught: each
    /// planted set is a clean set plus exactly one defect, judged by its
    /// whole violation list.
    #[test]
    fn kill_detach_and_wait_calls_live_only_in_owned_tracee_and_seams() {
        // A kill call planted in a module outside the allowed set is
        // the one violation, named by file and token.
        let kill_text = concat!("fn f(pid: i32) { unsafe { libc::", "kill(pid, 9) }; }\n");
        let in_harness = [("lib.rs", "pub mod harness;\n"), ("harness.rs", kill_text)];
        assert_eq!(
            check(&in_harness),
            vec![Violation::Forbidden {
                check: "kill",
                file: "harness.rs",
                token: KILL[2],
                count: 1,
            }],
            "ASSERT[#2:planted] a kill token planted in harness.rs must be its one violation"
        );
        // A call by number planted outside the allowed set is the one
        // violation, under the raw syscall rule, though it names no kill
        // token.
        let syscall_text = concat!(
            "fn g(pid: i32) { unsafe { libc::",
            "syscall(libc::SYS_kill, pid, 9) }; }\n"
        );
        let syscall_in_harness = [
            ("lib.rs", "pub mod harness;\n"),
            ("harness.rs", syscall_text),
        ];
        assert_eq!(
            check(&syscall_in_harness),
            vec![Violation::Forbidden {
                check: "syscall",
                file: "harness.rs",
                token: SYSCALL[0],
                count: 1,
            }],
            "ASSERT[#2:planted] a raw syscall planted in harness.rs must be its one violation"
        );
        // The same text in an allowed module passes: the rule is by file.
        // (owned.rs also carries its own pins, so only the kill token is
        // new here.)
        let owned_pins = format!(
            "{}\n{}\n{}\n{}\n{}\n",
            ESCAPE[0], SYSCALL[0], SYSCALL[0], PINNED_TEXT[1].2, PINNED_TEXT[2].2
        );
        let owned_with_kill = format!("{owned_pins}{kill_text}");
        let in_owned = [
            ("lib.rs", "pub mod owned;\n"),
            ("owned.rs", owned_with_kill.as_str()),
        ];
        assert_eq!(
            check(&in_owned),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] the planted kill token must pass in owned.rs"
        );
        // `o1.rs` at exactly its pinned counts passes, and one more wait
        // call breaks its pin.
        let mut o1_text = String::new();
        for (tokens, count) in [
            (KILL, O1_KILL),
            (WAIT, O1_WAIT),
            (WAIT_PATH, O1_WAIT_PATH),
            (PTRACE, O1_PTRACE),
            (CHILD_WAIT, O1_CHILD_WAIT),
        ] {
            for _ in 0..count {
                o1_text.push_str(tokens[0]);
                o1_text.push('\n');
            }
        }
        let o1_more = format!("{o1_text}{}\n", WAIT[0]);
        let o1_exact = [("lib.rs", "pub mod o1;\n"), ("o1.rs", o1_text.as_str())];
        assert_eq!(
            check(&o1_exact),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] o1.rs at exactly its pinned counts must pass"
        );
        let o1_extra = [("lib.rs", "pub mod o1;\n"), ("o1.rs", o1_more.as_str())];
        assert_eq!(
            check(&o1_extra),
            vec![Violation::Pinned {
                check: "wait",
                file: "o1.rs",
                count: O1_WAIT + 1,
                pinned: O1_WAIT,
            }],
            "ASSERT[#2:planted] one more wait call in o1.rs must break its pinned count"
        );
        // W1 K1' rules. A remote.rs and an owned.rs that
        // hold exactly their pins pass; each planted change is its one
        // violation.
        let drop_link = PINNED_TEXT[0].2;
        let remote_with = |plants: usize, exitkills: usize, uses: usize, link: &str| {
            let mut s = String::new();
            for (token, n) in [
                (PLANT[0], plants),
                (CONT[0], 11),
                (CONT_SYSCALL[0], 7),
                (EXITKILL[0], exitkills),
                (OWNED_OPTIONS[0], uses),
                (RELEASE_REAPED[0], 1),
            ] {
                for _ in 0..n {
                    s.push_str(token);
                    s.push('\n');
                }
            }
            s.push_str(link);
            s.push('\n');
            // remote.rs's other text pins (the drop link is `link`).
            for &(check_name, file, text) in PINNED_TEXT {
                if file == "remote.rs" && check_name != "drop-link" {
                    s.push_str(text);
                    s.push('\n');
                }
            }
            s
        };
        let owned_with = |escapes: usize, syscalls: usize, extra: &str| {
            let mut s = String::new();
            for (token, n) in [(ESCAPE[0], escapes), (SYSCALL[0], syscalls)] {
                for _ in 0..n {
                    s.push_str(token);
                    s.push('\n');
                }
            }
            s.push_str(PINNED_TEXT[1].2);
            s.push('\n');
            s.push_str(PINNED_TEXT[2].2);
            s.push('\n');
            s.push_str(extra);
            s
        };
        let in_remote = |text: &str| check(&[("lib.rs", "pub mod remote;\n"), ("remote.rs", text)]);
        let in_owned = |text: &str| check(&[("lib.rs", "pub mod owned;\n"), ("owned.rs", text)]);
        assert_eq!(
            in_remote(&format!("{}\n{}", remote_with(1, 1, 1, drop_link), CONT[0])),
            vec![Violation::Pinned {
                check: "cont-pin",
                file: "remote.rs",
                count: 12,
                pinned: 11,
            }],
            "ASSERT[#2:planted] an unreviewed cont resume in remote.rs must break cont-pin"
        );
        assert_eq!(
            in_remote(&format!(
                "{}\n{}",
                remote_with(1, 1, 1, drop_link),
                CONT_SYSCALL[0]
            )),
            vec![Violation::Pinned {
                check: "cont-syscall-pin",
                file: "remote.rs",
                count: 8,
                pinned: 7,
            }],
            "ASSERT[#2:planted] an unreviewed cont_syscall resume in remote.rs must break cont-syscall-pin"
        );
        assert_eq!(
            in_remote(&remote_with(1, 1, 1, drop_link)),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] remote.rs at exactly its pins must pass"
        );
        for plants in [0, 2] {
            assert_eq!(
                in_remote(&remote_with(plants, 1, 1, drop_link)),
                vec![Violation::Pinned {
                    check: "plant-pin",
                    file: "remote.rs",
                    count: plants,
                    pinned: 1,
                }],
                "ASSERT[#2:planted] {plants} plant calls in remote.rs must break the plant pin"
            );
        }
        assert_eq!(
            in_remote(&remote_with(1, 2, 1, drop_link)),
            vec![Violation::Pinned {
                check: "exitkill",
                file: "remote.rs",
                count: 2,
                pinned: 1,
            }],
            "ASSERT[#2:planted] a second EXITKILL in remote.rs must break its pin"
        );
        assert_eq!(
            in_remote(&remote_with(1, 1, 0, drop_link)),
            vec![Violation::Pinned {
                check: "exitkill-use",
                file: "remote.rs",
                count: 0,
                pinned: 1,
            }],
            "ASSERT[#2:planted] a spawn without the named options must break the use pin"
        );
        let edited_link = drop_link.replace("cleanup(", "cleanup_any(");
        assert_eq!(
            in_remote(&remote_with(1, 1, 1, &edited_link)),
            vec![Violation::PinnedText {
                check: "drop-link",
                file: "remote.rs",
                text: drop_link,
                count: 0,
            }],
            "ASSERT[#2:planted] an edited drop link must break its text pin"
        );
        // A missing drop link also loses remote.rs's one finish call.
        assert_eq!(
            in_remote(&remote_with(1, 1, 1, "")),
            vec![
                Violation::Pinned {
                    check: "finish-pin",
                    file: "remote.rs",
                    count: 0,
                    pinned: 1,
                },
                Violation::PinnedText {
                    check: "drop-link",
                    file: "remote.rs",
                    text: drop_link,
                    count: 0,
                },
            ],
            "ASSERT[#2:planted] a missing drop link must break its text pin and the finish pin"
        );
        // A second release or finish call in remote.rs breaks its pin.
        for (token, check_name) in [
            (RELEASE_REAPED[0], "release-pin"),
            (OWNED_FINISH[0], "finish-pin"),
        ] {
            let text = format!("{}{token}\n", remote_with(1, 1, 1, drop_link));
            assert_eq!(
                in_remote(&text),
                vec![Violation::Pinned {
                    check: check_name,
                    file: "remote.rs",
                    count: 2,
                    pinned: 1,
                }],
                "ASSERT[#2:planted] a second `{token}` in remote.rs must break its pin"
            );
        }
        // The checked seam at exactly its single-step pin passes, and one
        // more request breaks it.
        let with_checked = |steps: usize| {
            let remote = format!("mod checked;\n{}", remote_with(1, 1, 1, drop_link));
            let checked = format!(
                "{}{}{}",
                format!("{}\n", STEP[0]).repeat(steps),
                format!("{}\n", CONT[0]).repeat(2),
                format!("{}\n", CONT_SYSCALL[0]).repeat(3),
            );
            check(&[
                ("lib.rs", "pub mod remote;\n"),
                ("remote.rs", remote.as_str()),
                ("remote/checked.rs", checked.as_str()),
            ])
        };
        assert_eq!(
            with_checked(CHECKED_STEP),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] remote/checked.rs at exactly its single-step pin must pass"
        );
        assert_eq!(
            with_checked(CHECKED_STEP + 1),
            vec![Violation::Pinned {
                check: "step",
                file: "remote/checked.rs",
                count: CHECKED_STEP + 1,
                pinned: CHECKED_STEP,
            }],
            "ASSERT[#2:planted] one more single-step request in remote/checked.rs must break its pin"
        );
        assert_eq!(
            in_owned(&owned_with(1, 2, "")),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] owned.rs at exactly its pins must pass"
        );
        for escapes in [0, 2] {
            assert_eq!(
                in_owned(&owned_with(escapes, 2, "")),
                vec![Violation::Pinned {
                    check: "escape",
                    file: "owned.rs",
                    count: escapes,
                    pinned: 1,
                }],
                "ASSERT[#2:planted] {escapes} unchecked exits in owned.rs must break the escape pin"
            );
        }
        for syscalls in [1, 3] {
            assert_eq!(
                in_owned(&owned_with(1, syscalls, "")),
                vec![Violation::Pinned {
                    check: "syscall",
                    file: "owned.rs",
                    count: syscalls,
                    pinned: OWNED_SYSCALL,
                }],
                "ASSERT[#2:planted] {syscalls} raw syscalls in owned.rs must break its pin of 2"
            );
        }
        let child_wait = format!("{}\n", CHILD_WAIT[0]);
        assert_eq!(
            in_owned(&owned_with(1, 2, &child_wait)),
            vec![Violation::Forbidden {
                check: "child-wait",
                file: "owned.rs",
                token: CHILD_WAIT[0],
                count: 1,
            }],
            "ASSERT[#2:child-wait] a std wait in owned.rs must be its one violation"
        );
        let pidfd_kill = PINNED_TEXT[2].2;
        let no_pidfd_kill = owned_with(1, 2, "").replace(pidfd_kill, "");
        assert_eq!(
            in_owned(&no_pidfd_kill),
            vec![Violation::PinnedText {
                check: "pidfd-kill",
                file: "owned.rs",
                text: pidfd_kill,
                count: 0,
            }],
            "ASSERT[#2:planted] a cleanup that skips the pidfd kill must break its text pin"
        );
        for (token, check_name) in [
            (PROCMEM[0], "procmem"),
            (SWALLOW[2], "swallow"),
            (RELEASE_REAPED[0], "release-pin"),
            (OWNED_FINISH[0], "finish-pin"),
        ] {
            let planted = format!("{token}\n");
            assert_eq!(
                check(&[
                    ("lib.rs", "pub mod harness;\n"),
                    ("harness.rs", planted.as_str())
                ]),
                vec![Violation::Forbidden {
                    check: check_name,
                    file: "harness.rs",
                    token,
                    count: 1,
                }],
                "ASSERT[#2:{check_name}] a planted `{token}` in harness.rs must be its one violation"
            );
        }
        // A declared module the scan does not read is reported.
        let hidden = [
            ("lib.rs", "pub mod harness;\nmod hidden;\n"),
            ("harness.rs", ""),
        ];
        assert_eq!(
            check(&hidden),
            vec![Violation::ModuleSet {
                not_scanned: vec!["hidden.rs".to_string()],
                not_declared: Vec::new(),
            }],
            "ASSERT[#2:planted] a declared module outside the scan must be reported"
        );

        // The planted rows of the import, include, foreign-block, assembly,
        // macro and dynamic rules. The clean set
        // first: it gives no violation.
        let clean_set = [
            ("lib.rs", "pub mod harness;\n"),
            ("harness.rs", CLEAN_HARNESS),
        ];
        assert_eq!(
            check(&clean_set),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] the clean synthetic set must give no violation"
        );
        // Each row adds ONE defect to the clean harness.rs, and its whole
        // violation list must be exactly the one violation shown.
        let planted = |defect: &str| -> Vec<Violation> {
            let text = format!("{CLEAN_HARNESS}{defect}");
            check(&[
                ("lib.rs", "pub mod harness;\n"),
                ("harness.rs", text.as_str()),
            ])
        };
        let forbidden = |rule_check: &'static str, token: &'static str| {
            vec![Violation::Forbidden {
                check: rule_check,
                file: "harness.rs",
                token,
                count: 1,
            }]
        };
        let rows = [
            (
                1,
                concat!(
                    "use libc::",
                    "ptrace;\n",
                    "fn p(pid: i32) { unsafe { ptrace(8, pid, 0, 0) }; }\n"
                ),
                forbidden("ptrace", PTRACE[0]),
            ),
            (
                2,
                concat!(
                    "use libc::",
                    "kill;\n",
                    "fn k(pid: i32) { unsafe { kill(pid, 9) }; }\n"
                ),
                forbidden("kill", KILL[2]),
            ),
            (
                3,
                concat!(
                    "use libc::",
                    "syscall;\n",
                    "fn s(pid: i32) { unsafe { syscall(libc::SYS_kill, pid, 9) }; }\n"
                ),
                forbidden("syscall", SYSCALL[0]),
            ),
            (
                4,
                concat!(
                    "use libc::",
                    "tgkill as t;\n",
                    "fn t2(pid: i32) { unsafe { t(pid, pid, 9) }; }\n"
                ),
                forbidden("kill", KILL[7]),
            ),
            (
                5,
                concat!("use libc::", "{ptrace as p};\n"),
                forbidden("import", IMPORT[0]),
            ),
            (
                6,
                concat!(
                    "use libc::",
                    "*;\n",
                    "fn k(pid: i32) { unsafe { kill(pid, 9) }; }\n"
                ),
                forbidden("import", IMPORT[1]),
            ),
            (
                7,
                concat!(
                    "use libc ",
                    "as c;\n",
                    "fn k(pid: i32) { unsafe { c::kill(pid, 9) }; }\n"
                ),
                forbidden("import", IMPORT[2]),
            ),
            (
                8,
                concat!("#[pa", "th=\"elsewhere\"] mod y {}\n"),
                forbidden("include", INCLUDE[0]),
            ),
            (
                9,
                concat!("include", "!(\"elsewhere.rs\");\n"),
                forbidden("include", INCLUDE[2]),
            ),
            (
                10,
                concat!(
                    "use core::include ",
                    "as inc;\n",
                    "fn i() { inc!(\"elsewhere.rs\"); }\n"
                ),
                forbidden("include", INCLUDE[3]),
            ),
            (
                11,
                concat!(
                    "unsafe ext",
                    "ern \"sysv64\" {\n",
                    "    fn ptrace(r: i32, p: i32, a: usize, d: usize) -> i64;\n",
                    "}\n"
                ),
                forbidden("extern", EXTERN[0]),
            ),
            (
                12,
                concat!("#[link_", "name = \"kill\"]\n"),
                forbidden("extern", EXTERN[1]),
            ),
            (
                13,
                concat!(
                    "fn s() { unsafe { core::arch::as",
                    "m!(\"syscall\", in(\"rax\") 62, options(nostack)) }; }\n"
                ),
                forbidden("asm", ASM[0]),
            ),
            (
                14,
                concat!(
                    "use core::arch::asm ",
                    "as a;\n",
                    "fn s() { unsafe { a!(\"syscall\", in(\"rax\") 62) }; }\n"
                ),
                forbidden("asm", ASM[1]),
            ),
            (
                15,
                concat!(
                    "macro_",
                    "rules! m {\n",
                    "    ($a:ident, $b:ident) => {\n",
                    "        $a::$b(8, 0, 0, 0)\n",
                    "    };\n",
                    "}\n"
                ),
                forbidden("macro", MACRO[0]),
            ),
            (
                16,
                concat!(
                    "fn d() { unsafe { libc::dl",
                    "sym(libc::RTLD_DEFAULT, c\"syscall\".as_ptr()) }; }\n"
                ),
                forbidden("dynamic", DYNAMIC[0]),
            ),
            (
                17,
                concat!(
                    "fn d() { unsafe { libc::dl",
                    "vsym(libc::RTLD_DEFAULT, c\"syscall\".as_ptr(), ",
                    "c\"GLIBC_2.2.5\".as_ptr()) }; }\n"
                ),
                forbidden("dynamic", DYNAMIC[1]),
            ),
            (
                18,
                concat!(
                    "fn d() { unsafe { libc::dl",
                    "open(core::ptr::null(), libc::RTLD_NOW) }; }\n"
                ),
                forbidden("dynamic", DYNAMIC[2]),
            ),
            (
                24,
                concat!("#[cfg_attr(all(), pa", "th = \"elsewhere\")] mod y {}\n"),
                forbidden("include", INCLUDE[1]),
            ),
            (
                25,
                concat!(
                    "fn q(pid: i32, v: libc::sigval) { unsafe { libc::sig",
                    "queue(pid, libc::SIGKILL, v) }; }\n"
                ),
                forbidden("kill", KILL[8]),
            ),
            (
                26,
                concat!(
                    "fn w() { let mut st = 0; unsafe { libc::wa",
                    "it(&mut st) }; }\n"
                ),
                forbidden("wait-path", WAIT_PATH[0]),
            ),
            (
                28,
                concat!(
                    "use libc::",
                    "wait;\n",
                    "fn w() { let mut st = 0; unsafe { wait(&mut st) }; }\n"
                ),
                forbidden("wait-path", WAIT_PATH[0]),
            ),
            (
                29,
                concat!(
                    "fn s(pid: i32) { unsafe { libc::r#",
                    "syscall(62, pid, 9) }; }\n"
                ),
                forbidden("syscall", SYSCALL[0]),
            ),
            (
                30,
                concat!(
                    "use libc::r#",
                    "kill as k;\n",
                    "fn k2(pid: i32) { unsafe { k(pid, 9) }; }\n"
                ),
                forbidden("kill", KILL[2]),
            ),
            (
                31,
                concat!(
                    "fn k3(pid: i32) { unsafe { libc::/* a comment */",
                    "kill(pid, 9) }; }\n"
                ),
                forbidden("kill", KILL[2]),
            ),
            (
                32,
                concat!(
                    "fn k4(pid: i32) { let s = \"/*\"; unsafe { libc::",
                    "kill(pid, 9) }; }\n"
                ),
                forbidden("kill", KILL[2]),
            ),
            (
                33,
                concat!(
                    "#[cfg_attr(\n",
                    "    all(target_os = \"linux\", feature = \"a-long-feature-name\"),\n",
                    "    pa",
                    "th = \"elsewhere.rs\"\n",
                    ")]\n",
                    "mod y {}\n"
                ),
                forbidden("include", INCLUDE[1]),
            ),
        ];
        for (row, defect, expected) in rows {
            assert_eq!(
                planted(defect),
                expected,
                "ASSERT[#2:planted] row {row}: the defect {defect:?} must be its one violation"
            );
        }
        // A raw identifier that names nothing listed is not a violation.
        assert_eq!(
            planted("fn t() -> i32 {\n    let r#type = 1;\n    r#type\n}\n"),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] an unrelated raw identifier must give no violation"
        );
        // A plain binding named `path` is not a textual include.
        assert_eq!(
            planted("fn p() -> i32 {\n    let path = 1;\n    path\n}\n"),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] a binding named path must not read as a textual include"
        );
        // Row 27: a raw-identifier module declared in lib.rs, with no
        // such file scanned, is a module-set violation.
        let raw_module = [
            ("lib.rs", concat!("pub mod harness;\n", "mod r#", "evil;\n")),
            ("harness.rs", CLEAN_HARNESS),
        ];
        assert_eq!(
            check(&raw_module),
            vec![Violation::ModuleSet {
                not_scanned: vec!["evil.rs".to_string()],
                not_declared: Vec::new(),
            }],
            "ASSERT[#2:planted] row 27: a raw-identifier module outside the scan must be reported"
        );

        // Rows 19-23: a synthetic exec.rs made of exactly the six pinned
        // texts passes (syscall 1, extern 3, asm 3, each text once), and
        // each row makes ONE change to it.
        let exec_clean = [
            EXEC_ASM_BRIDGE,
            EXEC_EXTERN_BRIDGE,
            EXEC_ASM_PMU_IOCTL,
            EXEC_EXTERN_SIGJMP,
            EXEC_ASM_CLD,
            EXEC_SYSCALL_CET,
        ]
        .concat();
        let exec_set = |text: &str| -> Vec<Violation> {
            check(&[("lib.rs", "pub mod exec;\n"), ("exec.rs", text)])
        };
        assert_eq!(
            exec_set(&exec_clean),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] row 19: the synthetic exec.rs of the six pinned texts must pass"
        );
        // Row 19: one more link name, outside every pinned text.
        let one_more_link = format!("{exec_clean}{}", concat!("#[link_", "name = \"x\"]\n"));
        assert_eq!(
            exec_set(&one_more_link),
            vec![Violation::Pinned {
                check: "extern",
                file: "exec.rs",
                count: EXEC_EXTERN + 1,
                pinned: EXEC_EXTERN,
            }],
            "ASSERT[#2:planted] row 19: a fourth foreign-block token in exec.rs must break its pin"
        );
        // Row 20: one more inline assembly, outside every pinned text.
        let one_more_asm = format!(
            "{exec_clean}{}",
            concat!("core::arch::as", "m!(\"nop\");\n")
        );
        assert_eq!(
            exec_set(&one_more_asm),
            vec![Violation::Pinned {
                check: "asm",
                file: "exec.rs",
                count: EXEC_ASM + 1,
                pinned: EXEC_ASM,
            }],
            "ASSERT[#2:planted] row 20: a fourth assembly token in exec.rs must break its pin"
        );
        // Row 21: the PMU ioctl's RAX number edited in place; no count
        // moves.
        let rax_edited = exec_clean.replace("libc::SYS_ioctl", "libc::SYS_kill");
        assert_eq!(
            exec_set(&rax_edited),
            vec![Violation::PinnedText {
                check: "asm",
                file: "exec.rs",
                text: EXEC_ASM_PMU_IOCTL,
                count: 0,
            }],
            "ASSERT[#2:planted] row 21: an in-place edit of the PMU ioctl must break its text pin"
        );
        // Row 22: a declaration added inside the sigjmp block; no count
        // moves.
        let block_edited = exec_clean.replace(
            "-> !;\n",
            concat!("-> !;\n", "    fn kill(pid: i32, sig: i32) -> i32;\n"),
        );
        assert_eq!(
            exec_set(&block_edited),
            vec![Violation::PinnedText {
                check: "extern",
                file: "exec.rs",
                text: EXEC_EXTERN_SIGJMP,
                count: 0,
            }],
            "ASSERT[#2:planted] row 22: a declaration added to the sigjmp block must break its \
             text pin"
        );
        // Row 23: the call by number's number edited in place; no count
        // moves.
        let number_edited = exec_clean.replace("libc::SYS_arch_prctl", "libc::SYS_kill");
        assert_eq!(
            exec_set(&number_edited),
            vec![Violation::PinnedText {
                check: "syscall",
                file: "exec.rs",
                text: EXEC_SYSCALL_CET,
                count: 0,
            }],
            "ASSERT[#2:planted] row 23: an in-place edit of the call by number must break its \
             text pin"
        );

        // The crate itself: no violation at all.
        let found = check(MODULES);
        assert!(
            found.is_empty(),
            "{}",
            found
                .iter()
                .map(Violation::message)
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// #2l: in Rust's lexical context a stray `/*` inside a string, a
    /// line comment or a raw string is text and opens no comment, and a
    /// quote inside a character literal (plain or escaped) opens no
    /// string, so a raw or comment-split spelling after one is still
    /// caught, alone (rows 34 to 38) or against a pin (row 39: a ninth
    /// split wait call in o1.rs, ahead of the eight plain ones). A listed
    /// token inside a block comment still counts, by the written text
    /// (row 40). Every row is checked, and the failing rows are named
    /// together.
    #[test]
    fn a_stray_comment_opener_in_a_literal_hides_no_token() {
        let planted = |defect: &str| -> Vec<Violation> {
            let text = format!("{CLEAN_HARNESS}{defect}");
            check(&[
                ("lib.rs", "pub mod harness;\n"),
                ("harness.rs", text.as_str()),
            ])
        };
        let forbidden = |rule_check: &'static str, token: &'static str| {
            vec![Violation::Forbidden {
                check: rule_check,
                file: "harness.rs",
                token,
                count: 1,
            }]
        };
        let mut o1_text = String::new();
        for (tokens, count) in [
            (KILL, O1_KILL),
            (WAIT, O1_WAIT),
            (WAIT_PATH, O1_WAIT_PATH),
            (PTRACE, O1_PTRACE),
            (CHILD_WAIT, O1_CHILD_WAIT),
        ] {
            for _ in 0..count {
                o1_text.push_str(tokens[0]);
                o1_text.push('\n');
            }
        }
        let o1_hidden = format!(
            "{}{o1_text}",
            concat!(
                "fn z() { let s = \"/*\"; unsafe { libc::/**/wa",
                "it/**/pid(0, core::ptr::null_mut(), 0) }; }\n"
            )
        );
        let rows = [
            (
                34,
                planted(concat!(
                    "fn s4(pid: i32) { let marker = \"/*\"; unsafe { libc::r#",
                    "syscall(62, pid, 9) }; }\n"
                )),
                forbidden("syscall", SYSCALL[0]),
            ),
            (
                35,
                planted(concat!(
                    "// a /* in a note\n",
                    "fn s5(pid: i32) { unsafe { libc::r#",
                    "syscall(62, pid, 9) }; }\n"
                )),
                forbidden("syscall", SYSCALL[0]),
            ),
            (
                36,
                planted(concat!(
                    "fn k6(pid: i32) { let q = '\"'; unsafe { libc::r#",
                    "kill(pid, 9) }; }\n"
                )),
                forbidden("kill", KILL[2]),
            ),
            (
                37,
                planted(concat!(
                    "fn s7(pid: i32) { let s = r#\"a \" /* b\"#; unsafe { libc::r#",
                    "syscall(62, pid, 9) }; }\n"
                )),
                forbidden("syscall", SYSCALL[0]),
            ),
            (
                38,
                planted(concat!(
                    "fn k8(pid: i32) { let q = '\\\"'; unsafe { libc::r#",
                    "kill(pid, 9) }; }\n"
                )),
                forbidden("kill", KILL[2]),
            ),
            (
                39,
                check(&[("lib.rs", "pub mod o1;\n"), ("o1.rs", o1_hidden.as_str())]),
                vec![
                    Violation::Pinned {
                        check: "wait",
                        file: "o1.rs",
                        count: O1_WAIT + 1,
                        pinned: O1_WAIT,
                    },
                    Violation::Pinned {
                        check: "wait-path",
                        file: "o1.rs",
                        count: O1_WAIT_PATH + 1,
                        pinned: O1_WAIT_PATH,
                    },
                ],
            ),
            (
                40,
                planted(concat!(
                    "fn k0(pid: i32) -> i32 { /* libc::",
                    "kill(pid, 9) */ pid }\n"
                )),
                forbidden("kill", KILL[2]),
            ),
        ];
        let failing: Vec<i32> = rows
            .iter()
            .filter(|(_, found, expected)| found != expected)
            .map(|&(row, _, _)| row)
            .collect();
        assert!(
            failing.is_empty(),
            "ASSERT[#2l:rows] failing rows: {failing:?}; each row must give exactly its violations"
        );
    }

    /// #2t: a path is one path across the trivia between its segments.
    /// A direct call and a renamed import, each split around its `::` by
    /// spaces, a block comment, a line comment and newline, or a raw
    /// identifier, is still the listed path (rows 41 to 47). The clean
    /// controls (rows 48 to 50) show the join fuses nothing else: two
    /// identifiers apart stay apart, and an allowed path across the same
    /// trivia is no violation. Every row is checked, and the failing
    /// rows are named together.
    #[test]
    fn a_path_split_by_trivia_is_still_one_path() {
        let planted = |defect: &str| -> Vec<Violation> {
            let text = format!("{CLEAN_HARNESS}{defect}");
            check(&[
                ("lib.rs", "pub mod harness;\n"),
                ("harness.rs", text.as_str()),
            ])
        };
        let forbidden = |rule_check: &'static str, token: &'static str| {
            vec![Violation::Forbidden {
                check: rule_check,
                file: "harness.rs",
                token,
                count: 1,
            }]
        };
        let clean = Vec::<Violation>::new;
        let rows = [
            (
                41,
                planted(concat!(
                    "fn s1(pid: i32) { unsafe { libc:: /* note */ r#",
                    "syscall(62, pid, 9) }; }\n"
                )),
                forbidden("syscall", SYSCALL[0]),
            ),
            (
                42,
                planted(concat!(
                    "fn k2(pid: i32) { unsafe { libc /* note */ :: ki",
                    "ll(pid, 9) }; }\n"
                )),
                forbidden("kill", KILL[2]),
            ),
            (
                43,
                planted(concat!(
                    "fn s3(pid: i32) {\n",
                    "    unsafe {\n",
                    "        libc:: // note\n",
                    "        sys",
                    "call(62, pid, 9)\n",
                    "    };\n",
                    "}\n"
                )),
                forbidden("syscall", SYSCALL[0]),
            ),
            (
                44,
                planted(concat!(
                    "fn k4(pid: i32) { unsafe { libc :: r#",
                    "kill(pid, 9) }; }\n"
                )),
                forbidden("kill", KILL[2]),
            ),
            (
                45,
                planted(concat!(
                    "use libc:: /* note */ r#",
                    "kill as k;\n",
                    "fn k5(pid: i32) { unsafe { k(pid, 9) }; }\n"
                )),
                forbidden("kill", KILL[2]),
            ),
            (
                46,
                planted(concat!(
                    "use libc:: // note\n",
                    "    ki",
                    "ll as k;\n",
                    "fn k6(pid: i32) { unsafe { k(pid, 9) }; }\n"
                )),
                forbidden("kill", KILL[2]),
            ),
            (
                47,
                planted(concat!(
                    "use libc:: /* note */ {",
                    "kill};\n",
                    "fn k7(pid: i32) { unsafe { kill(pid, 9) }; }\n"
                )),
                forbidden("import", IMPORT[0]),
            ),
            (
                48,
                planted("fn c1(libc: u32, kill: u32) -> u32 {\n    libc + kill\n}\n"),
                clean(),
            ),
            (
                49,
                planted("fn c2() -> u32 {\n    std :: process :: /* note */ id()\n}\n"),
                clean(),
            ),
            (
                50,
                planted("fn c3() -> i32 {\n    unsafe { libc :: /* note */ getpid() }\n}\n"),
                clean(),
            ),
        ];
        let failing: Vec<i32> = rows
            .iter()
            .filter(|(_, found, expected)| found != expected)
            .map(|&(row, _, _)| row)
            .collect();
        assert!(
            failing.is_empty(),
            "ASSERT[#2t:rows] failing rows: {failing:?}; each row must give exactly its violations"
        );
    }

    /// #2c: the canonical token text. Each of these is still the listed
    /// token:
    /// - a comment inside a spaced token or before a macro's `!`, with
    ///   or without spaces around it (rows 51 to 54);
    /// - a Rust whitespace character other than the ASCII space, tab,
    ///   line feed and carriage return inside a token (rows 55 to 58);
    /// - a doubled space, or a missing one, inside a token (rows 59 and
    ///   60);
    /// - a split call behind a comment mention in a pinned file: the
    ///   mention and the call are counted apart, so neither masks the
    ///   other (row 61);
    /// - the include macro called with brackets or braces (rows 69 and
    ///   70).
    ///
    /// The vertical path attribute at the line's first column is caught
    /// by the comma form (row 62). A spaced token inside a literal still
    /// counts, by the written text (row 63). The clean controls (rows 64
    /// to 68 and 71) show that two identifiers apart stay apart, that a
    /// literal is read as written (an actual U+0001 inside a raw string
    /// included, row 68), and that an assignment to `path` at the first
    /// column is no include (row 71). Every row is checked, and the
    /// failing rows are named together.
    #[test]
    fn a_token_split_by_any_trivia_or_masked_by_a_comment_is_still_caught() {
        let planted = |defect: &str| -> Vec<Violation> {
            let text = format!("{CLEAN_HARNESS}{defect}");
            check(&[
                ("lib.rs", "pub mod harness;\n"),
                ("harness.rs", text.as_str()),
            ])
        };
        let forbidden = |rule_check: &'static str, token: &'static str| {
            vec![Violation::Forbidden {
                check: rule_check,
                file: "harness.rs",
                token,
                count: 1,
            }]
        };
        let clean = Vec::<Violation>::new;
        // o1.rs with one plain wait call fewer than its pin, one mention
        // of the call in a comment and one call split by a comment: the
        // written text sees the mention and not the split call, so the
        // two can trade; together they are one more than the pin.
        let mut o1_masked = String::new();
        for (tokens, count) in [
            (KILL, O1_KILL),
            (WAIT, O1_WAIT - 1),
            (WAIT_PATH, O1_WAIT_PATH),
            (PTRACE, O1_PTRACE),
            (CHILD_WAIT, O1_CHILD_WAIT),
        ] {
            for _ in 0..count {
                o1_masked.push_str(tokens[0]);
                o1_masked.push('\n');
            }
        }
        o1_masked.push_str("// a note on ");
        o1_masked.push_str(WAIT[0]);
        o1_masked.push('\n');
        o1_masked.push_str(concat!(
            "fn z() { unsafe { wait/* c */pid(0, ",
            "core::ptr::null_mut(), 0) }; }\n"
        ));
        let rows = [
            (
                51,
                planted(concat!(
                    "unsafe /* c */ ext",
                    "ern \"C\" {\n",
                    "    fn kill(pid: i32, sig: i32) -> i32;\n",
                    "}\n"
                )),
                forbidden("extern", EXTERN[0]),
            ),
            (
                52,
                planted(concat!(
                    "fn s2() { unsafe { core::arch::as",
                    "m /* c */ !(\"nop\") }; }\n"
                )),
                forbidden("asm", ASM[0]),
            ),
            (
                53,
                planted(concat!("incl", "ude /* c */ !(\"elsewhere.rs\");\n")),
                forbidden("include", INCLUDE[2]),
            ),
            (
                54,
                planted(concat!(
                    "use li",
                    "bc/* c */as l;\n",
                    "fn k4(pid: i32) { unsafe { l::kill(pid, 9) }; }\n"
                )),
                forbidden("import", IMPORT[2]),
            ),
            (
                55,
                planted(concat!(
                    "fn k5(pid: i32) { unsafe { libc::\u{200e}",
                    "kill(pid, 9) }; }\n"
                )),
                forbidden("kill", KILL[2]),
            ),
            (
                56,
                planted(concat!(
                    "fn k6(pid: i32) { unsafe { libc\u{c}::",
                    "kill(pid, 9) }; }\n"
                )),
                forbidden("kill", KILL[2]),
            ),
            (
                57,
                planted(concat!(
                    "fn s7(pid: i32) { unsafe { libc\u{2028}::\u{2028}",
                    "syscall(62, pid, 9) }; }\n"
                )),
                forbidden("syscall", SYSCALL[0]),
            ),
            (
                58,
                planted(concat!("unsafe\u{85}ext", "ern \"C\" {}\n")),
                forbidden("extern", EXTERN[0]),
            ),
            (
                59,
                planted(concat!("unsafe  ext", "ern \"C\" {}\n")),
                forbidden("extern", EXTERN[0]),
            ),
            (
                60,
                planted(concat!(
                    "#[cfg_attr(all(), pa",
                    "th= \"elsewhere\")] mod y {}\n"
                )),
                forbidden("include", INCLUDE[1]),
            ),
            (
                61,
                check(&[("lib.rs", "pub mod o1;\n"), ("o1.rs", o1_masked.as_str())]),
                vec![Violation::Pinned {
                    check: "wait",
                    file: "o1.rs",
                    count: O1_WAIT + 1,
                    pinned: O1_WAIT,
                }],
            ),
            (
                62,
                planted(concat!(
                    "#[cfg_attr(\n",
                    "all(),\n",
                    "pa",
                    "th = \"elsewhere.rs\"\n",
                    ")]\n",
                    "mod y {}\n"
                )),
                forbidden("include", INCLUDE[1]),
            ),
            (
                63,
                planted(concat!(
                    "fn c3() -> &'static str {\n",
                    "    \"a, pa",
                    "th = b\"\n",
                    "}\n"
                )),
                forbidden("include", INCLUDE[1]),
            ),
            (
                64,
                planted("fn c4() -> i32 {\n    let plasmas = 1;\n    plasmas\n}\n"),
                clean(),
            ),
            (
                65,
                planted("fn c5() -> u8 {\n    unsafe_extern_helper()\n}\n"),
                clean(),
            ),
            (
                66,
                planted("fn c6() -> i32 {\n    let asm = 1;\n    asm\n}\n"),
                clean(),
            ),
            (
                67,
                planted(concat!(
                    "fn c7() -> &'static str {\n",
                    "    \"libc::\u{200e}",
                    "kill\"\n",
                    "}\n"
                )),
                clean(),
            ),
            (
                68,
                planted(concat!(
                    "fn c8() -> &'static str {\n",
                    "    r\"libc::\u{1}",
                    "kill\"\n",
                    "}\n"
                )),
                clean(),
            ),
            (
                69,
                planted(concat!("incl", "ude![\"elsewhere.rs\"];\n")),
                forbidden("include", INCLUDE[2]),
            ),
            (
                70,
                planted(concat!("incl", "ude!{\"elsewhere.rs\"}\n")),
                forbidden("include", INCLUDE[2]),
            ),
            (
                71,
                planted("fn c11() -> i32 {\n    let mut path = 0;\npath = 1;\n    path\n}\n"),
                clean(),
            ),
        ];
        let failing: Vec<i32> = rows
            .iter()
            .filter(|(_, found, expected)| found != expected)
            .map(|&(row, _, _)| row)
            .collect();
        assert!(
            failing.is_empty(),
            "ASSERT[#2c:rows] failing rows: {failing:?}; each row must give exactly its violations"
        );
    }
}
