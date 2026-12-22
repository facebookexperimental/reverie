/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! What the vCPU loop leaves in a syscall's transport frame when the call's
//! handler tail-injected an exec that replaced the image the frame belongs to.
//!
//! The result of such a call has nowhere to go: the guest does not return
//! through the old frame, so nothing may store the result into it, rewind it
//! or read its return words. Each test runs a real guest whose first image
//! calls `execve` and reads the frame's result word as the loop leaves the
//! block that stores results (`return_result_observation`), after a sentinel
//! planted in that word as the block began. The sentinel is planted there, and
//! not earlier, because an injected exec stages its own result in the frame
//! before it replaces the image, while the old image is still live; what the
//! tests pin is what the return block does afterwards. The controls show that
//! the same observation sees the result stored where the guest does return:
//! on an ordinary return, on a return that reports a failed exec, and on a
//! return whose exec is the backend's own staged action rather than the
//! handler's tail injection.

use std::os::unix::fs::PermissionsExt;

use reverie::syscalls::Sysno;

use super::return_result_observation::Observation;
use super::return_result_observation::Scope;
use super::*;

const MEMORY_SIZE: usize = 16 * 1024 * 1024;

/// Distinct from every result these guests produce: an exec's zero, a pid
/// and a negative errno.
const SENTINEL: u64 = 0x5eed_0ca1_f00d_beef;

/// mov eax, 39; syscall
const GETPID: [u8; 7] = [0xb8, 39, 0, 0, 0, 0x0f, 0x05];

/// mov eax, 60; xor edi, edi; syscall
const EXIT_ZERO: [u8; 9] = [0xb8, 60, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05];

/// Exit status of the first image when its `execve` returns.
const EXEC_RETURNED: i32 = 99;

/// A Tool that tail-injects each `execve` and `getpid` it is shown, so an
/// exec is the handler's own, completed inside its callback.
#[derive(Default)]
struct TailInjectingTool;

#[reverie::tool]
impl Tool for TailInjectingTool {
    type GlobalState = ();
    type ThreadState = ();

    fn subscriptions(_: &()) -> Subscription {
        let mut subscription = Subscription::none();
        subscription.syscalls([Sysno::execve, Sysno::getpid]);
        subscription
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> std::result::Result<i64, reverie::Error> {
        guest.tail_inject(syscall).await
    }
}

/// A Tool that sees no syscall, so an exec reaches the backend's own staged
/// process action and no handler is involved. A Tool subscribes to every
/// syscall unless it says otherwise, and the default handler tail-injects, so
/// this one opts out.
#[derive(Default)]
struct QuietTool;

#[reverie::tool]
impl Tool for QuietTool {
    type GlobalState = ();
    type ThreadState = ();

    fn subscriptions(_: &()) -> Subscription {
        Subscription::none()
    }
}

/// Code that calls `execve(path, [path], [])` and exits with
/// [`EXEC_RETURNED`] if the call returns; the path follows the code.
fn exec_image(path: &str) -> Vec<u8> {
    // lea rdi, [rip+path]; push 0; push rdi; mov rsi, rsp; lea rdx, [rsp+8];
    // mov eax, 59; syscall; mov eax, 60; mov edi, EXEC_RETURNED; syscall
    const LEA_LENGTH: i32 = 7;
    const CODE_LENGTH: i32 = LEA_LENGTH + 11 + 7 + 12;
    let mut code = vec![0x48, 0x8d, 0x3d];
    code.extend_from_slice(&(CODE_LENGTH - LEA_LENGTH).to_le_bytes());
    code.extend_from_slice(&[0x6a, 0x00, 0x57]);
    code.extend_from_slice(&[0x48, 0x89, 0xe6, 0x48, 0x8d, 0x54, 0x24, 0x08]);
    code.extend_from_slice(&[0xb8, 59, 0, 0, 0, 0x0f, 0x05]);
    code.extend_from_slice(&[0xb8, 60, 0, 0, 0]);
    code.extend_from_slice(&[0xbf, EXEC_RETURNED as u8, 0, 0, 0, 0x0f, 0x05]);
    assert_eq!(code.len(), CODE_LENGTH as usize);
    code.extend_from_slice(path.as_bytes());
    code.push(0);
    code
}

/// A file holding an image that exits zero, for the guest to exec.
fn exec_target(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "reverie-kvm-replaced-image-{name}-{}",
        std::process::id()
    ));
    std::fs::write(&path, crate::vm::minimal_test_elf(&EXIT_ZERO)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// Runs `code` as the installed image under `T` and returns the guest's exit
/// status and what the loop's result block did to each frame it handled.
fn run<T>(code: &[u8]) -> (i32, Vec<Observation>)
where
    T: Tool<GlobalState = ()> + 'static,
    T::ThreadState: 'static,
{
    let scope = Scope::new(SENTINEL);
    let mut backend =
        KvmBackend::new(MEMORY_SIZE).expect("the replaced-image result tests require /dev/kvm");
    backend
        .install_static_elf(
            &crate::vm::minimal_test_elf(code),
            "/bin/replaced-image-result",
        )
        .unwrap();
    let (_, status, _, _) =
        futures::executor::block_on(backend.run_static_elf_with_tool::<T>((), true)).unwrap();
    (status, scope.observations())
}

/// An exec the handler tail-injected replaced the image: the guest's next
/// instruction is the new image's entry, not the instruction after the old
/// image's `syscall`. The loop's result block must store nothing in the old
/// frame, and the new image runs and exits zero.
#[test]
fn a_tail_injected_exec_stores_no_result_in_the_old_frame() {
    let path = exec_target("tail-injected");
    let (status, observations) = run::<TailInjectingTool>(&exec_image(path.to_str().unwrap()));
    let _ = std::fs::remove_file(&path);
    assert_eq!(
        status, 0,
        "the new image did not run to its exit, so the exec did not replace the image: {observations:?}"
    );
    let replaced: Vec<_> = observations
        .iter()
        .filter(|observation| observation.image_replaced)
        .collect();
    assert_eq!(
        replaced.len(),
        1,
        "exactly one return follows an exec that the handler made: {observations:?}"
    );
    let observed = replaced[0];
    assert_eq!(
        observed.result_word, SENTINEL,
        "the old frame's result word is {:#x}, not the sentinel {SENTINEL:#x}: the loop stored \
         the exec's result ({}) into the frame of the image that the exec replaced",
        observed.result_word, observed.result
    );
}

/// Control: where the guest does return through its frame, the same
/// observation sees the result stored there.
#[test]
fn an_ordinary_return_stores_its_result_in_the_frame() {
    let (status, observations) = run::<TailInjectingTool>(&[&GETPID[..], &EXIT_ZERO].concat());
    assert_eq!(status, 0);
    let getpid = observations
        .iter()
        .find(|observation| !observation.image_replaced)
        .expect("the getpid return was observed");
    assert_ne!(getpid.result_word, SENTINEL, "{observations:?}");
    assert_eq!(getpid.result_word, getpid.result as u64, "{observations:?}");
    assert!(
        observations
            .iter()
            .all(|observation| !observation.image_replaced)
    );
}

/// Control: an exec the handler tail-injected that fails its preflight
/// replaces nothing: the call returns its errno through the frame, and the
/// guest goes on in the same image.
#[test]
fn a_failed_tail_injected_exec_returns_its_errno_through_the_frame() {
    let missing = std::env::temp_dir().join(format!(
        "reverie-kvm-replaced-image-missing-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&missing);
    let (status, observations) = run::<TailInjectingTool>(&exec_image(missing.to_str().unwrap()));
    assert_eq!(status, EXEC_RETURNED, "{observations:?}");
    let exec = observations
        .first()
        .expect("the exec's return was observed");
    assert!(!exec.image_replaced, "{observations:?}");
    assert_eq!(exec.result, -i64::from(libc::ENOENT), "{observations:?}");
    assert_eq!(exec.result_word, exec.result as u64, "{observations:?}");
}

/// Control: an exec that is the backend's own staged action (no handler) is
/// stored through the old frame before the action replaces the image, which is
/// the order the loop keeps.
#[test]
fn a_staged_exec_keeps_its_store_in_the_original_image() {
    let path = exec_target("staged");
    let (status, observations) = run::<QuietTool>(&exec_image(path.to_str().unwrap()));
    let _ = std::fs::remove_file(&path);
    assert_eq!(
        status, 0,
        "the staged exec did not replace the image: {observations:?}"
    );
    let exec = observations
        .first()
        .expect("the exec's return was observed");
    assert!(!exec.image_replaced, "{observations:?}");
    assert_eq!(exec.result_word, exec.result as u64, "{observations:?}");
}
