/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The credentials a guest starts with and their change at execve (gVisor:
//! pkg/sentry/kernel/auth).
//!
//! A guest is a process its launcher spawns, so it starts with what a child
//! of the launcher has after exec: the launcher's capability sets put through
//! Linux's exec rule, its umask, and its personality. Its supplementary groups are the
//! launcher's, answered by the host (`getgroups` in the executor). LinuxEmu
//! changes no uid or gid (the Tool decides those calls), so whether the guest
//! counts as root at a later exec is fixed by the launcher's ids.

use std::sync::Arc;
use std::sync::OnceLock;

/// A process's capability sets, one bit per capability number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilitySets {
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
    pub bounding: u64,
    pub ambient: u64,
}

/// Which of a process's ids are root in its user namespace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RootIds {
    pub effective: bool,
    pub real: bool,
}

impl CapabilitySets {
    /// Linux's capability change at execve of a file that has no file
    /// capabilities and changes no id (`cap_bprm_creds_from_file` and
    /// `handle_privileged_root` in security/commoncap.c at v6.18):
    /// - a root effective or real uid gets pP' = cap_bset | pI (L840-843);
    /// - the ambient set is kept and joins pP' (L957-964);
    /// - pE' = pP' when the effective uid is root, else pA' (L848-849,
    ///   L970-973);
    /// - the inheritable and bounding sets do not change.
    ///
    /// <https://github.com/torvalds/linux/blob/v6.18/security/commoncap.c#L909>
    pub fn after_exec(self, root: RootIds) -> Self {
        let mut permitted = if root.effective || root.real {
            self.bounding | self.inheritable
        } else {
            0
        };
        permitted |= self.ambient;
        let effective = if root.effective {
            permitted
        } else {
            self.ambient
        };
        Self {
            effective,
            permitted,
            ..self
        }
    }
}

/// The launching process's credentials, as the host kernel reports them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LauncherCredentials {
    pub capabilities: CapabilitySets,
    pub root: RootIds,
    pub umask: libc::mode_t,
    pub personality: u32,
    /// The signals this process's launcher left ignored, bit `n - 1` for
    /// signal `n`, which a child keeps ignored across exec
    /// ([`launcher_ignored_signals`]), recorded before the executable's
    /// constructors; none without a record.
    ///
    /// [`launcher_ignored_signals`]: reverie::process::launcher_signals::launcher_ignored_signals
    pub ignored_signals: u64,
}

impl LauncherCredentials {
    /// This process's credentials, read once. A process does not change its
    /// own credentials while it runs guests.
    pub fn get() -> std::io::Result<Self> {
        static CREDENTIALS: OnceLock<Result<LauncherCredentials, (std::io::ErrorKind, String)>> =
            OnceLock::new();
        CREDENTIALS
            .get_or_init(|| Self::read().map_err(|error| (error.kind(), error.to_string())))
            .clone()
            .map_err(|(kind, message)| std::io::Error::new(kind, message))
    }

    fn read() -> std::io::Result<Self> {
        Ok(Self {
            capabilities: read_capability_sets()?,
            root: RootIds {
                effective: nix::unistd::Uid::effective().is_root(),
                real: nix::unistd::Uid::current().is_root(),
            },
            umask: read_umask()?,
            personality: read_personality()?,
            ignored_signals: ignored_signals()?,
        })
    }

    /// The capability sets a guest this process spawns starts with.
    pub fn guest_capabilities(&self) -> CapabilitySets {
        self.capabilities.after_exec(self.root)
    }
}

/// The signals this process's launcher left ignored, 1 to 64 (bit `n - 1`
/// for signal `n`), as a child keeps them ignored across exec, which resets
/// handlers but keeps an ignore. They come from the record the executable took
/// before its constructors ([`reverie::process::launcher_signals`]), so neither
/// Rust's runtime, which ignores SIGPIPE before `main`, nor the C library,
/// which installs its own handler for signal 33 once a second thread starts,
/// nor a signal this process takes over for itself changes what the first
/// guest inherits. Without a record (an executable that did not register the
/// recorder), the first guest starts with every signal at its default action,
/// as before the record existed.
fn ignored_signals() -> std::io::Result<u64> {
    Ok(reverie::process::launcher_signals::launcher_ignored_signals().unwrap_or(0))
}

/// The host kernel's highest capability number, from
/// /proc/sys/kernel/cap_last_cap, or the highest one `PR_CAPBSET_READ`
/// accepts when that file is unreadable.
pub fn last_capability() -> u64 {
    static LAST: OnceLock<u64> = OnceLock::new();
    *LAST.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
            .ok()
            .and_then(|text| text.trim().parse::<u64>().ok())
            .filter(|last| *last < 64)
            .unwrap_or_else(|| {
                // SAFETY: PR_CAPBSET_READ takes a capability number and no
                // pointer; it fails with EINVAL above the last one.
                (0..64_u64)
                    .take_while(|capability| unsafe {
                        libc::prctl(libc::PR_CAPBSET_READ, *capability, 0, 0, 0) >= 0
                    })
                    .last()
                    .unwrap_or(0)
            })
    })
}

/// One bit for every capability the host kernel has.
pub fn capability_mask() -> u64 {
    u64::MAX >> (63 - last_capability())
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// The version-3 capget(2) and capset(2) header.
#[repr(C)]
struct CapabilityHeader {
    version: u32,
    pid: libc::c_int,
}

/// One element of the version-3 data array: 32 bits of each set.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapabilityData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// One thread's effective, permitted and inheritable capability sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ThreadCapabilities {
    effective: u64,
    permitted: u64,
    inheritable: u64,
}

impl ThreadCapabilities {
    /// The calling thread's own sets: capget(2) with pid 0.
    fn current() -> std::io::Result<Self> {
        let mut header = CapabilityHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [CapabilityData::default(); 2];
        // SAFETY: header and data are the version-3 capget ABI's header and
        // two-element data array, writable for the call.
        if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let join = |low: u32, high: u32| u64::from(low) | (u64::from(high) << 32);
        Ok(Self {
            effective: join(data[0].effective, data[1].effective),
            permitted: join(data[0].permitted, data[1].permitted),
            inheritable: join(data[0].inheritable, data[1].inheritable),
        })
    }

    /// Makes these the calling thread's sets: capset(2) with pid 0 changes
    /// that thread only. Linux lets a thread lower its permitted set and keep
    /// its inheritable one (`cap_capset` in security/commoncap.c).
    fn apply(self) -> std::io::Result<()> {
        let header = CapabilityHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [
            CapabilityData {
                effective: self.effective as u32,
                permitted: self.permitted as u32,
                inheritable: self.inheritable as u32,
            },
            CapabilityData {
                effective: (self.effective >> 32) as u32,
                permitted: (self.permitted >> 32) as u32,
                inheritable: (self.inheritable >> 32) as u32,
            },
        ];
        // SAFETY: header and data are the version-3 capset ABI's header and
        // two-element data array, readable for the call.
        if unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Why a host check cannot run with a guest's capability sets
/// ([`CapabilityPlan`]). Each is a named refusal of the check, never an
/// answer the host gave for other sets.
#[derive(Debug)]
pub(crate) enum GuestCapabilitiesError {
    /// The guest holds a capability that the calling thread's permitted set
    /// lacks. A thread can only lower its own sets (`cap_capset` in
    /// security/commoncap.c), so no thread of this process can take the
    /// guest's.
    Unheld,
    /// The host refused the calling thread's capget(2) of its own sets.
    Capget,
    /// The helper thread that takes the guest's sets could not start, as
    /// under `RLIMIT_NPROC` or for want of memory for its stack.
    HelperThread,
    /// The host refused the helper thread's capset(2) to the guest's sets, as
    /// a Linux security module's check of capset can, even for a lowering.
    Capset,
}

/// How a host check whose answer depends on the caller's capabilities (such
/// as faccessat2) runs with given effective and permitted sets, decided
/// before the host is asked anything: the guest's, or the sets Linux derives
/// from them for the call (for access(2), `access_override_creds`' effective
/// set). LinuxEmu keeps the launcher's uids and gids for the guest, so its
/// credentials differ from this process's only in those sets:
/// - the calling thread's own sets: the check runs here;
/// - a permitted set within the thread's: the check runs on a helper thread
///   that first takes the sets, and that ends with the check;
/// - a capability the thread's permitted set lacks: there is no plan
///   ([`GuestCapabilitiesError::Unheld`]).
///
/// So a check runs with exactly the effective and permitted sets it was
/// planned with, or not at all; deriving those sets as Linux does for the
/// call is the caller's part. The inheritable set stays the thread's own; an
/// access check does not read it.
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(reverie-linuxemu): Review the helper thread that takes a guest's capability sets.
pub(crate) struct CapabilityPlan {
    /// The sets a helper thread takes, or `None` to run on the calling
    /// thread, which already holds them.
    helper: Option<ThreadCapabilities>,
}

impl CapabilityPlan {
    /// The plan for a check with the `effective` and `permitted` sets, made
    /// on the thread that will run [`CapabilityPlan::run`]. Nothing in this
    /// process changes its own sets, so they hold until then.
    pub(crate) fn new(effective: u64, permitted: u64) -> Result<Self, GuestCapabilitiesError> {
        let own = ThreadCapabilities::current().map_err(|_| GuestCapabilitiesError::Capget)?;
        if permitted & !own.permitted != 0 {
            return Err(GuestCapabilitiesError::Unheld);
        }
        let helper = (own.effective != effective || own.permitted != permitted).then_some(
            ThreadCapabilities {
                effective,
                permitted,
                inheritable: own.inheritable,
            },
        );
        Ok(Self { helper })
    }

    /// Runs `call` with the planned sets: here, or on a helper thread from
    /// `supervisor_thread::builder()` that takes the sets first and runs
    /// `call` only if it holds them.
    pub(crate) fn run<T: Send + 'static>(
        self,
        call: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, GuestCapabilitiesError> {
        let Some(guest) = self.helper else {
            return Ok(call());
        };
        crate::supervisor_thread::builder()
            .name("guest-capabilities".into())
            .spawn(move || {
                guest
                    .apply()
                    .map(|()| call())
                    .map_err(|_| GuestCapabilitiesError::Capset)
            })
            .map_err(|_| GuestCapabilitiesError::HelperThread)?
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }
}

fn read_capability_sets() -> std::io::Result<CapabilitySets> {
    let own = ThreadCapabilities::current()?;
    let mut bounding = 0;
    let mut ambient = 0;
    for capability in 0..=last_capability() {
        // SAFETY: both prctl operations take a capability number and no
        // pointer.
        let (in_bounding, in_ambient) = unsafe {
            (
                libc::prctl(libc::PR_CAPBSET_READ, capability, 0, 0, 0),
                libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_IS_SET,
                    capability,
                    0,
                    0,
                ),
            )
        };
        if in_bounding < 0 || in_ambient < 0 {
            return Err(std::io::Error::last_os_error());
        }
        bounding |= u64::from(in_bounding == 1) << capability;
        ambient |= u64::from(in_ambient == 1) << capability;
    }
    Ok(CapabilitySets {
        effective: own.effective,
        permitted: own.permitted,
        inheritable: own.inheritable,
        bounding,
        ambient,
    })
}

/// The launching process's personality, queried as Linux queries it: the
/// query form of `personality(2)`
/// (<https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/exec_domain.c?h=v6.17#n38>).
/// A guest this process spawns inherits it, as a child process does at
/// fork (task copy in kernel/fork.c) and exec (fs/exec.c, binfmt_elf).
fn read_personality() -> std::io::Result<u32> {
    // SAFETY: the query sentinel takes no pointer.
    let result = unsafe { libc::personality(u32::MAX as libc::c_ulong) };
    if result < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(result as u32)
}

/// The personality a guest starts with: the launcher's, with
/// ADDR_NO_RANDOMIZE set. LinuxEmu always places mappings at fixed
/// addresses (its layout has no ASLR, as a traced guest's does under
/// Reverie's launcher, which sets the same bit on the tracee), so that
/// one bit is the layout LinuxEmu actually implements, not an inherited
/// choice.
pub fn guest_personality(launcher: u32) -> u32 {
    launcher | libc::ADDR_NO_RANDOMIZE as u32
}

/// Launcher personality bits a guest may not start with, because LinuxEmu
/// implements no effect for them (include/uapi/linux/personality.h): a
/// non-Linux execution domain (the low byte), ADDR_COMPAT_LAYOUT (legacy
/// bottom-up placement), MMAP_PAGE_ZERO and SHORT_INODE. A load under
/// such a launcher is refused rather than reporting flags with no effect.
pub const PERSONALITY_EXECUTION_DOMAIN: u32 = 0xff;
pub const PERSONALITY_ADDR_COMPAT_LAYOUT: u32 = 0x0020_0000;
pub const PERSONALITY_MMAP_PAGE_ZERO: u32 = 0x0010_0000;
pub const PERSONALITY_SHORT_INODE: u32 = 0x0100_0000;
pub const UNIMPLEMENTED_LAUNCHER_PERSONALITY: u32 = PERSONALITY_EXECUTION_DOMAIN
    | PERSONALITY_ADDR_COMPAT_LAYOUT
    | PERSONALITY_MMAP_PAGE_ZERO
    | PERSONALITY_SHORT_INODE;

/// The umask from /proc/self/status, which reads it without the set and
/// restore that umask(2) needs.
fn read_umask() -> std::io::Result<libc::mode_t> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Umask:"))
        .and_then(|value| libc::mode_t::from_str_radix(value.trim(), 8).ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "/proc/self/status has no Umask line",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: u64 = (1 << 41) - 1;

    /// Without a record of the launcher's dispositions (this test binary does
    /// not register reverie-process's recorder), the first guest starts with
    /// every signal at its default action, whatever the launcher left: in a
    /// fresh process whose launcher ignored SIGUSR1, signal 33 and SIGPIPE,
    /// there is no record and no ignored signal.
    #[test]
    fn without_a_record_no_signal_is_ignored() {
        use std::os::unix::process::CommandExt;
        const CHILD: &str = "REVERIE_LINUXEMU_NO_RECORD_CHILD";
        const TEST: &str = "credentials::tests::without_a_record_no_signal_is_ignored";
        const ADDED: [i32; 3] = [libc::SIGUSR1, 33, libc::SIGPIPE];
        if std::env::var_os(CHILD).is_some() {
            assert_eq!(
                reverie::process::launcher_signals::launcher_ignored_signals(),
                Err(reverie::process::launcher_signals::LauncherSignalsError::NotRecorded)
            );
            assert_eq!(ignored_signals().unwrap(), 0);
            return;
        }
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([TEST, "--exact", "--test-threads=1", "--nocapture"])
            .env(CHILD, "1")
            .stdin(std::process::Stdio::null());
        // SAFETY: async-signal-safe calls in the child about to exec.
        unsafe {
            command.pre_exec(|| {
                for signal in ADDED {
                    let ignore = [libc::SIG_IGN as u64, 0, 0, 0];
                    if libc::syscall(
                        libc::SYS_rt_sigaction,
                        libc::c_long::from(signal),
                        ignore.as_ptr(),
                        std::ptr::null_mut::<u64>(),
                        8usize,
                    ) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let output = command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "{:?}\n{stdout}{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn root_exec_gets_the_bounding_set_and_keeps_ambient() {
        let before = CapabilitySets {
            effective: 0,
            permitted: 0,
            inheritable: 1 << 3,
            bounding: ALL & !(1 << 5),
            ambient: 0,
        };
        let after = before.after_exec(RootIds {
            effective: true,
            real: true,
        });
        assert_eq!(after.permitted, ALL & !(1 << 5));
        assert_eq!(after.effective, after.permitted);
        assert_eq!(after.inheritable, 1 << 3);
        assert_eq!(after.bounding, before.bounding);
        assert_eq!(after.ambient, 0);
    }

    #[test]
    fn real_root_only_gets_permitted_but_not_effective() {
        let before = CapabilitySets {
            effective: ALL,
            permitted: ALL,
            inheritable: 0,
            bounding: ALL,
            ambient: 1 << 7,
        };
        let after = before.after_exec(RootIds {
            effective: false,
            real: true,
        });
        assert_eq!(after.permitted, ALL);
        assert_eq!(after.effective, 1 << 7, "pE' = pA' without effective root");
        assert_eq!(after.ambient, 1 << 7);
    }

    #[test]
    fn non_root_exec_keeps_only_ambient() {
        let before = CapabilitySets {
            effective: ALL,
            permitted: ALL,
            inheritable: (1 << 7) | (1 << 35),
            bounding: ALL,
            ambient: 1 << 7,
        };
        let after = before.after_exec(RootIds::default());
        assert_eq!(after.permitted, 1 << 7);
        assert_eq!(after.effective, 1 << 7);
        assert_eq!(after.inheritable, (1 << 7) | (1 << 35));
        assert_eq!(after.bounding, ALL);
        assert_eq!(after.ambient, 1 << 7);

        let none = CapabilitySets {
            ambient: 0,
            ..before
        }
        .after_exec(RootIds::default());
        assert_eq!((none.permitted, none.effective), (0, 0));
    }

    #[test]
    fn unimplemented_launcher_personality_covers_each_refused_bit() {
        for bit in [
            PERSONALITY_EXECUTION_DOMAIN,
            PERSONALITY_ADDR_COMPAT_LAYOUT,
            PERSONALITY_MMAP_PAGE_ZERO,
            PERSONALITY_SHORT_INODE,
        ] {
            assert_ne!(bit & UNIMPLEMENTED_LAUNCHER_PERSONALITY, 0, "bit {bit:#x}");
        }
        // The bits LinuxEmu does implement stay allowed.
        for bit in [libc::ADDR_NO_RANDOMIZE as u32, 0x0002_0000, 0x0400_0000] {
            assert_eq!(bit & UNIMPLEMENTED_LAUNCHER_PERSONALITY, 0, "bit {bit:#x}");
        }
    }

    #[test]
    fn launcher_credentials_are_this_process_s() {
        let credentials = LauncherCredentials::get().unwrap();
        // SAFETY: geteuid and getuid cannot fail.
        let (euid, uid) = unsafe { (libc::geteuid(), libc::getuid()) };
        assert_eq!(credentials.root.effective, euid == 0);
        assert_eq!(credentials.root.real, uid == 0);
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let field = |name: &str| {
            let line = status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .unwrap();
            u64::from_str_radix(line.trim(), 16).unwrap()
        };
        assert_eq!(credentials.capabilities.inheritable, field("CapInh:"));
        assert_eq!(credentials.capabilities.permitted, field("CapPrm:"));
        assert_eq!(credentials.capabilities.effective, field("CapEff:"));
        assert_eq!(credentials.capabilities.bounding, field("CapBnd:"));
        assert_eq!(credentials.capabilities.ambient, field("CapAmb:"));
        let umask = status
            .lines()
            .find_map(|line| line.strip_prefix("Umask:"))
            .unwrap();
        assert_eq!(
            credentials.umask,
            libc::mode_t::from_str_radix(umask.trim(), 8).unwrap()
        );
        // SAFETY: the query sentinel takes no pointer.
        let personality = unsafe { libc::personality(u32::MAX as libc::c_ulong) };
        assert_eq!(credentials.personality, personality as u32);
        assert_eq!(
            guest_personality(credentials.personality),
            credentials.personality | libc::ADDR_NO_RANDOMIZE as u32
        );
        assert_eq!(
            credentials.capabilities.bounding & !capability_mask(),
            0,
            "no bounding bit above the host's last capability"
        );
    }
}

/// The user who launched a standalone run, fixed for the whole run.
///
/// A guest is a process its launcher spawns, so it gets that launcher's one
/// user ID, one group ID and one group list. They're settled before the
/// stack is built and they never change, which is what lets every place a
/// guest can read an ID answer from the same object. Capabilities aren't
/// here, because those stay per task.
///
/// Nobody can make one up. The fields are private, and the only public way
/// in is [`LauncherIdentity::read`], since an identity anyone can
/// fabricate is one that can claim to be root. Tests have their own
/// constructor.
#[derive(Debug, Eq, PartialEq)]
pub struct LauncherIdentity {
    uid: u32,
    gid: u32,
    groups: Arc<[u32]>,
}

impl LauncherIdentity {
    /// The launcher's user ID.
    pub const fn uid(&self) -> u32 {
        self.uid
    }

    /// The launcher's group ID.
    pub const fn gid(&self) -> u32 {
        self.gid
    }

    /// The launcher's supplementary groups, in the host's order.
    pub fn groups(&self) -> &[u32] {
        &self.groups
    }

    /// An identity a test chose, so a case can ask for IDs the host can't
    /// have by accident. Production code has no equivalent.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_test(uid: u32, gid: u32, groups: &[u32]) -> Arc<Self> {
        Arc::new(Self {
            uid,
            gid,
            groups: Arc::from(groups),
        })
    }
}

/// Why a launcher can't be a standalone guest's identity.
#[derive(Debug, thiserror::Error)]
pub enum LauncherIdentityError {
    /// The guest gets one number, so real and effective have to agree.
    #[error("the launcher's real and effective IDs differ")]
    RealAndEffectiveDiffer,
    /// LinuxEmu's own threads open the guest's files, so the filesystem
    /// ID decides access and who owns a new file.
    #[error("the launcher's filesystem ID differs from its effective ID")]
    FilesystemDiffers,
    /// The cached credentials came from whichever thread asked first.
    /// Otherwise the guest's IDs and capabilities could describe two
    /// threads.
    #[error("this thread's capabilities differ from the cached launcher credentials")]
    CapabilitiesDiffer,
    /// A host call failed.
    #[error("reading the launcher's identity: {0}")]
    Host(#[from] std::io::Error),
}

/// What admission saw, so its decision can be tested on states an
/// ordinary user can't create.
#[derive(Clone, Debug)]
pub(crate) struct ObservedIdentity {
    pub(crate) uid: [u32; 3],
    pub(crate) gid: [u32; 3],
    pub(crate) filesystem: (u32, u32),
    pub(crate) groups: Vec<u32>,
    pub(crate) capabilities: CapabilitySets,
    pub(crate) cached: CapabilitySets,
}

/// The decision, with no host call in it. Saved IDs aren't checked,
/// because Linux resets them on exec, and a root launcher is allowed:
/// its guest is honestly root.
pub(crate) fn admit(
    seen: ObservedIdentity,
) -> Result<Arc<LauncherIdentity>, LauncherIdentityError> {
    if seen.uid[0] != seen.uid[1] || seen.gid[0] != seen.gid[1] {
        return Err(LauncherIdentityError::RealAndEffectiveDiffer);
    }
    if seen.filesystem != (seen.uid[1], seen.gid[1]) {
        return Err(LauncherIdentityError::FilesystemDiffers);
    }
    if seen.capabilities != seen.cached {
        return Err(LauncherIdentityError::CapabilitiesDiffer);
    }
    Ok(Arc::new(LauncherIdentity {
        uid: seen.uid[1],
        gid: seen.gid[1],
        groups: Arc::from(seen.groups),
    }))
}

impl LauncherIdentity {
    /// Reads the calling thread's identity, refusing a launcher whose
    /// IDs don't describe one user. This isn't part of
    /// [`LauncherCredentials::get`], because a tool-hosted run accepts
    /// launchers this would refuse.
    ///
    /// A launcher inside a user namespace is a named limit: Linux
    /// answers EINVAL for an ID with no mapping, and LinuxEmu doesn't
    /// know about either.
    pub fn read() -> Result<Arc<Self>, LauncherIdentityError> {
        let (uid, gid) = crate::r#unsafe::host_res_ids()?;
        admit(ObservedIdentity {
            uid,
            gid,
            filesystem: crate::r#unsafe::host_fs_ids(),
            groups: crate::r#unsafe::host_groups()?,
            capabilities: read_capability_sets()?,
            cached: LauncherCredentials::get()?.capabilities,
        })
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    fn seen() -> ObservedIdentity {
        let sets = CapabilitySets {
            effective: 1,
            permitted: 2,
            inheritable: 3,
            bounding: 4,
            ambient: 5,
        };
        ObservedIdentity {
            uid: [4321, 4321, 9999],
            gid: [8765, 8765, 9999],
            filesystem: (4321, 8765),
            groups: vec![2222, 1111],
            capabilities: sets,
            cached: sets,
        }
    }

    #[test]
    fn admission_checks_each_id_and_accepts_a_different_saved_one() {
        let identity = admit(seen()).expect("a differing saved ID is fine");
        assert_eq!((identity.uid(), identity.gid()), (4321, 8765));
        assert_eq!(identity.groups(), [2222, 1111], "the host's order stays");

        for change in [
            |s: &mut ObservedIdentity| s.uid[0] = 1,
            |s: &mut ObservedIdentity| s.gid[0] = 1,
        ] {
            let mut bad = seen();
            change(&mut bad);
            assert!(matches!(
                admit(bad),
                Err(LauncherIdentityError::RealAndEffectiveDiffer)
            ));
        }
        for filesystem in [(1, 8765), (4321, 1)] {
            let mut bad = seen();
            bad.filesystem = filesystem;
            assert!(matches!(
                admit(bad),
                Err(LauncherIdentityError::FilesystemDiffers)
            ));
        }
        let mut bad = seen();
        bad.capabilities.effective = 0;
        assert!(matches!(
            admit(bad),
            Err(LauncherIdentityError::CapabilitiesDiffer)
        ));

        let mut root = seen();
        root.uid = [0, 0, 0];
        root.gid = [0, 0, 0];
        root.filesystem = (0, 0);
        assert_eq!(admit(root).expect("root is honestly root").uid(), 0);
    }
}

/// Whether Linux would change a guest's credentials by running this
/// file. A standalone guest keeps its launcher's identity, so running
/// one anyway would be safe and silently wrong.
///
/// A program the guest already owns isn't refused: Linux changes no
/// ID, keeps the ambient set and leaves `AT_SECURE` at 0. This is
/// stricter than Linux under `no_new_privs`, and for a capability
/// attribute that grants nothing.
pub(crate) fn exec_changes_credentials(
    mode: u32,
    owner: u32,
    group: u32,
    nosuid: bool,
    capabilities: bool,
    identity: &LauncherIdentity,
) -> bool {
    if nosuid {
        return false;
    }
    capabilities
        || (mode & libc::S_ISUID != 0 && owner != identity.uid())
        || (mode & libc::S_ISGID != 0 && mode & 0o010 != 0 && group != identity.gid())
}

/// The refusal for such a program, or the host error that stopped the
/// check. No file at all is refused too: a standalone run shouldn't
/// be able to get there.
pub(crate) fn check_executable_credentials(
    file: Option<&std::fs::File>,
    identity: &LauncherIdentity,
) -> Result<Option<reverie::UnsupportedRefusal>, std::io::Error> {
    let refused = |diagnostic| {
        Some(reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::Credentials,
            reverie::Errno::ENOSYS,
            diagnostic,
        ))
    };
    let Some(file) = file else {
        return Ok(refused("a standalone exec has no opened file to check"));
    };
    let (mode, owner, group, nosuid, capabilities) =
        crate::r#unsafe::host_executable_credentials(file)?;
    Ok(exec_changes_credentials(mode, owner, group, nosuid, capabilities, identity)
        .then(|| refused("the program's set-ID bits or file capabilities would change the guest's credentials"))
        .flatten())
}

#[cfg(test)]
mod exec_credential_tests {
    use super::*;

    #[test]
    fn only_a_real_credential_change_is_refused() {
        let identity = LauncherIdentity::for_test(4321, 8765, &[1111]);
        let check = |mode, owner, group, nosuid, caps| {
            exec_changes_credentials(mode, owner, group, nosuid, caps, &identity)
        };
        assert!(check(0o4755, 0, 8765, false, false));
        assert!(
            !check(0o4755, 4321, 8765, false, false),
            "one's own program"
        );
        assert!(check(0o2755, 4321, 1111, false, false));
        assert!(!check(0o2744, 4321, 1111, false, false), "no group execute");
        assert!(!check(0o2755, 4321, 8765, false, false));
        assert!(check(0o755, 4321, 8765, false, true));
        assert!(!check(0o6755, 0, 0, true, true), "nosuid ignores all three");
        assert!(!check(0o755, 0, 0, false, false));
    }
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW: Review standalone resource limits and which ones
// state enforces.

/// One resource limit, in `prlimit64`'s units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceLimit {
    pub current: u64,
    pub maximum: u64,
}

/// A standalone process's limits: the two state enforces, the stack
/// the layout maps, and the launcher's values for the rest.
///
/// The launcher seeds every resource, because a guest is a process
/// its launcher spawned and NICE, MEMLOCK and the others aren't
/// unlimited there. Only NOFILE and CORE change, though, since only
/// those two are enforced here; a real change to anything else,
/// including AS and DATA until the memory accounting settles, is a
/// typed refusal rather than decoration. The stack isn't the
/// launcher's: LinuxEmu maps 8 MiB of it whatever the launcher had,
/// and reporting more would be a lie a program can catch by recursing.
/// Its limit changes only where the memory has room for the stack to
/// grow that far (`ElfExecutor::grow_stack`).
///
/// Guest descriptors are host descriptors in this process, so a soft
/// NOFILE above the host's own soft limit wouldn't be backed: the
/// guest would hit the host's EMFILE first. `host_nofile` keeps that
/// ceiling, and raising past it is refused by name.
#[derive(Clone, Copy, Debug)]
pub struct ResourceLimits {
    pub nofile: ResourceLimit,
    pub core: ResourceLimit,
    pub(crate) stack: ResourceLimit,
    /// The largest soft stack limit the memory has room for, or `None`
    /// where it holds the one stack the loader maps.
    stack_room: Option<u64>,
    launcher: [ResourceLimit; 16],
    host_nofile: u64,
}

impl ResourceLimits {
    /// The limits a new process starts with.
    pub fn from_launcher(standalone: bool) -> Self {
        let limit = |resource: i32| {
            let (current, maximum) =
                crate::r#unsafe::host_limit(resource as libc::__rlimit_resource_t);
            ResourceLimit { current, maximum }
        };
        let launcher = std::array::from_fn(|resource| limit(resource as i32));
        let nofile = launcher[libc::RLIMIT_NOFILE as usize];
        Self {
            nofile: ResourceLimit {
                current: nofile.current.min(1 << 20),
                maximum: nofile.maximum.min(1 << 20),
            },
            core: launcher[libc::RLIMIT_CORE as usize],
            stack: ResourceLimit {
                current: crate::elf::STACK_LIMIT,
                maximum: u64::MAX,
            },
            stack_room: None,
            launcher,
            host_nofile: if standalone {
                // Runtimes raise soft to hard at startup, so back that
                // raise now rather than refusing a call Linux allows.
                // Only a standalone run does this: a tool-hosted guest's
                // bound is the live host limit and stays as it was. The
                // adjustment lock keeps a copy's replacement, which
                // saves and restores the soft limit, from undoing it.
                // The runner loads one guest per process, so no second
                // guest reads the raised limit as its launcher's.
                let _adjustment = crate::executor::NOFILE_LIMIT_ADJUSTMENT
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                crate::r#unsafe::raise_host_nofile(nofile.maximum.min(1 << 20))
            } else {
                nofile.current
            },
        }
    }

    /// The same limits in a memory that has `room` for the stack.
    pub(crate) fn with_stack_room(self, room: u64) -> Self {
        Self {
            stack_room: (room > crate::elf::STACK_LIMIT).then_some(room),
            ..self
        }
    }

    /// How large the process's stack may get. A Tool that hosts the run
    /// answers `prlimit64` itself, so the program's limit isn't known here
    /// then, and only the room for the stack counts.
    pub(crate) fn largest_stack(&self, hosted_by_tool: bool) -> u64 {
        match self.stack_room {
            Some(room) if hosted_by_tool => room,
            _ => self.stack.current,
        }
    }

    /// What a guest reads for `resource`, or `None` where Linux gives
    /// EINVAL.
    pub fn get(&self, resource: i32) -> Option<ResourceLimit> {
        if !(0..=15).contains(&resource) {
            return None;
        }
        Some(match resource {
            x if x == libc::RLIMIT_NOFILE as i32 => self.nofile,
            x if x == libc::RLIMIT_CORE as i32 => self.core,
            x if x == libc::RLIMIT_STACK as i32 => self.stack,
            x => self.launcher[x as usize],
        })
    }

    /// Stores a validated change, and says whether state carries and
    /// can back it.
    pub fn set(&mut self, resource: i32, limit: ResourceLimit) -> bool {
        match resource {
            x if x == libc::RLIMIT_NOFILE as i32 => {
                if limit.current > self.host_nofile {
                    return false;
                }
                self.nofile = limit;
            }
            x if x == libc::RLIMIT_CORE as i32 => self.core = limit,
            x if x == libc::RLIMIT_STACK as i32
                && self.stack_room.is_some_and(|room| limit.current <= room) =>
            {
                self.stack = limit;
            }
            _ => return false,
        }
        true
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    /// Guest descriptors live in this process, so a soft limit the
    /// host wouldn't honour isn't stored. The ceiling is set by hand
    /// here, because a CI host's soft and hard limits often agree and
    /// the case would otherwise never discriminate.
    #[test]
    fn a_nofile_the_host_cant_back_isnt_stored() {
        let mut limits = ResourceLimits::from_launcher(true);
        limits.host_nofile = 8;
        limits.nofile = ResourceLimit {
            current: 8,
            maximum: 64,
        };
        assert!(!limits.set(
            libc::RLIMIT_NOFILE as i32,
            ResourceLimit {
                current: 9,
                maximum: 64
            }
        ));
        assert_eq!(limits.nofile.current, 8, "the refusal kept the limit");
        assert!(limits.set(
            libc::RLIMIT_NOFILE as i32,
            ResourceLimit {
                current: 8,
                maximum: 32
            }
        ));
        assert!(!limits.set(
            libc::RLIMIT_AS as i32,
            ResourceLimit {
                current: 1,
                maximum: 1
            }
        ));
    }
}
