/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Filesystem-creating mounts: admission in `do_new_mount`'s order
//! (mount(2) ERRORS), tmpfs effective options from the presented
//! memory size (`tmpfs(5)` size/nr_inodes defaults: half of RAM and
//! half the page count), and commits through the table engine.

mod common;

use common::*;
use linux_ns_model::*;

/// Presents tmpfs, proc and sysfs; refuses the rest by name.
struct Presented {
    memory: u64,
}

impl Presentation for Presented {
    fn filesystem_view(&self, facts: &FsFacts) -> StatfsView {
        FixedPresentation.filesystem_view(facts)
    }
    fn memory_size(&self) -> u64 {
        self.memory
    }
    fn new_filesystem_facts(
        &self,
        fs_type: &[u8],
        source: &[u8],
        data: Option<&[u8]>,
    ) -> Option<FsFacts> {
        let magic = match fs_type {
            b"tmpfs" => 0x0102_1994,
            b"proc" => 0x9fa0,
            b"sysfs" => 0x6265_6572,
            _ => return None,
        };
        let mut super_options = b"rw".to_vec();
        if let Some(d) = data.filter(|d| !d.is_empty()) {
            super_options.push(b',');
            super_options.extend_from_slice(d);
        }
        Some(FsFacts {
            fs_type: fs_type.to_vec(),
            source: source.to_vec(),
            super_options,
            magic,
            dev_major: 0,
            block_size: 4096,
            name_max: 255,
        })
    }
}

const GIB: u64 = 1 << 30;

#[derive(Debug)]
enum Want {
    Admit(Option<&'static str>),
    Refuse(Errno, &'static str),
}

struct Case {
    name: &'static str,
    cite: &'static str,
    fs_type: Option<&'static [u8]>,
    data: Option<&'static [u8]>,
    target_type: FileType,
    memory: u64,
    want: Want,
}

#[test]
fn new_filesystem_admission_table() {
    use FileType::*;
    let cases = [
        Case {
            name: "tmpfs with no options: explicit defaults from the presented memory",
            cite: "tmpfs(5) size: default half of RAM; nr_inodes: default half the RAM pages",
            fs_type: Some(b"tmpfs"),
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Admit(Some("size=524288k,nr_inodes=131072")),
        },
        Case {
            name: "tmpfs size as a percentage",
            cite: "tmpfs(5) size: may have a % suffix to limit the instance to a percentage of RAM",
            fs_type: Some(b"tmpfs"),
            data: Some(b"mode=755,size=25%"),
            target_type: Directory,
            memory: GIB,
            want: Want::Admit(Some("mode=755,size=262144k,nr_inodes=131072")),
        },
        Case {
            name: "tmpfs explicit size rounds up to whole pages",
            cite: "tmpfs(5) size: the size is rounded up to entire pages",
            fs_type: Some(b"tmpfs"),
            data: Some(b"size=1k,nr_inodes=100"),
            target_type: Directory,
            memory: GIB,
            want: Want::Admit(Some("size=4k,nr_inodes=100")),
        },
        Case {
            name: "tmpfs with a presented memory far smaller than the host's",
            cite: "tmpfs(5) defaults follow the (presented) RAM size",
            fs_type: Some(b"tmpfs"),
            data: Some(b""),
            target_type: Directory,
            memory: 64 << 20,
            want: Want::Admit(Some("size=32768k,nr_inodes=8192")),
        },
        Case {
            name: "tmpfs size with a suffix",
            cite: "tmpfs(5) size: k, m or g suffix",
            fs_type: Some(b"tmpfs"),
            data: Some(b"size=10m"),
            target_type: Directory,
            memory: GIB,
            want: Want::Admit(Some("size=10240k,nr_inodes=131072")),
        },
        Case {
            name: "tmpfs bad size value",
            cite: "mount(2) ERRORS EINVAL (tmpfs: bad value for size)",
            fs_type: Some(b"tmpfs"),
            data: Some(b"size=abc"),
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EINVAL, "bad-mount-data"),
        },
        Case {
            name: "tmpfs option the model does not know",
            cite: "refused by name: an option whose kernel handling is not modeled",
            fs_type: Some(b"tmpfs"),
            data: Some(b"frobnicate=1"),
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EPERM, "tmpfs-option"),
        },
        Case {
            name: "proc (data passed as is)",
            cite: "proc(5) mount options",
            fs_type: Some(b"proc"),
            data: Some(b"hidepid=2"),
            target_type: Directory,
            memory: GIB,
            want: Want::Admit(None),
        },
        Case {
            name: "no filesystem type",
            cite: "mount(2) do_new_mount: a NULL filesystemtype is EINVAL",
            fs_type: None,
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EINVAL, "missing-fs-type"),
        },
        Case {
            name: "a type outside the model's lists",
            cite: "get_fs_type (fs/filesystems.c): ENODEV only if no registered or loadable \
                   (request_module fs-<name>) type has the name, a host fact: refused by name",
            fs_type: Some(b"nosuchfs"),
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EPERM, "new-filesystem:unmodeled"),
        },
        Case {
            name: "fuse with a subtype resolves to fuse",
            cite: "get_fs_type: a dotted name finds its base type, kept when it has \
                   FS_HAS_SUBTYPE (fuse, fs/fuse/inode.c): refused by name as fuse",
            fs_type: Some(b"fuse.fuse-overlayfs"),
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EPERM, "new-filesystem:fuse"),
        },
        Case {
            name: "fuseblk with a subtype resolves to fuseblk",
            cite: "get_fs_type: fuseblk has FS_HAS_SUBTYPE (fs/fuse/inode.c)",
            fs_type: Some(b"fuseblk.ntfs"),
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EPERM, "new-filesystem:fuseblk"),
        },
        Case {
            name: "cpuset exists only with CONFIG_CPUSETS_V1",
            cite: "cgroup_init (kernel/cgroup/cgroup.c) registers cpuset under \
                   CONFIG_CPUSETS_V1: a host fact, refused by name",
            fs_type: Some(b"cpuset"),
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EPERM, "new-filesystem:unmodeled"),
        },
        Case {
            name: "binder exists only with CONFIG_ANDROID_BINDERFS",
            cite: "binderfs registers binder under CONFIG_ANDROID_BINDERFS: refused by name",
            fs_type: Some(b"binder"),
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EPERM, "new-filesystem:unmodeled"),
        },
        Case {
            name: "bcachefs exists only as an out-of-tree module",
            cite: "removed from mainline in Linux 6.18; request_module may still load one: \
                   refused by name",
            fs_type: Some(b"bcachefs"),
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EPERM, "new-filesystem:unmodeled"),
        },
        Case {
            name: "an empty type",
            cite: "get_fs_type(\"\") answers from the registered set and request_module: \
                   refused by name",
            fs_type: Some(b""),
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EPERM, "new-filesystem:unmodeled"),
        },
        Case {
            name: "a dotted name on a modeled type",
            cite: "get_fs_type: tmpfs lacks FS_HAS_SUBTYPE (mm/shmem.c), so NULL whether or \
                   not it is registered; do_new_mount: ENODEV",
            fs_type: Some(b"tmpfs.x"),
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::ENODEV, "unknown-fs-type"),
        },
        Case {
            name: "a modeled type with an empty subtype",
            cite: "get_fs_type: the dot alone rejects overlay (fs/overlayfs/super.c, no \
                   FS_HAS_SUBTYPE): ENODEV before do_new_mount's empty-subtype EINVAL",
            fs_type: Some(b"overlay."),
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::ENODEV, "unknown-fs-type"),
        },
        Case {
            name: "a dotted name on a known unmodeled type",
            cite: "ext4.x is ENODEV only if the type registered as ext4 lacks FS_HAS_SUBTYPE, \
                   which the model does not hold for every host: refused by name",
            fs_type: Some(b"ext4.x"),
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EPERM, "new-filesystem:unmodeled"),
        },
        Case {
            name: "known filesystem type the model does not create",
            cite: "refused by name (EPERM, naming the type)",
            fs_type: Some(b"ext4"),
            data: None,
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EPERM, "new-filesystem:ext4"),
        },
        Case {
            name: "modeled type the consumer does not present",
            cite: "refused by name (Presentation::new_filesystem_facts is None)",
            fs_type: Some(b"devpts"),
            data: Some(b"newinstance,ptmxmode=0666"),
            target_type: Directory,
            memory: GIB,
            want: Want::Refuse(errno::EPERM, "new-filesystem-not-presented"),
        },
        Case {
            name: "new filesystem onto a regular file",
            cite: "mount(2) ERRORS ENOTDIR (graft_tree: a directory root onto a non-directory)",
            fs_type: Some(b"tmpfs"),
            data: None,
            target_type: RegularFile,
            memory: GIB,
            want: Want::Refuse(errno::ENOTDIR, "type-mismatch"),
        },
    ];
    for case in &cases {
        let (mut model, ns, _ids) = seeded_standard();
        let caller = caller(&model, ns, true);
        let req = Request::Mount(MountRequest {
            source: Some(b"none".to_vec()),
            target: b"/mnt".to_vec(),
            fs_type: case.fs_type.map(<[u8]>::to_vec),
            flags: 0,
            data: case.data.map(<[u8]>::to_vec),
        });
        assert_eq!(req.operands().len(), 1);
        let lookups = [Ok(fact(kid::ROOT, b"mnt", case.target_type, false))];
        let presentation = Presented {
            memory: case.memory,
        };
        let decision = model
            .admit_with_presentation(&caller, &req, &lookups, &presentation)
            .expect("no divergence");
        match (decision, &case.want) {
            (Decision::Admit(p), Want::Admit(eff)) => {
                assert_eq!(
                    p.effective_data()
                        .map(|d| String::from_utf8_lossy(d).into_owned()),
                    eff.map(str::to_owned),
                    "{} ({})",
                    case.name,
                    case.cite
                );
            }
            (Decision::Refuse(r), Want::Refuse(e, name)) => {
                assert_eq!(r.errno, *e, "{} ({})", case.name, case.cite);
                assert_eq!(r.reason.name(), *name, "{} ({})", case.name, case.cite);
            }
            (Decision::Admit(_), want) => panic!("{}: admitted, wanted {want:?}", case.name),
            (Decision::Refuse(r), want) => panic!(
                "{}: refused {} {}, wanted {want:?}",
                case.name,
                r.errno.code(),
                r.reason.name()
            ),
        }
    }
    assert_eq!(cases.len(), 22);
}

#[test]
fn new_filesystem_without_presentation_is_refused_by_name() {
    let (mut model, ns, _ids) = seeded_standard();
    let caller = caller(&model, ns, true);
    let req = Request::Mount(MountRequest {
        source: Some(b"tmpfs".to_vec()),
        target: b"/mnt".to_vec(),
        fs_type: Some(b"tmpfs".to_vec()),
        flags: 0,
        data: None,
    });
    let lookups = [Ok(fact(kid::ROOT, b"mnt", FileType::Directory, false))];
    let Decision::Refuse(r) = model.admit_lookups(&caller, &req, &lookups).unwrap() else {
        panic!("admitted without a presentation");
    };
    assert_eq!(r.errno, errno::EPERM);
    assert_eq!(r.reason.name(), "new-filesystem-needs-presentation");
}

fn row(id: u64, parent: u64, at: &str, ty: &str, sb: u64) -> KernelMount {
    KernelMount {
        mount_id: id,
        parent_id: parent,
        mount_point: at.as_bytes().to_vec(),
        root: b"/".to_vec(),
        fs_type: ty.as_bytes().to_vec(),
        source: ty.as_bytes().to_vec(),
        superblock: sb,
        attributes: MOUNT_ATTR_RELATIME,
        peer_group: 0,
        master: 0,
        unbindable: false,
    }
}

/// A tmpfs under a shared parent gets a new superblock and a new
/// peer group (sharedsubtree.rst: a mount under a shared mount is
/// shared); per-mount flags come from the call; the render shows
/// the presented options; a second sysfs reusing the first's
/// superblock (keyed per network namespace) shares it.
#[test]
fn new_filesystem_commits() {
    let mut model = Model::new();
    let mut ids = CounterIds::default();
    let user = model.add_namespace(NsKind::User, None, None, &mut ids);
    let ns = model.add_namespace(NsKind::Mount, None, Some(user), &mut ids);
    let mut root = row(10, 9, "/", "ext4", 1);
    root.peer_group = 4;
    model
        .seed_from_kernel(
            ns,
            &[root.clone()],
            &mut |_r: &KernelMount| KernelSeed {
                fs: tmpfs_facts(),
                root: None,
                locks: MountLocks::default(),
                sb_owner: None,
                created: Timespec { sec: 1, nsec: 0 },
            },
            &mut ids,
        )
        .unwrap();
    let r = model.namespace_root(ns).unwrap();
    let caller = CallerContext {
        task: TaskKey(1),
        mount_ns: ns,
        root: PathInNs {
            mount: r,
            below_root: Vec::new(),
        },
        cwd: PathInNs {
            mount: r,
            below_root: Vec::new(),
        },
        cap_sys_admin_in_owner: true,
    };
    let presentation = Presented { memory: GIB };
    let mount = |model: &mut Model,
                 ids: &mut CounterIds,
                 target: &str,
                 ty: &str,
                 flags: u64,
                 table: Vec<KernelMount>|
     -> Committed {
        let req = Request::Mount(MountRequest {
            source: Some(ty.as_bytes().to_vec()),
            target: target.as_bytes().to_vec(),
            fs_type: Some(ty.as_bytes().to_vec()),
            flags,
            data: None,
        });
        let lookups = [Ok(fact(
            10,
            &target.as_bytes()[1..],
            FileType::Directory,
            false,
        ))];
        let Decision::Admit(p) = model
            .admit_with_presentation(&caller, &req, &lookups, &presentation)
            .unwrap()
        else {
            panic!("refused {ty}");
        };
        p.commit(
            Observed::Table {
                result: Ok(0),
                mounts: table,
            },
            ids,
            &mut FixedClock,
        )
        .unwrap_or_else(|d| panic!("{ty}: {d}"))
    };
    let mut dev = row(11, 10, "/dev", "tmpfs", 2);
    dev.peer_group = 5;
    dev.attributes = MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID;
    let done = mount(
        &mut model,
        &mut ids,
        "/dev",
        "tmpfs",
        MS_NOSUID,
        vec![root.clone(), dev.clone()],
    );
    let d = model.mount(done.created[0]).unwrap();
    assert!(d.propagation.peer_group().is_some());
    assert_ne!(
        model.device_of(d.id),
        model.device_of(r),
        "a new superblock"
    );
    let info = mountinfo(&model, ns);
    assert!(
        info.contains(" /dev rw,nosuid,relatime shared:")
            && info.contains(" - tmpfs tmpfs rw,size=524288k,nr_inodes=131072\n"),
        "{info}"
    );
    let mut sys1 = row(12, 10, "/sys", "sysfs", 3);
    sys1.peer_group = 6;
    let done1 = mount(
        &mut model,
        &mut ids,
        "/sys",
        "sysfs",
        0,
        vec![root.clone(), dev.clone(), sys1.clone()],
    );
    let mut sys2 = row(13, 10, "/sys2", "sysfs", 3);
    sys2.peer_group = 7;
    let done2 = mount(
        &mut model,
        &mut ids,
        "/sys2",
        "sysfs",
        0,
        vec![root, dev, sys1, sys2],
    );
    assert_eq!(
        model.device_of(done1.created[0]),
        model.device_of(done2.created[0]),
        "the kernel reused the namespace's sysfs superblock"
    );
}

/// A keyed filesystem type (sysfs per network namespace, mqueue per IPC
/// namespace, cgroup2 for the whole host) can give a new mount an existing
/// superblock. The mount still shows the source its own call passed
/// (`do_new_mount` sets `fc->source`, which becomes `mnt_devname`, the
/// `mountinfo` mount source), while the superblock options and device are
/// the shared superblock's.
#[test]
fn a_reused_keyed_superblock_shows_each_mounts_own_source() {
    let mut model = Model::new();
    let mut ids = CounterIds::default();
    let user = model.add_namespace(NsKind::User, None, None, &mut ids);
    let ns = model.add_namespace(NsKind::Mount, None, Some(user), &mut ids);
    let root = row(10, 9, "/", "ext4", 1);
    model
        .seed_from_kernel(
            ns,
            std::slice::from_ref(&root),
            &mut |_r: &KernelMount| KernelSeed {
                fs: tmpfs_facts(),
                root: None,
                locks: MountLocks::default(),
                sb_owner: None,
                created: Timespec { sec: 1, nsec: 0 },
            },
            &mut ids,
        )
        .unwrap();
    let r = model.namespace_root(ns).unwrap();
    let caller = CallerContext {
        task: TaskKey(1),
        mount_ns: ns,
        root: PathInNs {
            mount: r,
            below_root: Vec::new(),
        },
        cwd: PathInNs {
            mount: r,
            below_root: Vec::new(),
        },
        cap_sys_admin_in_owner: true,
    };
    let presentation = Presented { memory: GIB };
    let mount = |model: &mut Model,
                 ids: &mut CounterIds,
                 source: &str,
                 target: &str,
                 table: Vec<KernelMount>|
     -> Committed {
        let req = Request::Mount(MountRequest {
            source: Some(source.as_bytes().to_vec()),
            target: target.as_bytes().to_vec(),
            fs_type: Some(b"sysfs".to_vec()),
            flags: 0,
            data: None,
        });
        let lookups = [Ok(fact(
            10,
            &target.as_bytes()[1..],
            FileType::Directory,
            false,
        ))];
        let Decision::Admit(p) = model
            .admit_with_presentation(&caller, &req, &lookups, &presentation)
            .unwrap()
        else {
            panic!("refused {target}");
        };
        p.commit(
            Observed::Table {
                result: Ok(0),
                mounts: table,
            },
            ids,
            &mut FixedClock,
        )
        .unwrap_or_else(|d| panic!("{target}: {d}"))
    };
    let first = row(12, 10, "/s1", "sysfs", 3);
    let done1 = mount(
        &mut model,
        &mut ids,
        "sysA",
        "/s1",
        vec![root.clone(), first.clone()],
    );
    let second = row(13, 10, "/s2", "sysfs", 3);
    let done2 = mount(
        &mut model,
        &mut ids,
        "sysB",
        "/s2",
        vec![root, first, second],
    );
    assert_eq!(
        model.device_of(done1.created[0]),
        model.device_of(done2.created[0]),
        "the kernel reused the superblock"
    );
    let info = mountinfo(&model, ns);
    assert!(
        info.contains(" /s1 rw,relatime - sysfs sysA rw\n"),
        "{info}"
    );
    assert!(
        info.contains(" /s2 rw,relatime - sysfs sysB rw\n"),
        "{info}"
    );
    let listing = String::from_utf8(model.render_mounts(
        ns,
        &PathInNs {
            mount: r,
            below_root: Vec::new(),
        },
    ))
    .unwrap();
    assert!(
        listing.contains("sysA /s1 sysfs rw,relatime 0 0\n"),
        "{listing}"
    );
    assert!(
        listing.contains("sysB /s2 sysfs rw,relatime 0 0\n"),
        "{listing}"
    );
}
