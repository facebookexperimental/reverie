/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Whole container-runtime mount sequences through the uniform
//! table observation: the model is seeded from a kernel table, each
//! step is admitted, "performed" by handing over the table a kernel
//! would show afterwards, and committed. The tables follow the
//! kernel's rules as cited per step; the differential test checks
//! the same rules against the running kernel.
//!
//! The first sequence is the layer-extraction prologue of a
//! container storage library (chroot by pivot): unshare a mount
//! namespace, make it recursively slave, recursively bind the
//! extraction directory onto itself, pivot into it with the old root
//! at a fresh directory, make the old root recursively private and
//! detach it.

mod common;

use common::*;
use linux_ns_model::*;

/// One kernel row, with the defaults of a writable relatime mount.
fn row(id: u64, parent: u64, at: &str, root: &str, sb: u64) -> KernelMount {
    KernelMount {
        mount_id: id,
        parent_id: parent,
        mount_point: at.as_bytes().to_vec(),
        root: root.as_bytes().to_vec(),
        fs_type: b"tmpfs".to_vec(),
        source: b"tmpfs".to_vec(),
        superblock: sb,
        attributes: MOUNT_ATTR_RELATIME,
        peer_group: 0,
        master: 0,
        unbindable: false,
    }
}

fn shared(mut r: KernelMount, g: u64) -> KernelMount {
    r.peer_group = g;
    r
}

fn slave(mut r: KernelMount, g: u64) -> KernelMount {
    r.master = g;
    r
}

fn attrs(mut r: KernelMount, a: u64) -> KernelMount {
    r.attributes = a;
    r
}

/// Host-like table: `/` shared (group 1) over a hidden first mount
/// (999), `/proc` private and nosuid/nodev/noexec, `/storage`
/// shared (group 2).
fn host_table() -> Vec<KernelMount> {
    vec![
        shared(row(1000, 999, "/", "/", 1), 1),
        attrs(
            row(1001, 1000, "/proc", "/", 2),
            MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
        ),
        shared(row(1002, 1000, "/storage", "/", 3), 2),
    ]
}

fn seed_host() -> (Model, NsId, NsId, CounterIds) {
    let mut model = Model::new();
    let mut ids = CounterIds::default();
    let user = model.add_namespace(NsKind::User, None, None, &mut ids);
    let ns = model.add_namespace(NsKind::Mount, None, Some(user), &mut ids);
    model
        .seed_from_kernel(
            ns,
            &host_table(),
            &mut |_row: &KernelMount| KernelSeed {
                fs: tmpfs_facts(),
                root: None,
                locks: MountLocks::default(),
                sb_owner: Some(user),
                created: Timespec {
                    sec: 1_800_000_000,
                    nsec: 0,
                },
            },
            &mut ids,
        )
        .expect("seed");
    (model, ns, user, ids)
}

fn ctx(model: &Model, task: u64, ns: NsId, root: PathInNs, cwd: PathInNs) -> CallerContext {
    let _ = model;
    CallerContext {
        task: TaskKey(task),
        mount_ns: ns,
        root,
        cwd,
        cap_sys_admin_in_owner: true,
    }
}

fn at(mount: MountId, below: &str) -> PathInNs {
    PathInNs {
        mount,
        below_root: below.as_bytes().to_vec(),
    }
}

fn dir(kernel: u64, below: &str) -> IdentifiedPath {
    fact(
        kernel,
        below.as_bytes(),
        FileType::Directory,
        below.is_empty(),
    )
}

fn step(
    model: &mut Model,
    ids: &mut CounterIds,
    caller: &CallerContext,
    req: &Request,
    facts: &[IdentifiedPath],
    table: Vec<KernelMount>,
) -> Committed {
    assert_eq!(
        req.operands().len(),
        facts.len(),
        "operand count for {req:?}"
    );
    let Decision::Admit(p) = model.admit(caller, req, facts).expect("no divergence") else {
        panic!("refused: {req:?}");
    };
    p.commit(
        Observed::Table {
            result: Ok(0),
            mounts: table,
        },
        ids,
        &mut FixedClock,
    )
    .unwrap_or_else(|d| panic!("{req:?}: {d}"))
}

fn view(model: &Model, ns: NsId, root: &PathInNs) -> String {
    String::from_utf8(model.render_mountinfo(ns, root)).expect("utf-8")
}

/// The prologue in the caller's own user namespace: copies stay
/// peers of the originals until made slaves.
#[test]
fn storage_chroot_prologue_same_user_namespace() {
    let (mut model, host_ns, user, mut ids) = seed_host();
    let host_root = model.namespace_root(host_ns).unwrap();
    let host_before = view(&model, host_ns, &at(host_root, ""));
    let mut caller = ctx(&model, 7, host_ns, at(host_root, ""), at(host_root, "work"));
    model.register_task(TaskKey(7), host_ns);

    // 1. unshare(CLONE_NEWNS). mount_namespaces(7): the new table is
    //    a copy; shared mounts' copies are peers of the originals.
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &Request::NewNs(NewNsRequest {
            flags: CLONE_NEWNS,
            caller_user_ns: user,
            via: NsVia::Unshare,
        }),
        &[],
        vec![
            shared(row(2000, 1999, "/", "/", 1), 1),
            attrs(
                row(2001, 2000, "/proc", "/", 2),
                MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            ),
            shared(row(2002, 2000, "/storage", "/", 3), 2),
        ],
    );
    let ns = done.new_mount_ns.expect("new namespace");
    assert_eq!(model.task_mount_ns(TaskKey(7)), Some(ns));
    assert_eq!(done.created.len(), 3);
    let r = model.mount_by_kernel(2000).expect("copy bound");
    assert_eq!(model.namespace_root(ns), Some(r));
    assert_eq!(done.retargets.len(), 2);
    for rt in &done.retargets {
        assert_eq!(rt.scope, RetargetScope::Task(TaskKey(7)));
        assert_eq!(rt.to.mount, r);
        assert_eq!(rt.to.below_root, rt.from.below_root);
    }
    caller = ctx(&model, 7, ns, at(r, ""), at(r, "work"));
    let copy_group = model.mount(r).unwrap().propagation.peer_group();
    assert_eq!(
        copy_group,
        model.mount(host_root).unwrap().propagation.peer_group()
    );

    // 2. mount("", "/", "", MS_SLAVE|MS_REC). sharedsubtree.rst 2c:
    //    a shared mount with peers becomes a slave of its group; a
    //    private mount stays private.
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &Request::Mount(MountRequest {
            source: Some(Vec::new()),
            target: b"/".to_vec(),
            fs_type: Some(Vec::new()),
            flags: MS_SLAVE | MS_REC,
            data: None,
        }),
        &[dir(2000, "")],
        vec![
            slave(row(2000, 1999, "/", "/", 1), 1),
            attrs(
                row(2001, 2000, "/proc", "/", 2),
                MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            ),
            slave(row(2002, 2000, "/storage", "/", 3), 2),
        ],
    );
    assert_eq!(
        done.changed.len(),
        2,
        "/ and /storage changed, /proc did not"
    );

    // 3. mount(dir, dir, "bind", MS_BIND|MS_REC): a self rbind of the
    //    extraction directory. mount(2) MS_BIND|MS_REC; the copy of a
    //    slave source under a non-shared parent is a slave of the same
    //    master.
    let path = "/storage/overlay/l1/diff";
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &Request::Mount(MountRequest {
            source: Some(path.as_bytes().to_vec()),
            target: path.as_bytes().to_vec(),
            fs_type: Some(b"bind".to_vec()),
            flags: MS_BIND | MS_REC,
            data: Some(Vec::new()),
        }),
        &[dir(2002, "overlay/l1/diff"), dir(2002, "overlay/l1/diff")],
        vec![
            slave(row(2000, 1999, "/", "/", 1), 1),
            attrs(
                row(2001, 2000, "/proc", "/", 2),
                MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            ),
            slave(row(2002, 2000, "/storage", "/", 3), 2),
            slave(row(2100, 2002, path, "/overlay/l1/diff", 3), 2),
        ],
    );
    let n = done.created[0];
    assert_eq!(model.mount_by_kernel(2100), Some(n));
    assert_eq!(
        model.device_of(n),
        model.device_of(model.mount_by_kernel(2002).unwrap())
    );

    // 4. pivot_root(dir, dir/.pivot_root1). pivot_root(2): new_root
    //    becomes the root, the old root is mounted at put_old, and
    //    every task whose root or cwd was the old root moves.
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &Request::PivotRoot(PivotRootRequest {
            new_root: path.as_bytes().to_vec(),
            put_old: format!("{path}/.pivot_root1").into_bytes(),
        }),
        &[dir(2100, ""), dir(2100, ".pivot_root1")],
        vec![
            slave(row(2000, 2100, "/.pivot_root1", "/", 1), 1),
            attrs(
                row(2001, 2000, "/.pivot_root1/proc", "/", 2),
                MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            ),
            slave(row(2002, 2000, "/.pivot_root1/storage", "/", 3), 2),
            slave(row(2100, 1999, "/", "/overlay/l1/diff", 3), 2),
        ],
    );
    assert_eq!(model.namespace_root(ns), Some(n));
    assert_eq!(
        done.retargets,
        vec![FsRetarget {
            scope: RetargetScope::AllTasks,
            from: at(r, ""),
            to: at(n, ""),
            roots: true,
            cwds: true,
        }]
    );
    // chdir("/") by the consumer: root and cwd at the new root.
    caller = ctx(&model, 7, ns, at(n, ""), at(n, ""));

    // 5. mount("", "/.pivot_root1", "", MS_PRIVATE|MS_REC).
    step(
        &mut model,
        &mut ids,
        &caller,
        &Request::Mount(MountRequest {
            source: Some(Vec::new()),
            target: b"/.pivot_root1".to_vec(),
            fs_type: Some(Vec::new()),
            flags: MS_PRIVATE | MS_REC,
            data: Some(Vec::new()),
        }),
        &[dir(2000, "")],
        vec![
            row(2000, 2100, "/.pivot_root1", "/", 1),
            attrs(
                row(2001, 2000, "/.pivot_root1/proc", "/", 2),
                MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            ),
            row(2002, 2000, "/.pivot_root1/storage", "/", 3),
            slave(row(2100, 1999, "/", "/overlay/l1/diff", 3), 2),
        ],
    );

    // 6. umount2("/.pivot_root1", MNT_DETACH): umount2(2) MNT_DETACH
    //    detaches the old root's whole subtree.
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &Request::Umount(UmountRequest {
            target: b"/.pivot_root1".to_vec(),
            flags: MNT_DETACH,
        }),
        &[dir(2000, "")],
        vec![slave(row(2100, 1999, "/", "/overlay/l1/diff", 3), 2)],
    );
    assert_eq!(done.removed, vec![r]);
    let text = view(&model, ns, &at(n, ""));
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(
        text.contains(" /overlay/l1/diff / rw,relatime master:"),
        "{text}"
    );
    // The host namespace is untouched (its peers left the groups by
    // becoming slaves, which does not change the host's rows).
    assert_eq!(view(&model, host_ns, &at(host_root, "")), host_before);
}

/// The pivot_root(2) man-page sequence, as systemd's `mount_switch_root`
/// runs it: `fchdir(new_root); pivot_root(".", "."); umount2(".",
/// MNT_DETACH)`. The pivot stacks the old root on the new root's root, and
/// `.` names the new root's root, under it; `umount2` looks its path up
/// with LOOKUP_MOUNTPOINT, which steps onto the stacked old root, so the
/// old root is what is detached.
#[test]
fn pivot_root_dot_dot_then_umount_dot_detaches_the_old_root() {
    let (mut model, host_ns, user, mut ids) = seed_host();
    let host_root = model.namespace_root(host_ns).unwrap();
    model.register_task(TaskKey(7), host_ns);
    let caller = ctx(&model, 7, host_ns, at(host_root, ""), at(host_root, ""));
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &Request::NewNs(NewNsRequest {
            flags: CLONE_NEWNS,
            caller_user_ns: user,
            via: NsVia::Unshare,
        }),
        &[],
        vec![
            shared(row(2000, 1999, "/", "/", 1), 1),
            attrs(
                row(2001, 2000, "/proc", "/", 2),
                MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            ),
            shared(row(2002, 2000, "/storage", "/", 3), 2),
        ],
    );
    let ns = done.new_mount_ns.expect("new namespace");
    let r = model.mount_by_kernel(2000).expect("copy bound");
    let proc_attrs = MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC;
    let mut caller = ctx(&model, 7, ns, at(r, ""), at(r, ""));
    step(
        &mut model,
        &mut ids,
        &caller,
        &Request::Mount(MountRequest {
            source: Some(Vec::new()),
            target: b"/".to_vec(),
            fs_type: Some(Vec::new()),
            flags: MS_SLAVE | MS_REC,
            data: None,
        }),
        &[dir(2000, "")],
        vec![
            slave(row(2000, 1999, "/", "/", 1), 1),
            attrs(row(2001, 2000, "/proc", "/", 2), proc_attrs),
            slave(row(2002, 2000, "/storage", "/", 3), 2),
        ],
    );
    let path = "/storage/rootfs";
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &Request::Mount(MountRequest {
            source: Some(path.as_bytes().to_vec()),
            target: path.as_bytes().to_vec(),
            fs_type: Some(b"bind".to_vec()),
            flags: MS_BIND | MS_REC,
            data: Some(Vec::new()),
        }),
        &[dir(2002, "rootfs"), dir(2002, "rootfs")],
        vec![
            slave(row(2000, 1999, "/", "/", 1), 1),
            attrs(row(2001, 2000, "/proc", "/", 2), proc_attrs),
            slave(row(2002, 2000, "/storage", "/", 3), 2),
            slave(row(2100, 2002, path, "/rootfs", 3), 2),
        ],
    );
    let n = done.created[0];
    // fchdir(new_root); pivot_root(".", ".").
    caller = ctx(&model, 7, ns, at(r, ""), at(n, ""));
    step(
        &mut model,
        &mut ids,
        &caller,
        &Request::PivotRoot(PivotRootRequest {
            new_root: b".".to_vec(),
            put_old: b".".to_vec(),
        }),
        &[dir(2100, ""), dir(2100, "")],
        vec![
            slave(row(2000, 2100, "/", "/", 1), 1),
            attrs(row(2001, 2000, "/proc", "/", 2), proc_attrs),
            slave(row(2002, 2000, "/storage", "/", 3), 2),
            slave(row(2100, 1999, "/", "/rootfs", 3), 2),
        ],
    );
    assert_eq!(model.namespace_root(ns), Some(n));
    caller = ctx(&model, 7, ns, at(n, ""), at(n, ""));
    // umount2(".", MNT_DETACH): statx(".") names the new root (2100).
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &Request::Umount(UmountRequest {
            target: b".".to_vec(),
            flags: MNT_DETACH,
        }),
        &[dir(2100, "")],
        vec![slave(row(2100, 1999, "/", "/rootfs", 3), 2)],
    );
    assert!(done.removed.contains(&r), "{:?}", done.removed);
    let text = view(&model, ns, &at(n, ""));
    assert_eq!(text.lines().count(), 1, "{text}");
}

/// The same prologue when the unshare also creates a user namespace
/// (the copies are owned by a less privileged user namespace):
/// mount_namespaces(7) "Restrictions on mount namespaces" — shared
/// copies become slaves, flags and submounts are locked, the lock on
/// the root position moves with pivot_root, and the old root can
/// still be detached as a whole.
#[test]
fn storage_chroot_prologue_new_user_namespace() {
    let (mut model, host_ns, user, mut ids) = seed_host();
    let host_root = model.namespace_root(host_ns).unwrap();
    let caller = ctx(&model, 7, host_ns, at(host_root, ""), at(host_root, ""));
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &Request::NewNs(NewNsRequest {
            flags: CLONE_NEWNS | CLONE_NEWUSER,
            caller_user_ns: user,
            via: NsVia::Unshare,
        }),
        &[],
        vec![
            slave(row(3000, 2999, "/", "/", 1), 1),
            attrs(
                row(3001, 3000, "/proc", "/", 2),
                MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            ),
            slave(row(3002, 3000, "/storage", "/", 3), 2),
        ],
    );
    let ns = done.new_mount_ns.unwrap();
    let new_user = done.new_user_ns.expect("user namespace node");
    assert_eq!(model.namespace(ns).unwrap().owner_user_ns, Some(new_user));
    let r = model.mount_by_kernel(3000).unwrap();
    let proc_copy = model.mount(model.mount_by_kernel(3001).unwrap()).unwrap();
    assert!(proc_copy.locks.to_parent && proc_copy.locks.nosuid && proc_copy.locks.atime);
    assert!(
        model.mount(r).unwrap().locks.to_parent,
        "attached root is a locked submount"
    );

    // A locked submount cannot be unmounted on its own:
    // umount2(2) EINVAL (MNT_LOCKED).
    let caller = ctx(&model, 7, ns, at(r, ""), at(r, ""));
    match model
        .admit(
            &caller,
            &Request::Umount(UmountRequest {
                target: b"/proc".to_vec(),
                flags: 0,
            }),
            &[dir(3001, "")],
        )
        .unwrap()
    {
        Decision::Refuse(rf) => {
            assert_eq!(rf.errno, errno::EINVAL);
            assert_eq!(rf.reason.name(), "locked-mount");
        }
        Decision::Admit(_) => panic!("locked umount admitted"),
    }
    // A bind-remount may not clear a locked flag: mount(2) EPERM.
    match model
        .admit(
            &caller,
            &Request::Mount(MountRequest {
                source: None,
                target: b"/proc".to_vec(),
                fs_type: None,
                flags: MS_REMOUNT | MS_BIND | MS_NOSUID | MS_NODEV,
                data: None,
            }),
            &[dir(3001, "")],
        )
        .unwrap()
    {
        Decision::Refuse(rf) => {
            assert_eq!(rf.errno, errno::EPERM);
            assert_eq!(rf.reason.name(), "locked-flags");
        }
        Decision::Admit(_) => panic!("clearing a locked noexec admitted"),
    }

    let path = "/storage/l2";
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &Request::Mount(MountRequest {
            source: Some(path.as_bytes().to_vec()),
            target: path.as_bytes().to_vec(),
            fs_type: Some(b"bind".to_vec()),
            flags: MS_BIND | MS_REC,
            data: None,
        }),
        &[dir(3002, "l2"), dir(3002, "l2")],
        vec![
            slave(row(3000, 2999, "/", "/", 1), 1),
            attrs(
                row(3001, 3000, "/proc", "/", 2),
                MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            ),
            slave(row(3002, 3000, "/storage", "/", 3), 2),
            slave(row(3100, 3002, path, "/l2", 3), 2),
        ],
    );
    let n = done.created[0];
    assert!(
        !model.mount(n).unwrap().locks.to_parent,
        "a bind's root is not locked"
    );
    step(
        &mut model,
        &mut ids,
        &caller,
        &Request::PivotRoot(PivotRootRequest {
            new_root: path.as_bytes().to_vec(),
            put_old: format!("{path}/.p").into_bytes(),
        }),
        &[dir(3100, ""), dir(3100, ".p")],
        vec![
            slave(row(3000, 3100, "/.p", "/", 1), 1),
            attrs(
                row(3001, 3000, "/.p/proc", "/", 2),
                MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            ),
            slave(row(3002, 3000, "/.p/storage", "/", 3), 2),
            slave(row(3100, 2999, "/", "/l2", 3), 2),
        ],
    );
    assert!(
        model.mount(n).unwrap().locks.to_parent,
        "the root position's lock moved"
    );
    assert!(!model.mount(r).unwrap().locks.to_parent);
    let caller = ctx(&model, 7, ns, at(n, ""), at(n, ""));
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &Request::Umount(UmountRequest {
            target: b"/.p".to_vec(),
            flags: MNT_DETACH,
        }),
        &[dir(3000, "")],
        vec![slave(row(3100, 2999, "/", "/l2", 3), 2)],
    );
    assert_eq!(done.removed, vec![r]);
}

/// A table that disagrees with the prediction is a divergence and
/// changes nothing (transition contract, item 3).
#[test]
fn table_surprise_is_a_divergence() {
    let (mut model, host_ns, user, mut ids) = seed_host();
    let host_root = model.namespace_root(host_ns).unwrap();
    let caller = ctx(&model, 7, host_ns, at(host_root, ""), at(host_root, ""));
    let before = model.clone();
    let ids_before = ids.clone();
    let Decision::Admit(p) = model
        .admit(
            &caller,
            &Request::NewNs(NewNsRequest {
                flags: CLONE_NEWNS,
                caller_user_ns: user,
                via: NsVia::Unshare,
            }),
            &[],
        )
        .unwrap()
    else {
        panic!("refused");
    };
    // The kernel shows the copy of / as private: the model predicted
    // a peer of the original.
    let err = p
        .commit(
            Observed::Table {
                result: Ok(0),
                mounts: vec![
                    row(2000, 1999, "/", "/", 1),
                    attrs(
                        row(2001, 2000, "/proc", "/", 2),
                        MOUNT_ATTR_RELATIME
                            | MOUNT_ATTR_NOSUID
                            | MOUNT_ATTR_NODEV
                            | MOUNT_ATTR_NOEXEC,
                    ),
                    shared(row(2002, 2000, "/storage", "/", 3), 2),
                ],
            },
            &mut ids,
            &mut FixedClock,
        )
        .expect_err("divergence");
    assert!(!err.detail.is_empty());
    assert_eq!(ids, ids_before, "a divergence consumes no identifier");
    assert_eq!(
        format!("{model:?}"),
        format!("{before:?}"),
        "a divergence leaves the model unchanged"
    );
}

fn decide(
    model: &mut Model,
    caller: &CallerContext,
    req: &Request,
    facts: &[IdentifiedPath],
) -> Result<(), (Errno, &'static str)> {
    match model.admit(caller, req, facts).expect("no divergence") {
        Decision::Admit(p) => {
            p.abort();
            Ok(())
        }
        Decision::Refuse(r) => Err((r.errno, r.reason.name())),
    }
}

/// MS_MOVE: mount(2) "Moving a mount" and its EINVAL/ELOOP rules,
/// then a move committed from the table.
#[test]
fn move_mount_rules_and_commit() {
    let (mut model, ns, _user, mut ids) = seed_host();
    let root = model.namespace_root(ns).unwrap();
    let caller = ctx(&model, 7, ns, at(root, ""), at(root, ""));
    let mv = |src: &str, tgt: &str| {
        Request::Mount(MountRequest {
            source: Some(src.as_bytes().to_vec()),
            target: tgt.as_bytes().to_vec(),
            fs_type: None,
            flags: MS_MOVE,
            data: None,
        })
    };
    // The parent of /storage (/) is shared: mount(2) EINVAL ("the
    // mount's parent is shared", sharedsubtree.rst 5d).
    assert_eq!(
        decide(
            &mut model,
            &caller,
            &mv("/storage", "/mnt"),
            &[dir(1002, ""), dir(1000, "mnt")]
        ),
        Err((errno::EINVAL, "shared-propagation"))
    );
    // Make the tree private, then check the remaining rules.
    step(
        &mut model,
        &mut ids,
        &caller,
        &Request::Mount(MountRequest {
            source: None,
            target: b"/".to_vec(),
            fs_type: None,
            flags: MS_PRIVATE | MS_REC,
            data: None,
        }),
        &[dir(1000, "")],
        vec![
            row(1000, 999, "/", "/", 1),
            attrs(
                row(1001, 1000, "/proc", "/", 2),
                MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            ),
            row(1002, 1000, "/storage", "/", 3),
        ],
    );
    assert_eq!(
        decide(
            &mut model,
            &caller,
            &mv("/storage/x", "/mnt"),
            &[dir(1002, "x"), dir(1000, "mnt")]
        ),
        Err((errno::EINVAL, "not-mount-point")),
        "mount(2) MS_MOVE: source must be a mount point"
    );
    assert_eq!(
        decide(
            &mut model,
            &caller,
            &mv("/storage", "/storage/sub"),
            &[dir(1002, ""), dir(1002, "sub")]
        ),
        Err((errno::ELOOP, "mount-loop")),
        "mount(2) ERRORS ELOOP: target is a descendant of the source"
    );
    assert_eq!(
        decide(
            &mut model,
            &caller,
            &mv("/storage", "/file"),
            &[
                dir(1002, ""),
                fact(1000, b"file", FileType::RegularFile, false)
            ]
        ),
        Err((errno::EINVAL, "type-mismatch")),
        "do_move_mount: directory onto non-directory is EINVAL"
    );
    assert_eq!(
        decide(
            &mut model,
            &caller,
            &mv("", "/mnt"),
            &[dir(1000, ""), dir(1000, "mnt")]
        ),
        Err((errno::EINVAL, "path-lookup")),
        "do_move_mount_old: empty source"
    );
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &mv("/storage", "/mnt/storage"),
        &[dir(1002, ""), dir(1000, "mnt/storage")],
        vec![
            row(1000, 999, "/", "/", 1),
            attrs(
                row(1001, 1000, "/proc", "/", 2),
                MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            ),
            row(1002, 1000, "/mnt/storage", "/", 3),
        ],
    );
    let moved = model.mount_by_kernel(1002).unwrap();
    assert_eq!(done.changed, vec![moved]);
    assert_eq!(model.visible_path(moved).unwrap(), b"/mnt/storage");
}

/// `unshare(CLONE_NEWNS)` copies an unbindable mount as a private one:
/// statmount reports `MS_UNBINDABLE` for the original and `MS_PRIVATE`
/// for its copy (observed on Linux 7.1.3 in a user namespace that owns
/// both mount namespaces, the shape of a container's own `unshare -m`).
#[test]
fn unshare_copies_an_unbindable_mount_as_private() {
    let mut model = Model::new();
    let mut ids = CounterIds::default();
    let user = model.add_namespace(NsKind::User, None, None, &mut ids);
    let ns = model.add_namespace(NsKind::Mount, None, Some(user), &mut ids);
    let mut unbindable = row(1001, 1000, "/proc/sys/fs/binfmt_misc", "/", 2);
    unbindable.unbindable = true;
    let table = vec![row(1000, 999, "/", "/", 1), unbindable];
    model
        .seed_from_kernel(
            ns,
            &table,
            &mut |_row: &KernelMount| KernelSeed {
                fs: tmpfs_facts(),
                root: None,
                locks: MountLocks::default(),
                sb_owner: Some(user),
                created: Timespec {
                    sec: 1_800_000_000,
                    nsec: 0,
                },
            },
            &mut ids,
        )
        .expect("seed");
    let root = model.namespace_root(ns).unwrap();
    model.register_task(TaskKey(7), ns);
    let caller = ctx(&model, 7, ns, at(root, ""), at(root, ""));
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &Request::NewNs(NewNsRequest {
            flags: CLONE_NEWNS,
            caller_user_ns: user,
            via: NsVia::Unshare,
        }),
        &[],
        vec![
            row(2000, 1999, "/", "/", 1),
            row(2001, 2000, "/proc/sys/fs/binfmt_misc", "/", 2),
        ],
    );
    let copy = model.mount_by_kernel(2001).expect("copy bound");
    assert_eq!(model.mount(copy).unwrap().propagation, Propagation::Private);
    let original = model.mount_by_kernel(1001).unwrap();
    assert_eq!(
        model.mount(original).unwrap().propagation,
        Propagation::Unbindable
    );
    assert_eq!(done.created.len(), 2);
}

/// A removal made outside the model while a call is performed:
/// `detach_vanished_during_call` detaches the named subtrees that the
/// reading back lacks, whatever else that reading holds (the call's own new
/// mounts), and refuses, unchanged, a subtree a mount of which is still
/// listed.
#[test]
fn a_mount_removed_during_a_call_detaches_its_subtree() {
    let mut model = Model::new();
    let mut ids = CounterIds::default();
    let user = model.add_namespace(NsKind::User, None, None, &mut ids);
    let ns = model.add_namespace(NsKind::Mount, None, Some(user), &mut ids);
    let table = vec![
        row(1000, 999, "/", "/", 1),
        row(1001, 1000, "/run", "/", 2),
        row(1002, 1001, "/run/user/7", "/", 3),
        row(1003, 1002, "/run/user/7/doc", "/", 4),
    ];
    model
        .seed_from_kernel(
            ns,
            &table,
            &mut |_row: &KernelMount| KernelSeed {
                fs: tmpfs_facts(),
                root: None,
                locks: MountLocks::default(),
                sb_owner: Some(user),
                created: Timespec {
                    sec: 1_800_000_000,
                    nsec: 0,
                },
            },
            &mut ids,
        )
        .expect("seed");
    let user7 = model.mount_by_kernel(1002).unwrap();
    let doc = model.mount_by_kernel(1003).unwrap();
    // The reading back holds a new mount of the call's, and still lists the
    // submount: refused, nothing changes.
    let still_listed = vec![
        row(1000, 999, "/", "/", 1),
        row(1001, 1000, "/run", "/", 2),
        row(1003, 1002, "/run/user/7/doc", "/", 4),
        row(1004, 1000, "/mnt", "/", 5),
    ];
    assert!(
        model
            .detach_vanished_during_call(ns, &[user7], &still_listed)
            .is_err()
    );
    assert_eq!(model.mount(user7).unwrap().state, MountState::Visible);
    // The subtree is gone from the reading back: detached, roots first.
    let after = vec![
        row(1000, 999, "/", "/", 1),
        row(1001, 1000, "/run", "/", 2),
        row(1004, 1000, "/mnt", "/", 5),
    ];
    let detached = model
        .detach_vanished_during_call(ns, &[user7], &after)
        .expect("fits");
    assert_eq!(detached, vec![user7, doc]);
    assert_eq!(model.mount(doc).unwrap().state, MountState::Detached);
    assert!(model.visible_path(user7).is_none());
}

/// A namespace copy whose reading back lacks the copies of a subtree (the
/// host detached it between the reading before the call and the copy):
/// the commit is a divergence that names, in the copied namespace, the
/// mount whose copy tops the missing subtree (`Divergence::uncopied`), and
/// changes nothing. A reading back that also holds a row the model cannot
/// account for names nothing, nor does a mount call's own missing mount,
/// which copies nothing. Once the consumer applies the detach to the
/// copied namespace (`detach_vanished_during_call`), the same call commits,
/// the copy without the subtree.
#[test]
fn a_namespace_copy_lacking_a_subtree_names_the_mount_it_copies() {
    let mut model = Model::new();
    let mut ids = CounterIds::default();
    let user = model.add_namespace(NsKind::User, None, None, &mut ids);
    let ns = model.add_namespace(NsKind::Mount, None, Some(user), &mut ids);
    let table = vec![
        row(1000, 999, "/", "/", 1),
        row(1001, 1000, "/run", "/", 2),
        row(1002, 1001, "/run/user/7", "/", 3),
        row(1003, 1002, "/run/user/7/doc", "/", 4),
    ];
    model
        .seed_from_kernel(
            ns,
            &table,
            &mut |_row: &KernelMount| KernelSeed {
                fs: tmpfs_facts(),
                root: None,
                locks: MountLocks::default(),
                sb_owner: Some(user),
                created: Timespec {
                    sec: 1_800_000_000,
                    nsec: 0,
                },
            },
            &mut ids,
        )
        .expect("seed");
    let user7 = model.mount_by_kernel(1002).unwrap();
    let root = model.namespace_root(ns).unwrap();
    model.register_task(TaskKey(7), ns);
    let caller = ctx(&model, 7, ns, at(root, ""), at(root, ""));
    let unchanged = format!("{model:?}");
    // A bind whose new mount the reading back lacks: no copy is missing.
    let bind = Request::Mount(MountRequest {
        source: Some(b"/run".to_vec()),
        target: b"/mnt".to_vec(),
        fs_type: Some(b"bind".to_vec()),
        flags: MS_BIND,
        data: Some(Vec::new()),
    });
    let Decision::Admit(p) = model
        .admit(&caller, &bind, &[dir(1001, ""), dir(1000, "mnt")])
        .expect("no divergence")
    else {
        panic!("bind refused");
    };
    let divergence = p
        .commit(
            Observed::Table {
                result: Ok(0),
                mounts: table.clone(),
            },
            &mut ids,
            &mut FixedClock,
        )
        .expect_err("the bind's mount is missing");
    assert!(divergence.uncopied.is_empty(), "{divergence:?}");
    let unshare = Request::NewNs(NewNsRequest {
        flags: CLONE_NEWNS,
        caller_user_ns: user,
        via: NsVia::Unshare,
    });
    let commit = |model: &mut Model, ids: &mut CounterIds, mounts: Vec<KernelMount>| {
        let Decision::Admit(p) = model.admit(&caller, &unshare, &[]).expect("no divergence") else {
            panic!("unshare refused");
        };
        p.commit(
            Observed::Table {
                result: Ok(0),
                mounts,
            },
            ids,
            &mut FixedClock,
        )
    };
    // The copy lacks /run/user/7 and its submount.
    let copy = vec![
        row(2000, 1999, "/", "/", 1),
        row(2001, 2000, "/run", "/", 2),
    ];
    let divergence =
        commit(&mut model, &mut ids, copy.clone()).expect_err("the copy lacks a subtree");
    assert_eq!(
        divergence.detail,
        "model mount at /run/user/7 has no counterpart in the kernel table"
    );
    assert_eq!(divergence.uncopied, vec![user7]);
    // A row the model cannot account for as well: nothing is named.
    let mut unexplained = copy.clone();
    unexplained.push(row(2005, 2000, "/mnt", "/", 5));
    let divergence =
        commit(&mut model, &mut ids, unexplained).expect_err("the copy has an unexplained row");
    assert!(divergence.uncopied.is_empty(), "{divergence:?}");
    assert_eq!(
        format!("{model:?}"),
        unchanged,
        "no divergence changes the model"
    );
    // The detach applied to the copied namespace, the copy commits without it.
    let detached = model
        .detach_vanished_during_call(ns, &[user7], &copy)
        .expect("fits");
    assert_eq!(detached.len(), 2);
    let done = commit(&mut model, &mut ids, copy).expect("the copy commits");
    assert_eq!(done.created.len(), 2);
    let copied = done.new_mount_ns.expect("a new namespace");
    assert_eq!(model.mounts_in(copied).len(), 2);
    assert_eq!(
        model
            .mount_by_kernel(2001)
            .map(|m| model.mount(m).unwrap().ns),
        Some(copied)
    );
}

/// The host replaces the file a bind's root is: the kernel then names the
/// root `<path>//deleted`. `follow_kernel_root` records the new name, after
/// which a reading with it agrees with the model again; before it, the
/// reading is a divergence.
#[test]
fn a_root_the_host_replaced_is_followed() {
    let mut model = Model::new();
    let mut ids = CounterIds::default();
    let user = model.add_namespace(NsKind::User, None, None, &mut ids);
    let ns = model.add_namespace(NsKind::Mount, None, Some(user), &mut ids);
    let table = vec![
        row(1000, 999, "/", "/", 1),
        row(1001, 1000, "/etc/state", "/etc/state", 1),
    ];
    model
        .seed_from_kernel(
            ns,
            &table,
            &mut |_row: &KernelMount| KernelSeed {
                fs: tmpfs_facts(),
                root: None,
                locks: MountLocks::default(),
                sb_owner: Some(user),
                created: Timespec {
                    sec: 1_800_000_000,
                    nsec: 0,
                },
            },
            &mut ids,
        )
        .expect("seed");
    let replaced = vec![
        row(1000, 999, "/", "/", 1),
        row(1001, 1000, "/etc/state", "/etc/state//deleted", 1),
    ];
    assert!(model.sync_table(ns, &replaced).is_err());
    let state = model.mount_by_kernel(1001).unwrap();
    model
        .follow_kernel_root(state, b"/etc/state//deleted".to_vec())
        .expect("visible");
    assert!(model.sync_table(ns, &replaced).is_ok());
    assert_eq!(model.mount(state).unwrap().root, b"/etc/state".to_vec());
}

/// A mount whose mount point is removed outside the model's transitions
/// (a host that removes a user's runtime directory after unmounting its own
/// copy) is detached with its subtree in every namespace (`detach_mounts`,
/// Linux 3.18+). `detach_vanished` applies that to a reading taken outside a
/// transition, and refuses a reading that does not fit it.
#[test]
fn a_mount_point_removed_outside_a_transition_detaches_its_subtree() {
    let seed = |model: &mut Model, ids: &mut CounterIds| {
        let user = model.add_namespace(NsKind::User, None, None, ids);
        let ns = model.add_namespace(NsKind::Mount, None, Some(user), ids);
        let table = vec![
            row(1000, 999, "/", "/", 1),
            row(1001, 1000, "/run", "/", 2),
            row(1002, 1001, "/run/user/7", "/", 3),
            row(1003, 1002, "/run/user/7/doc", "/", 4),
        ];
        model
            .seed_from_kernel(
                ns,
                &table,
                &mut |_row: &KernelMount| KernelSeed {
                    fs: tmpfs_facts(),
                    root: None,
                    locks: MountLocks::default(),
                    sb_owner: Some(user),
                    created: Timespec {
                        sec: 1_800_000_000,
                        nsec: 0,
                    },
                },
                ids,
            )
            .expect("seed");
        ns
    };
    let mut model = Model::new();
    let mut ids = CounterIds::default();
    let ns = seed(&mut model, &mut ids);
    // Nothing vanished: nothing changes.
    let full = vec![
        row(1000, 999, "/", "/", 1),
        row(1001, 1000, "/run", "/", 2),
        row(1002, 1001, "/run/user/7", "/", 3),
        row(1003, 1002, "/run/user/7/doc", "/", 4),
    ];
    assert!(model.detach_vanished(ns, &full).expect("same").is_empty());
    // A vanished mount whose submount is still listed does not fit.
    let partial = vec![
        row(1000, 999, "/", "/", 1),
        row(1001, 1000, "/run", "/", 2),
        row(1003, 1002, "/run/user/7/doc", "/", 4),
    ];
    assert!(model.detach_vanished(ns, &partial).is_err());
    // The mount and its subtree vanished: both are detached, the rest stays.
    let after = vec![row(1000, 999, "/", "/", 1), row(1001, 1000, "/run", "/", 2)];
    let detached = model.detach_vanished(ns, &after).expect("fits");
    assert_eq!(detached.len(), 2);
    let user7 = model.mount_by_kernel(1002).unwrap();
    assert_eq!(detached[0], user7);
    assert_eq!(model.mount(user7).unwrap().state, MountState::Detached);
    assert!(model.visible_path(user7).is_none());
    assert_eq!(
        model
            .mounts_in(ns)
            .iter()
            .filter(|m| m.state == MountState::Visible)
            .count(),
        2
    );
    // The namespace root cannot vanish this way.
    assert!(model.detach_vanished(ns, &[]).is_err());
}

/// `umount2` looks its target up with LOOKUP_MOUNTPOINT, so the walk steps
/// onto the topmost mount stacked wherever it ends (`handle_lookup_down`,
/// fs/namei.c), not only at a mount root: `cd /mnt; mount ... /mnt;
/// umount .` unmounts what covers the working directory, a second `umount
/// .` finds nothing mounted there (EINVAL), two stacked mounts go topmost
/// first, and a caller chrooted to a directory a later mount covers
/// unmounts that mount with `umount /`. Observed on 7.1.3 in a user
/// namespace: `cd /m; mount -t tmpfs t2 /m; umount2(".", 0)` returns 0,
/// then EINVAL; with two tmpfs stacked on /m, 0, 0, then EINVAL.
#[test]
fn umount_steps_onto_the_mount_covering_the_lookup_end() {
    let (mut model, ns, _user, mut ids) = seed_host();
    let root = model.namespace_root(ns).unwrap();
    model.register_task(TaskKey(7), ns);
    let proc_attrs = MOUNT_ATTR_RELATIME | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC;
    let base = || {
        vec![
            row(1000, 999, "/", "/", 1),
            attrs(row(1001, 1000, "/proc", "/", 2), proc_attrs),
            row(1002, 1000, "/storage", "/", 3),
        ]
    };
    let with = |extra: &[KernelMount]| {
        let mut t = base();
        t.extend_from_slice(extra);
        t
    };
    // The working directory /mnt, taken before anything covers it.
    let caller = ctx(&model, 7, ns, at(root, ""), at(root, "mnt"));
    step(
        &mut model,
        &mut ids,
        &caller,
        &Request::Mount(MountRequest {
            source: Some(b"none".to_vec()),
            target: b"/".to_vec(),
            fs_type: None,
            flags: MS_REC | MS_PRIVATE,
            data: None,
        }),
        &[dir(1000, "")],
        base(),
    );
    let bind_storage_on_mnt = |model: &mut Model, ids: &mut CounterIds, at_kernel: u64, table| {
        step(
            model,
            ids,
            &caller,
            &Request::Mount(MountRequest {
                source: Some(b"/storage".to_vec()),
                target: b"/mnt".to_vec(),
                fs_type: None,
                flags: MS_BIND,
                data: None,
            }),
            &[
                dir(1002, ""),
                dir(at_kernel, if at_kernel == 1000 { "mnt" } else { "" }),
            ],
            table,
        )
    };
    let umount_dot = Request::Umount(UmountRequest {
        target: b".".to_vec(),
        flags: 0,
    });
    // statx(".") does not cross the mount: it names /mnt on the root mount.
    let cwd_fact = || dir(1000, "mnt");

    // One mount over the working directory.
    let created = bind_storage_on_mnt(
        &mut model,
        &mut ids,
        1000,
        with(&[row(1003, 1000, "/mnt", "/", 3)]),
    )
    .created;
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &umount_dot,
        &[cwd_fact()],
        base(),
    );
    assert_eq!(done.removed, created);
    let Decision::Refuse(r) = model
        .admit(&caller, &umount_dot, &[cwd_fact()])
        .expect("no divergence")
    else {
        panic!("a second umount of a bare directory was admitted");
    };
    assert_eq!(
        (r.errno, r.reason.name()),
        (errno::EINVAL, "not-mount-point")
    );

    // Two mounts stacked over it: topmost first.
    let lower = bind_storage_on_mnt(
        &mut model,
        &mut ids,
        1000,
        with(&[row(1004, 1000, "/mnt", "/", 3)]),
    )
    .created;
    // The second bind's target lookup crosses onto the first mount.
    let upper = bind_storage_on_mnt(
        &mut model,
        &mut ids,
        1004,
        with(&[
            row(1004, 1000, "/mnt", "/", 3),
            row(1005, 1004, "/mnt", "/", 3),
        ]),
    )
    .created;
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &umount_dot,
        &[cwd_fact()],
        with(&[row(1004, 1000, "/mnt", "/", 3)]),
    );
    assert_eq!(done.removed, upper);
    let done = step(
        &mut model,
        &mut ids,
        &caller,
        &umount_dot,
        &[cwd_fact()],
        base(),
    );
    assert_eq!(done.removed, lower);

    // A caller chrooted to /mnt before a mount covered it: `umount /` ends
    // at its root, the covered directory, and steps onto the mount there
    // (not the caller's root mount, which stays the root mount).
    let chrooted = ctx(&model, 7, ns, at(root, "mnt"), at(root, "mnt"));
    let created = bind_storage_on_mnt(
        &mut model,
        &mut ids,
        1000,
        with(&[row(1006, 1000, "/mnt", "/", 3)]),
    )
    .created;
    let done = step(
        &mut model,
        &mut ids,
        &chrooted,
        &Request::Umount(UmountRequest {
            target: b"/".to_vec(),
            flags: 0,
        }),
        &[cwd_fact()],
        base(),
    );
    assert_eq!(done.removed, created);
}

/// `mountinfo` follows the reader's root as `show_mountinfo` does
/// (fs/proc_namespace.c): `seq_path_root` writes each mount point relative
/// to the root of the task the file names, and skips a mount whose walk up
/// through its mount points never meets that root (`__prepend_path`,
/// fs/d_path.c, `SEQ_SKIP`). Field 4 is the mount's own root in its
/// filesystem whoever reads (`show_path`). A reader rooted at a plain
/// directory is not shown the mount holding it, and is shown a mount
/// stacked there later as `/`, with what lies below it.
#[test]
fn mountinfo_follows_the_readers_root() {
    let mut model = Model::new();
    let mut ids = CounterIds::default();
    let user = model.add_namespace(NsKind::User, None, None, &mut ids);
    let ns = model.add_namespace(NsKind::Mount, None, Some(user), &mut ids);
    let table = vec![
        row(1000, 999, "/", "/", 1),
        row(1001, 1000, "/proc", "/", 2),
        row(1002, 1000, "/storage", "/", 3),
        // A bind of /storage/rootfs onto itself, and proc inside it.
        row(1003, 1002, "/storage/rootfs", "/rootfs", 3),
        row(1004, 1003, "/storage/rootfs/proc", "/", 2),
        // /jail/sub mounted first, then a mount stacked on /jail itself,
        // which covers /jail/sub.
        row(1006, 1000, "/jail/sub", "/", 4),
        row(1005, 1000, "/jail", "/", 5),
    ];
    model
        .seed_from_kernel(
            ns,
            &table,
            &mut |_row: &KernelMount| KernelSeed {
                fs: tmpfs_facts(),
                root: None,
                locks: MountLocks::default(),
                sb_owner: Some(user),
                created: Timespec {
                    sec: 1_800_000_000,
                    nsec: 0,
                },
            },
            &mut ids,
        )
        .expect("seed");
    let id = |kernel: u64| model.mount_by_kernel(kernel).expect("seeded");
    let shown = |root: PathInNs| -> Vec<(u64, String, String)> {
        let by_model: std::collections::BTreeMap<u64, u64> = table
            .iter()
            .map(|r| (id(r.mount_id).0, r.mount_id))
            .collect();
        view(&model, ns, &root)
            .lines()
            .map(|line| {
                let f: Vec<&str> = line.split(' ').collect();
                let model_id: u64 = f[0].parse().unwrap();
                (by_model[&model_id], f[3].to_owned(), f[4].to_owned())
            })
            .collect()
    };
    let row_of = |k: u64, root: &str, point: &str| (k, root.to_owned(), point.to_owned());
    // The namespace's root: every mount, at its namespace path.
    assert_eq!(
        shown(at(id(1000), "")),
        vec![
            row_of(1000, "/", "/"),
            row_of(1001, "/", "/proc"),
            row_of(1002, "/", "/storage"),
            row_of(1003, "/rootfs", "/storage/rootfs"),
            row_of(1004, "/", "/storage/rootfs/proc"),
            row_of(1006, "/", "/jail/sub"),
            row_of(1005, "/", "/jail"),
        ]
    );
    // Rooted at the bind's root (chroot into a mount root).
    assert_eq!(
        shown(at(id(1003), "")),
        vec![row_of(1003, "/rootfs", "/"), row_of(1004, "/", "/proc")]
    );
    // Rooted at /storage/rootfs on the storage mount, the directory the
    // bind covers: the bind is shown as `/`, the storage mount is not.
    assert_eq!(
        shown(at(id(1002), "rootfs")),
        vec![row_of(1003, "/rootfs", "/"), row_of(1004, "/", "/proc")]
    );
    // Rooted at /jail on the root mount before the mount stacked there:
    // that mount is `/`, and /jail/sub below it, covered or not.
    assert_eq!(
        shown(at(id(1000), "jail")),
        vec![row_of(1006, "/", "/sub"), row_of(1005, "/", "/")]
    );
    // Rooted at a directory nothing is mounted under.
    assert_eq!(shown(at(id(1001), "self")), vec![]);
}

/// `ns_capable(sb->s_user_ns, CAP_SYS_ADMIN)`, which a plain remount
/// (`do_remount`) and `MNT_FORCE` (`can_umount`) need, holds when the
/// caller's user namespace is the superblock's owner or an ancestor of it:
/// `cap_capable` (security/commoncap.c) walks up from the owner. A caller in
/// a user namespace below the owner is refused `EPERM`; a caller above an
/// owner below it is not.
#[test]
fn superblock_capability_runs_from_the_superblocks_owner_up() {
    let mut model = Model::new();
    let mut ids = CounterIds::default();
    let user = model.add_namespace(NsKind::User, None, None, &mut ids);
    let child_user = model.add_namespace(NsKind::User, Some(user), Some(user), &mut ids);
    let parent_ns = model.add_namespace(NsKind::Mount, None, Some(user), &mut ids);
    let child_ns = model.add_namespace(NsKind::Mount, Some(parent_ns), Some(child_user), &mut ids);
    // In each namespace: /up on a superblock the outer user namespace
    // owns, /down on one the inner user namespace owns.
    let seed = |model: &mut Model, ns: NsId, base: u64, ids: &mut CounterIds| {
        let table = vec![
            row(base, base - 1, "/", "/", base),
            row(base + 1, base, "/up", "/", base + 1),
            row(base + 2, base, "/down", "/", base + 2),
        ];
        model
            .seed_from_kernel(
                ns,
                &table,
                &mut |r: &KernelMount| KernelSeed {
                    fs: tmpfs_facts(),
                    root: None,
                    locks: MountLocks::default(),
                    sb_owner: Some(if r.mount_id == base + 2 {
                        child_user
                    } else {
                        user
                    }),
                    created: Timespec {
                        sec: 1_800_000_000,
                        nsec: 0,
                    },
                },
                ids,
            )
            .expect("seed");
    };
    seed(&mut model, parent_ns, 1000, &mut ids);
    seed(&mut model, child_ns, 2000, &mut ids);
    let decide = |model: &mut Model, ns: NsId, req: Request, kernel: u64| -> Result<(), String> {
        let root = model.namespace_root(ns).unwrap();
        let caller = ctx(model, 7, ns, at(root, ""), at(root, ""));
        match model
            .admit(&caller, &req, &[dir(kernel, "")])
            .expect("no divergence")
        {
            Decision::Admit(p) => {
                p.abort();
                Ok(())
            }
            Decision::Refuse(r) => Err(format!("{} {}", r.errno.code(), r.reason.name())),
        }
    };
    let remount = |target: &str| {
        Request::Mount(MountRequest {
            source: None,
            target: target.as_bytes().to_vec(),
            fs_type: None,
            flags: MS_REMOUNT,
            data: None,
        })
    };
    let force = |target: &str| {
        Request::Umount(UmountRequest {
            target: target.as_bytes().to_vec(),
            flags: MNT_FORCE,
        })
    };
    let not_capable = Err("1 superblock-not-capable".to_owned());
    // From the outer namespace: capable over both owners.
    assert_eq!(decide(&mut model, parent_ns, remount("/up"), 1001), Ok(()));
    assert_eq!(
        decide(&mut model, parent_ns, remount("/down"), 1002),
        Ok(())
    );
    assert_eq!(decide(&mut model, parent_ns, force("/up"), 1001), Ok(()));
    assert_eq!(decide(&mut model, parent_ns, force("/down"), 1002), Ok(()));
    // From the inner namespace: only over its own superblock.
    assert_eq!(
        decide(&mut model, child_ns, remount("/up"), 2001),
        not_capable
    );
    assert_eq!(decide(&mut model, child_ns, remount("/down"), 2002), Ok(()));
    assert_eq!(
        decide(&mut model, child_ns, force("/up"), 2001),
        not_capable
    );
    assert_eq!(decide(&mut model, child_ns, force("/down"), 2002), Ok(()));
}
