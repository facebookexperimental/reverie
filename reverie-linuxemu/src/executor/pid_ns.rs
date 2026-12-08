/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! PID namespaces below the run's outermost one, kept by this provider as
//! the kernel keeps them (kernel/pid.c, kernel/pid_namespace.c).
//!
//! This provider numbers every task once, run-wide (`reverie::task_ids`):
//! that is its pid in the outermost namespace, the one the backend runs the
//! guest in, by which every structure here names it. A task created with
//! `CLONE_NEWPID`, or after its creator's `unshare(CLONE_NEWPID)`, or by a
//! task below the outermost namespace, also has a pid in every namespace
//! between the outermost and its own, fixed at its creation
//! ([`TaskPids`]). Each namespace hands its pids out as `alloc_pid` does:
//! its first task, its init, gets 1, and each later one the next number
//! after the last handed out (cyclic, `idr_alloc_cyclic`, never wrapping
//! here: the namespace refuses with EAGAIN once its range is spent, where
//! Linux would wrap past `pid_max`).
//!
//! Translation, for the calls this provider executes for a task: a pid the
//! task names is in its own namespace ([`PidNamespace::outermost_of`]), and
//! a pid it is told is in its own namespace too ([`TaskPids::local_of`]), 0
//! where the task told about is not visible there (an ancestor's, as Linux's
//! `getppid` of a namespace's init answers 0).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::Mutex;

/// The highest pid a namespace hands out here (Linux's `PID_MAX_LIMIT` on
/// 64-bit, `4 * 1024 * 1024`).
const PID_MAX: i32 = 4 * 1024 * 1024;

/// A PID namespace below the outermost one.
#[derive(Debug)]
pub struct PidNamespace {
    /// The namespace it was made in; `None` for one made in the outermost.
    parent: Option<Arc<PidNamespace>>,
    /// How many namespaces below the outermost it is: 1 for a child of it.
    level: usize,
    state: Mutex<PidNamespaceState>,
}

#[derive(Debug, Default)]
struct PidNamespaceState {
    /// The last pid handed out, 0 before the first.
    last: i32,
    /// The pid each task has had here, by its outermost pid. An ended task's
    /// entry stays while the namespace lives: no pid is handed out twice
    /// (no wrap), so it names no other task, and the calls that name it
    /// find no task by its outermost pid either.
    members: BTreeMap<i32, i32>,
    /// The other way.
    by_local: BTreeMap<i32, i32>,
}

impl PidNamespace {
    fn new(parent: Option<Arc<PidNamespace>>) -> Arc<Self> {
        let level = parent.as_ref().map_or(1, |parent| parent.level + 1);
        Arc::new(Self {
            parent,
            level,
            state: Mutex::default(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PidNamespaceState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The next pid here for the task `outermost`, or `None` once the range
    /// is spent (Linux's EAGAIN from `alloc_pid`).
    fn allocate(&self, outermost: i32) -> Option<i32> {
        let mut state = self.lock();
        let pid = state.last.checked_add(1).filter(|pid| *pid <= PID_MAX)?;
        state.last = pid;
        state.members.insert(outermost, pid);
        state.by_local.insert(pid, outermost);
        Some(pid)
    }

    /// This namespace and every one it was made in, outermost first.
    fn chain(self: &Arc<Self>) -> Vec<Arc<PidNamespace>> {
        let mut chain = vec![self.clone()];
        while let Some(parent) = chain.last().and_then(|namespace| namespace.parent.clone()) {
            chain.push(parent);
        }
        chain.reverse();
        chain
    }

    /// The outermost pid of the task with pid `local` here, if one has it.
    pub fn outermost_of(&self, local: i32) -> Option<i32> {
        self.lock().by_local.get(&local).copied()
    }

    /// The pid here of the task with outermost pid `outermost`, if it has one.
    pub fn local_of(&self, outermost: i32) -> Option<i32> {
        self.lock().members.get(&outermost).copied()
    }
}

/// A task's pids below the outermost namespace (module documentation). The
/// default is a task of the outermost namespace alone.
#[derive(Clone, Debug, Default)]
pub struct TaskPids {
    /// The task's own namespace, `None` for the outermost.
    namespace: Option<Arc<PidNamespace>>,
    /// The task's pid in each namespace of its chain below the outermost,
    /// outermost first, its own last.
    tids: Vec<i32>,
    /// Its thread group leader's, the same way (its process's pids).
    tgids: Vec<i32>,
    /// Its parent's pid in the task's own namespace when it was created, or
    /// 0 when the parent is not visible there (it is in an ancestor).
    parent: i32,
    /// After `unshare(CLONE_NEWPID)`: the namespace this task's next children
    /// are created in (`pid_ns_for_children`), not its own.
    for_children: Option<Arc<PidNamespace>>,
}

impl TaskPids {
    /// Whether the task is below the outermost namespace.
    pub fn is_nested(&self) -> bool {
        self.namespace.is_some()
    }

    /// Its `NSpid`: `outermost` first, then one pid per nested level.
    pub fn namespace_pids(&self, outermost: i32) -> Vec<i32> {
        std::iter::once(outermost)
            .chain(self.tids.iter().copied())
            .collect()
    }

    /// `getpid`'s answer for a task with outermost pid `outermost`: its
    /// process's pid in its own namespace.
    pub fn own_tgid(&self, outermost: i32) -> i32 {
        self.tgids.last().copied().unwrap_or(outermost)
    }

    /// `gettid`'s answer.
    pub fn own_tid(&self, outermost: i32) -> i32 {
        self.tids.last().copied().unwrap_or(outermost)
    }

    /// `getppid`'s answer for a nested task (`None` for one in the
    /// outermost, whose answer is the run's own).
    pub fn own_parent(&self) -> Option<i32> {
        self.is_nested().then_some(self.parent)
    }

    /// The pid, in this task's own namespace, of the task with outermost pid
    /// `outermost`; 0 where it is not visible there, as Linux answers for a
    /// task of an ancestor namespace.
    pub fn local_of(&self, outermost: i32) -> i32 {
        match &self.namespace {
            None => outermost,
            Some(namespace) => namespace.local_of(outermost).unwrap_or(0),
        }
    }

    /// The pid, in this task's own namespace, of a task it is making, with
    /// outermost pid `child` and pids `pids`: every namespace of this task's
    /// is one of the child's, so it is always visible (`pid_vnr` at the
    /// creator's level).
    pub fn local_of_new(&self, child: i32, pids: &TaskPids) -> i32 {
        match &self.namespace {
            None => child,
            Some(namespace) => pids.tids.get(namespace.level - 1).copied().unwrap_or(child),
        }
    }

    /// The outermost pid of the task this task names `local` (a pid in its
    /// own namespace), if one has it.
    pub fn outermost_of(&self, local: i32) -> Option<i32> {
        match &self.namespace {
            None => Some(local),
            Some(namespace) => namespace.outermost_of(local),
        }
    }

    /// The pids of a process made by a task with these pids (`self`), with
    /// outermost pid `child`: in a new namespace with `new_namespace`
    /// (`CLONE_NEWPID`), whose init it is, else in the creator's namespace
    /// for children. `None` once a namespace's range is spent (EAGAIN).
    pub fn for_new_process(&self, child: i32, new_namespace: bool) -> Option<TaskPids> {
        let home = self.for_children.clone().or_else(|| self.namespace.clone());
        let namespace = if new_namespace {
            Some(PidNamespace::new(home))
        } else {
            home
        };
        let Some(namespace) = namespace else {
            return Some(TaskPids::default());
        };
        let mut tids = Vec::with_capacity(namespace.level);
        for level in namespace.chain() {
            tids.push(level.allocate(child)?);
        }
        // The creator's pid in the child's namespace: 0 for a new namespace's
        // init, whose creator is outside it, and for a creator in an
        // ancestor of it (after its unshare(CLONE_NEWPID)).
        let creator = self.tgids.last().copied();
        let parent = match (&self.namespace, creator) {
            (Some(own), Some(pid)) if Arc::ptr_eq(own, &namespace) => pid,
            _ => 0,
        };
        Some(TaskPids {
            namespace: Some(namespace),
            tgids: tids.clone(),
            tids,
            parent,
            for_children: None,
        })
    }

    /// The pids of a thread with outermost pid `child` that a task with these
    /// pids made in its own process: in the process's namespace.
    pub fn for_new_thread(&self, child: i32) -> Option<TaskPids> {
        let Some(namespace) = &self.namespace else {
            return Some(TaskPids::default());
        };
        let mut tids = Vec::with_capacity(namespace.level);
        for level in namespace.chain() {
            tids.push(level.allocate(child)?);
        }
        Some(TaskPids {
            namespace: Some(namespace.clone()),
            tids,
            tgids: self.tgids.clone(),
            parent: self.parent,
            for_children: None,
        })
    }

    /// `unshare(CLONE_NEWPID)`: a new namespace, made in this task's own,
    /// for its next children; the task itself stays where it is. A second
    /// unshare before a child is made replaces it, as Linux allows only while
    /// the new one has no task.
    pub fn unshare_for_children(&mut self) {
        let home = self.namespace.clone();
        self.for_children = Some(PidNamespace::new(home));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new namespace's first task is its init, pid 1, and has its creator
    /// as an invisible parent; its next tasks count on from there, also in
    /// every namespace above; and a task's pids translate both ways only in
    /// namespaces it is in.
    #[test]
    fn namespaces_number_their_tasks_as_alloc_pid_does() {
        let outermost = TaskPids::default();
        let init = outermost.for_new_process(5, true).unwrap();
        assert_eq!(init.namespace_pids(5), vec![5, 1]);
        assert_eq!((init.own_tgid(5), init.own_tid(5)), (1, 1));
        assert_eq!(init.own_parent(), Some(0));
        let child = init.for_new_process(7, false).unwrap();
        assert_eq!(child.namespace_pids(7), vec![7, 2]);
        assert_eq!(child.own_parent(), Some(1));
        assert_eq!(child.outermost_of(1), Some(5));
        assert_eq!(init.local_of(7), 2);
        assert_eq!(child.local_of(9), 0);
        let grandchild = child.for_new_process(9, true).unwrap();
        assert_eq!(grandchild.namespace_pids(9), vec![9, 3, 1]);
        assert_eq!(init.local_of(9), 3);
        assert_eq!(grandchild.local_of(7), 0);
        let thread = child.for_new_thread(11).unwrap();
        assert_eq!(thread.namespace_pids(11), vec![11, 4]);
        assert_eq!((thread.own_tgid(11), thread.own_tid(11)), (2, 4));
        assert_eq!(
            outermost
                .for_new_process(13, false)
                .unwrap()
                .namespace_pids(13),
            vec![13]
        );
    }

    /// After `unshare(CLONE_NEWPID)` the task stays in its namespace and its
    /// next child is the init of the new one.
    #[test]
    fn unshare_sends_the_next_child_to_a_new_namespace() {
        let mut task = TaskPids::default();
        task.unshare_for_children();
        assert!(!task.is_nested());
        let child = task.for_new_process(3, false).unwrap();
        assert_eq!(child.namespace_pids(3), vec![3, 1]);
        assert_eq!(child.own_parent(), Some(0));
    }
}
