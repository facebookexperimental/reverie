/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Run a program in a KVM guest with no tool above it.
//!
//! This is the standalone composition root: it admits whoever
//! launched it as the guest's identity, registers the standalone
//! handlers and the procfs claims on one builder so maps sit beside
//! that identity, and loads through the composed loader with an open
//! file, which is what the set-user-ID check needs. Nothing here
//! answers a syscall; the extensions and the core do all of that.
//!
//! A run that recorded a refusal isn't a pass, however the guest
//! ended. The refusals go to `--refusals` where it's given, one
//! line per call and an empty file for a clean run, or to standard
//! error otherwise, and this process exits 125 rather than the
//! guest's code.

// reverie-kvm and LinuxEmu are x86_64 only, so elsewhere this
// refuses by name, as the tool-hosted runner's KVM backend does.
#[cfg(target_arch = "x86_64")]
use std::ffi::OsStr;
#[cfg(target_arch = "x86_64")]
use std::io::Write as _;
#[cfg(target_arch = "x86_64")]
use std::sync::Arc;

#[cfg(target_arch = "x86_64")]
use clap::Parser;
#[cfg(target_arch = "x86_64")]
use reverie_examples::host::guest_environment;
#[cfg(target_arch = "x86_64")]
use reverie_examples::host::resolve_program;
#[cfg(target_arch = "x86_64")]
use reverie_linuxemu::credentials::LauncherIdentity;
#[cfg(target_arch = "x86_64")]
use reverie_linuxemu::extension::ExtensionTableBuilder;
#[cfg(target_arch = "x86_64")]
use reverie_util::CommonToolArguments;

/// The code this process exits with when the guest ran but the
/// backend refused something it asked for.
#[cfg(target_arch = "x86_64")]
const REFUSED: i32 = 125;

#[cfg(target_arch = "x86_64")]
#[derive(Debug, Parser)]
struct Opts {
    /// Write the run's refusals here, one line per call. An empty
    /// file means the run finished and recorded no refusal. Three
    /// known exceptions stay unrecorded: rseq, which glibc probes at
    /// every startup, creating a thread while a process-wide signal
    /// is pending, and sleeps on the process CPU clock or TAI.
    #[clap(long, value_name = "PATH")]
    refusals: Option<std::path::PathBuf>,

    #[clap(flatten)]
    common: CommonToolArguments,
}

#[cfg(not(target_arch = "x86_64"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("REFUSED: the standalone KVM runner exists only on x86_64")
}

#[cfg(target_arch = "x86_64")]
fn main() -> anyhow::Result<()> {
    let args = Opts::parse();
    let log_guard = args.common.init_tracing();
    let code = run(&args)?;
    drop(log_guard);
    std::process::exit(code)
}

#[cfg(target_arch = "x86_64")]
fn run(args: &Opts) -> anyhow::Result<i32> {
    let common = &args.common;
    // A stale file can't read as this run's clean one.
    if let Some(path) = &args.refusals {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let cwd = std::env::current_dir()?;
    let environment = guest_environment(common)?;
    let program = resolve_program(&common.program, &environment, &cwd)?;

    // The guest is whoever launched it. Admission refuses a launcher
    // whose IDs don't describe one user, before any image loads.
    let identity = LauncherIdentity::read()
        .map_err(|error| anyhow::anyhow!("admitting the launcher: {error}"))?;
    // The machine claims exactly the arena below, so sysinfo can't
    // promise a build twice what the guest holds.
    const GUEST_MEMORY: usize = 1 << 30;
    let mut builder = ExtensionTableBuilder::standalone(identity)
        .with_machine(reverie_linuxemu::machine::FixedMachine {
            memory: GUEST_MEMORY as u64,
            ..reverie_linuxemu::machine::FixedMachine::standalone()
        })
        .map_err(|error| anyhow::anyhow!("describing the machine: {error}"))?;
    reverie_linuxemu_ext_standalone::register(&mut builder)
        .map_err(|error| anyhow::anyhow!("registering the standalone handlers: {error}"))?;
    reverie_linuxemu_ext_procfs::register(&mut builder)
        .map_err(|error| anyhow::anyhow!("registering the procfs claims: {error}"))?;
    let table = Arc::new(builder.build());

    let mut argv = vec![common.program.as_str()];
    argv.extend(common.program_args.iter().map(String::as_str));
    // In name order, as the tool-hosted runner passes it, so the order
    // a program can see isn't a difference between compositions.
    let envp = environment
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>();
    let envp = envp.iter().map(String::as_str).collect::<Vec<_>>();

    let file = std::fs::File::open(&program)?;
    let mut backend = reverie_kvm::KvmBackend::new(GUEST_MEMORY)
        .map_err(|error| anyhow::anyhow!("reverie-kvm: {error}"))?;
    backend
        .install_static_elf_file_composed(
            file,
            Some(OsStr::new(&common.program)),
            &argv,
            &envp,
            &cwd,
            table,
        )
        .map_err(|error| anyhow::anyhow!("loading {program:?} into KVM: {error}"))?;
    // Read the refusals however the run ended. A refused credential
    // change ends it by name, and that refusal is exactly the one a
    // caller needs to see.
    let outcome = backend.run_static_elf();
    let refusals = backend.recorded_refusals();
    let mut report = String::new();
    for row in &refusals {
        // Rows differ by ioctl request, so the report has to say which.
        let request = row
            .refusal
            .request
            .map(|request| format!(" (ioctl request {request:#x})"))
            .unwrap_or_default();
        report.push_str(&format!(
            "{}\t{:?}\t{}\t{}{request}\n",
            row.syscall, row.refusal.operation, row.count, row.refusal.diagnostic
        ));
    }
    match &args.refusals {
        // A failed run with no refusals writes nothing: an empty
        // file would read exactly like a clean run's.
        Some(path) if outcome.is_ok() || !refusals.is_empty() => std::fs::write(path, &report)?,
        Some(_) => {}
        None if !report.is_empty() => {
            eprint!("standalone refusals:\n{report}");
            std::io::stderr().flush()?;
        }
        None => {}
    }
    // A refusal that ends the run arrives as an error, and it still
    // exits 125: the report above is the evidence, not a stack trace.
    match outcome {
        Ok(exit_code) if refusals.is_empty() => Ok(exit_code),
        Ok(_) => Ok(REFUSED),
        Err(error) if !refusals.is_empty() => {
            // The refusal decides the code, but a backend failure
            // behind it still reaches stderr.
            eprintln!("KVM run: {error}");
            Ok(REFUSED)
        }
        Err(error) => Err(anyhow::anyhow!("KVM run: {error}")),
    }
}
