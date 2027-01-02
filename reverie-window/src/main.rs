/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Runs a program, and every process it starts, in this process.
//!
//! The guest is whoever launched this runner, with its environment, working
//! directory and standard streams. A run in which LinuxEmu refused something a
//! guest asked for isn't a pass, however the guest ended: the refusals go to
//! `--refusals`, one line for each call and an empty file for a clean run, or
//! to standard error, and the runner exits 125.

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn main() -> std::process::ExitCode {
    runner::main()
}

#[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
fn main() -> std::process::ExitCode {
    eprintln!("reverie-window runs x86-64 Linux programs on x86-64 Linux only");
    std::process::ExitCode::FAILURE
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
mod runner {
    use std::ffi::OsString;
    use std::fmt::Write as _;
    use std::fs::File;
    use std::path::Path;
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::time::Instant;

    use reverie_linuxemu::executor::conventional_exit_code;
    use reverie_window::process;
    use reverie_window::process::Outcome;
    use reverie_window::process::Program;

    /// The exit code of a run that LinuxEmu refused something.
    const REFUSED: u8 = 125;
    const USAGE: &str =
        "usage: reverie-window [--refusals PATH] [--counts] [--] PROGRAM [ARGUMENT]...";

    struct Options {
        /// Where the refusals go.
        refusals: Option<PathBuf>,
        /// Whether to say what the window did.
        counts: bool,
        /// The program and its arguments.
        program: Vec<String>,
    }

    pub(super) fn main() -> ExitCode {
        match options().and_then(|options| run(&options)) {
            Ok(code) => code,
            Err(message) => {
                eprintln!("reverie-window: {message}");
                ExitCode::FAILURE
            }
        }
    }

    fn options() -> Result<Options, String> {
        let mut options = Options {
            refusals: None,
            counts: false,
            program: Vec::new(),
        };
        let mut arguments = std::env::args_os().skip(1);
        let text = |argument: OsString| {
            argument
                .into_string()
                .map_err(|argument| format!("argument {argument:?} isn't UTF-8"))
        };
        while let Some(argument) = arguments.next() {
            match argument.to_str() {
                Some("--refusals") => {
                    options.refusals = Some(arguments.next().ok_or(USAGE)?.into());
                }
                Some("--counts") => options.counts = true,
                Some("--") => break,
                Some(option) if option.starts_with('-') => {
                    return Err(format!("unknown option {option}\n{USAGE}"));
                }
                _ => {
                    options.program.push(text(argument)?);
                    break;
                }
            }
        }
        for argument in arguments {
            options.program.push(text(argument)?);
        }
        if options.program.is_empty() {
            return Err(USAGE.to_owned());
        }
        Ok(options)
    }

    /// The program's path, looked up as a shell would.
    fn resolve(name: &str) -> Result<PathBuf, String> {
        if name.contains('/') {
            return Ok(name.into());
        }
        let path = std::env::var_os("PATH").unwrap_or_else(|| "/bin:/usr/bin".into());
        std::env::split_paths(&path)
            .map(|directory| directory.join(name))
            .find(|candidate| is_program(candidate))
            .ok_or_else(|| format!("{name}: not found in PATH"))
    }

    fn is_program(path: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        path.metadata()
            .is_ok_and(|data| data.is_file() && data.permissions().mode() & 0o111 != 0)
    }

    fn run(options: &Options) -> Result<ExitCode, String> {
        // A file left from an earlier run must not read as this run's.
        if let Some(path) = &options.refusals {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("removing {}: {error}", path.display())),
            }
        }
        let path = resolve(&options.program[0])?;
        let file = File::open(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let directory = std::env::current_dir()
            .map_err(|error| format!("reading the working directory: {error}"))?;
        let environment = std::env::vars_os()
            .map(|(name, value)| {
                let (name, value) = (name.into_string(), value.into_string());
                match (name, value) {
                    (Ok(name), Ok(value)) => Ok(format!("{name}={value}")),
                    _ => Err("the environment isn't UTF-8".to_owned()),
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let started = Instant::now();
        let outcome = process::run(Program {
            file,
            name: path.as_os_str(),
            arguments: options.program.iter().map(String::as_str).collect(),
            environment: environment.iter().map(String::as_str).collect(),
            directory: &directory,
        })
        .map_err(|error| error.to_string())?;
        if options.counts {
            let counts = outcome.counts;
            eprintln!(
                "reverie-window: {} entries, {} switches, {} edits, {:.3} s",
                counts.entries,
                counts.switches,
                counts.edits,
                started.elapsed().as_secs_f64(),
            );
        }
        let code = report(options, outcome)?;
        // After a failure, other guests may still run on their threads.
        std::process::exit(code.into())
    }

    /// Writes the refusals down and decides the exit code.
    fn report(options: &Options, outcome: Outcome) -> Result<u8, String> {
        let Outcome {
            status, refusals, ..
        } = outcome;
        let mut lines = String::new();
        for row in &refusals {
            let _ = write!(
                lines,
                "{}\t{:?}\t{}\t{}",
                row.syscall, row.refusal.operation, row.count, row.refusal.diagnostic
            );
            if let Some(request) = row.refusal.request {
                let _ = write!(lines, " (ioctl request {request:#x})");
            }
            lines.push('\n');
        }
        match &options.refusals {
            // A run that failed with no refusal writes nothing, since an
            // empty file is a clean run's.
            Some(path) if status.is_ok() || !refusals.is_empty() => {
                std::fs::write(path, &lines)
                    .map_err(|error| format!("writing {}: {error}", path.display()))?;
            }
            Some(_) => {}
            None if !lines.is_empty() => eprint!("reverie-window: refusals:\n{lines}"),
            None => {}
        }
        match status {
            Ok(status) if refusals.is_empty() => Ok(conventional_exit_code(status) as u8),
            Ok(_) => Ok(REFUSED),
            Err(error) => {
                eprintln!("reverie-window: {error}");
                Ok(if refusals.is_empty() { 1 } else { REFUSED })
            }
        }
    }
}
