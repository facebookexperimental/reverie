/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// Where Cargo puts a compilation unit's output, in both build-directory
// layouts Reverie has to read.
//
// Cargo through 1.99 writes every unit of a profile into one shared
// `<profile>/deps/` directory, and gives a build script
// `<profile>/build/<package>-<hash>/out` as its `OUT_DIR`. Cargo 1.100
// removes `deps/` and `.fingerprint/` altogether: each unit gets
// `<profile>/build/<package>/<hash>/`, holding `out/`, `fingerprint/` and,
// for a build script, `run/`, while the artifacts a selection asks for are
// hardlinked to the profile root. A test executable therefore moves from
// `deps/<name>-<hash>` to `build/<package>/<hash>/out/<name>-<hash>`, and a
// library nobody selected is no longer beside it under a predictable name.
//
// The functions here recognize exactly those shapes and nothing else. They
// don't search ancestors for a directory that looks plausible, because an
// installed binary under `bin/` would then resolve a runtime out of whatever
// happens to sit above it. A path that isn't one of the shapes returns
// `None`, and each caller refuses by name.
//
// reverie-inguest includes this file by path, because its core dependency
// is optional and the preload lookup isn't. Keep it free of crate imports.

/// Cargo's unit hash: the 16 lowercase hex digits it uses for
/// `-C extra-filename` and for the per-unit directory name.
fn is_unit_hash(text: &str) -> bool {
    text.len() == 16
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A Cargo package name as it appears in a directory component. Cargo
/// allows Unicode names, so this isn't an ASCII check: a dependency called
/// `café-pkg` lays out as `build/café-pkg/<hash>/out` under both toolchains.
fn is_package_name(text: &str) -> bool {
    let mut characters = text.chars();
    text != "_"
        && characters
            .next()
            .is_some_and(|first| first.is_alphabetic() || first == '_')
        && characters.all(|character| character.is_alphanumeric() || matches!(character, '-' | '_'))
}

fn component(path: &std::path::Path) -> Option<&str> {
    path.file_name()?.to_str()
}

/// The profile directory, package and unit hash of a per-unit build output
/// directory:
/// `<profile>/build/<package>/<hash>/out` under Cargo 1.100, or
/// `<profile>/build/<package>-<hash>/out` before it.
///
/// A build script's `OUT_DIR` always has one of these shapes. Under 1.100 so
/// does the directory holding any unit's output, test executables included.
pub fn cargo_build_output(
    directory: &std::path::Path,
) -> Option<(std::path::PathBuf, String, String)> {
    if component(directory)? != "out" {
        return None;
    }
    let unit = directory.parent()?;
    let above = unit.parent()?;
    // 1.100: build/<package>/<hash>/out, so the unit directory is the hash
    // and its parent names the package.
    if is_unit_hash(component(unit)?)
        && is_package_name(component(above)?)
        && above.parent().and_then(component) == Some("build")
    {
        let profile = above.parent()?.parent()?;
        component(profile)?;
        return Some((
            profile.to_path_buf(),
            component(above)?.to_owned(),
            component(unit)?.to_owned(),
        ));
    }
    // Before 1.100: build/<package>-<hash>/out. The package may itself hold
    // hyphens, so only the last one separates the hash.
    if component(above)? == "build" {
        let (package, hash) = component(unit)?.rsplit_once('-')?;
        if is_package_name(package) && is_unit_hash(hash) {
            let profile = above.parent()?;
            component(profile)?;
            return Some((profile.to_path_buf(), package.to_owned(), hash.to_owned()));
        }
    }
    None
}

/// The profile directory of any directory Cargo writes unit output into: a
/// per-unit build output directory, or the shared `<profile>/deps/` that
/// Cargo through 1.99 used for every unit except build scripts.
pub fn cargo_unit_profile_dir(directory: &std::path::Path) -> Option<std::path::PathBuf> {
    if let Some((profile, _, _)) = cargo_build_output(directory) {
        return Some(profile);
    }
    if component(directory)? == "deps" {
        let profile = directory.parent()?;
        component(profile)?;
        return Some(profile.to_path_buf());
    }
    None
}

/// Where an artifact Cargo built alongside an executable can be, in the
/// order a caller should try them.
///
/// Beside the executable covers an installed binary, a binary at the profile
/// root, and a test executable in the shared `deps/` of Cargo through 1.99.
/// A test executable under 1.100 sits in its own unit directory, so the
/// artifact Cargo uplifted to the profile root comes next, and a test
/// executable in the shared `deps/` or an example in `examples/` earns the
/// profile above it the same way. Only a directory Cargo didn't lay out for
/// a unit -- a profile root, an
/// installed `bin/` -- also gets the shared `deps/` below it. The resolvers
/// here used to try the directory above the executable's own as well, but
/// historically that directory only ever mattered as the profile above
/// `deps/`, which this classifier now knows directly, and no installer puts
/// a preload beside `bin/`.
///
/// Nothing here scans sibling unit directories for a library nobody
/// selected, because several feature variants of it can sit there and the
/// old `deps/` file was whichever variant Cargo linked last. Cargo's uplift
/// is the only well-defined answer, with one honest caveat: the profile-root
/// entry is there whether or not this build selected the library, so a warm
/// target whose test was rebuilt after the library's sources changed can
/// still hold an older copy at the root. A caller that needs the current one
/// selects it in the same build that builds the tests, as the validation
/// DAG and the per-package script both do, or names it explicitly.
pub fn cargo_sibling_artifact_candidates(
    directory: &std::path::Path,
    name: &str,
) -> Vec<std::path::PathBuf> {
    let mut candidates = vec![directory.join(name)];
    match cargo_build_output(directory) {
        Some((profile, _, _)) => candidates.push(profile.join(name)),
        // The shared deps/ has the profile root above it, where a selected
        // library also lands, so a test executable there gets both.
        None if component(directory) == Some("deps") => {
            if let Some(profile) = cargo_unit_profile_dir(directory) {
                candidates.push(profile.join(name));
            }
        }
        // Cargo puts example binaries in <profile>/examples, so the
        // profile root above them holds the uplifted library.
        None if component(directory) == Some("examples") => {
            if let Some(profile) = directory.parent() {
                candidates.push(profile.join(name));
                candidates.push(profile.join("deps").join(name));
            }
        }
        None => candidates.push(directory.join("deps").join(name)),
    }
    candidates
}

/// Records that the running test didn't run, by its own name.
///
/// `eprintln!` in a passing test is captured by libtest, so a test that
/// prints and returns reads as a pass. This writes the counted runner's
/// line straight to stderr instead, and it panics where skips are forbidden.
pub fn report_skip(reason: &str) {
    use std::io::Write;
    let test = std::thread::current()
        .name()
        .unwrap_or("unnamed test")
        .to_owned();
    if std::env::var_os("REVERIE_FORBID_SKIPS").is_some_and(|value| value == "1") {
        panic!("{test} cannot complete and REVERIE_FORBID_SKIPS forbids skips: {reason}");
    }
    let line = format!("\nREVERIE_SKIP: {test}: {reason}\n");
    std::io::stderr().write_all(line.as_bytes()).unwrap();
}

#[cfg(test)]
mod cargo_layout_tests {
    use std::path::Path;
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn both_cargo_layouts_name_their_profile_and_package() {
        // Measured under Cargo 1.99.1 and 1.100.0 on the same workspace,
        // for a build script, a library and an integration test.
        for (directory, profile, package, hash) in [
            (
                "/src/target/validate/build/reverie-inguest/176c2c62ccd3538e/out",
                "/src/target/validate",
                "reverie-inguest",
                "176c2c62ccd3538e",
            ),
            (
                "/src/target/validate/build/reverie-inguest-65d908a1bb157f68/out",
                "/src/target/validate",
                "reverie-inguest",
                "65d908a1bb157f68",
            ),
            (
                "/t/debug/build/a/54231cbff4cae125/out",
                "/t/debug",
                "a",
                "54231cbff4cae125",
            ),
            // Cargo allows Unicode package names.
            (
                "/t/debug/build/café-pkg/cd964ea52139f136/out",
                "/t/debug",
                "café-pkg",
                "cd964ea52139f136",
            ),
            // A target triple and a target directory that itself holds a
            // `build` component both keep working, because only the tail is
            // examined.
            (
                "/build/target/x86_64-unknown-linux-gnu/validate/build/pm/6ff2349ad07dcfa8/out",
                "/build/target/x86_64-unknown-linux-gnu/validate",
                "pm",
                "6ff2349ad07dcfa8",
            ),
        ] {
            assert_eq!(
                cargo_build_output(Path::new(directory)),
                Some((PathBuf::from(profile), package.to_owned(), hash.to_owned())),
                "{directory}"
            );
            assert_eq!(
                cargo_unit_profile_dir(Path::new(directory)),
                Some(PathBuf::from(profile)),
                "{directory}"
            );
        }
        assert_eq!(
            cargo_unit_profile_dir(Path::new("/src/target/validate/deps")),
            Some(PathBuf::from("/src/target/validate"))
        );
        // deps/ names no package, so it isn't a build output directory.
        assert_eq!(
            cargo_build_output(Path::new("/src/target/validate/deps")),
            None
        );
    }

    #[test]
    fn sibling_candidates_follow_the_executables_own_layout() {
        // A 1.100 test executable: its unit directory, then the profile root
        // Cargo uplifted the library to.
        assert_eq!(
            cargo_sibling_artifact_candidates(
                Path::new("/t/validate/build/reverie-examples/4f7839c5ec29c8d5/out"),
                "libreverie_examples.so"
            ),
            [
                PathBuf::from(
                    "/t/validate/build/reverie-examples/4f7839c5ec29c8d5/out/libreverie_examples.so"
                ),
                PathBuf::from("/t/validate/libreverie_examples.so"),
            ]
        );
        // An installed binary gets no profile candidate at all, so nothing
        // above bin/ can supply its runtime.
        assert_eq!(
            cargo_sibling_artifact_candidates(Path::new("/opt/reverie/bin"), "libx.so"),
            [
                PathBuf::from("/opt/reverie/bin/libx.so"),
                PathBuf::from("/opt/reverie/bin/deps/libx.so"),
            ]
        );
    }

    #[test]
    fn deps_and_examples_earn_the_profile_above_them() {
        // CI found the deps/ case: a selected library lands at the profile
        // root too, and nothing will exercise it once 1.100 is the only
        // toolchain, so the test is what keeps it.
        assert_eq!(
            cargo_sibling_artifact_candidates(Path::new("/t/debug/deps"), "libx.so"),
            [
                PathBuf::from("/t/debug/deps/libx.so"),
                PathBuf::from("/t/debug/libx.so"),
            ]
        );
        assert_eq!(
            cargo_sibling_artifact_candidates(Path::new("/t/debug/examples"), "libx.so"),
            [
                PathBuf::from("/t/debug/examples/libx.so"),
                PathBuf::from("/t/debug/libx.so"),
                PathBuf::from("/t/debug/deps/libx.so"),
            ]
        );
    }

    #[test]
    fn a_directory_cargo_did_not_lay_out_is_refused() {
        for directory in [
            // An installed binary, and the directories above it.
            "/opt/hermit/bin",
            "/opt/hermit",
            "/",
            "out",
            // Near misses: a hash that isn't one, a missing build/, an extra
            // level, and output that isn't in out/.
            "/t/validate/build/reverie-inguest/notahash/out",
            "/t/validate/build/reverie-inguest/176c2c62ccd3538/out",
            "/t/validate/build/reverie-inguest/176C2C62CCD3538E/out",
            "/t/validate/reverie-inguest/176c2c62ccd3538e/out",
            "/t/validate/build/reverie-inguest/176c2c62ccd3538e/out/inner",
            "/t/validate/build/reverie-inguest/176c2c62ccd3538e/fingerprint",
            "/t/validate/build/-65d908a1bb157f68/out",
            "/t/validate/build/reverie-inguest-65d908a1bb157f6/out",
            "/deps",
            "/t/validate/build/_/176c2c62ccd3538e/out",
            "/t/validate/build/-pkg/176c2c62ccd3538e/out",
        ] {
            assert_eq!(
                cargo_build_output(Path::new(directory)),
                None,
                "{directory}"
            );
            assert_eq!(
                cargo_unit_profile_dir(Path::new(directory)),
                None,
                "{directory}"
            );
        }
    }
}
