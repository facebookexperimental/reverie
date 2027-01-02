load("@fbcode//hermetic_infra/reverie/constraints:liteinst-runtime-flags.bzl", "LITEINST_RUNTIME_FLAGS_CONSTRAINT", "LITEINST_RUNTIME_SELECT_RUSTC_FLAGS")
# x86-64-v2 baseline; collapse to one real file through the reverie cell once cross-cell loads work.
load(
    "@fbcode//hermetic_infra/reverie/fb-only:defs.bzl",
    "DOWNSTREAM_TEST_VISIBILITY",
    "REVERIE_ONCALL",
    "REVERIE_SOURCE_ROOT",
    "RPC_TOOL_LIBCRYPTO_ENV",
    "RPC_TOOL_LIBCRYPTO_RESOURCES",
    "downstream_source_exports",
    "excluded_paths_test",
    "gated_test",
    "run_gated_only",
)
load("@fbcode//hermetic_infra/reverie/fb-only/rpc_compat:defs.bzl", "rpc_transport_library")
load("@fbcode_macros//build_defs:cpp_library.bzl", "cpp_library")
load("@fbcode_macros//build_defs:export_files.bzl", "buck_export_file")
load("@fbcode_macros//build_defs:native_rules.bzl", "buck_filegroup", "buck_genrule")
load("@fbcode_macros//build_defs:python_binary.bzl", "python_binary")
load("@fbcode_macros//build_defs:sanitizers.bzl", "sanitizers")
load("@fbsource//tools/build_defs:rust_binary.bzl", "rust_binary")
load("@fbsource//tools/build_defs:rust_library.bzl", "rust_library")
load("@fbsource//tools/build_defs:rust_unittest.bzl", "rust_unittest")
load("@fbsource//tools/build_defs:selects.bzl", "selects")
load("@fbsource//tools/target_determinator/macros:ci.bzl", "ci")

HERMIT_X86_64_V2_RUSTC_FLAGS = select({
    "DEFAULT": [],
    "ovr_config//cpu:x86_64": ["-Ctarget-cpu=x86-64-v2"],
})
HERMIT_X86_64_V2_COMPILER_FLAGS = select({
    "DEFAULT": [],
    "ovr_config//cpu:x86_64": ["-march=x86-64-v2"],
})
oncall(REVERIE_ONCALL)

# Fails if an upstream path that is never imported (see the list) is present.
excluded_paths_test()

# Reverie sources that a downstream user's integration tests include by path.
downstream_source_exports()

# Cargo manifests (and the extract-harness lock) at their repository
# paths, for Hermit's cargo-lock contract gate snapshot
# (//hermetic_infra/hermit:cargo-lock-repository). The checker
# enumerates members from the root manifest and fails closed on a
# member this glob cannot see (a new subpackage), so drift is loud.
buck_filegroup(
    name = "cargo-manifests",
    srcs = {
        "experimental": "//hermetic_infra/reverie/experimental:cargo-manifests",
        "liteinst": "//hermetic_infra/reverie/liteinst:cargo-manifests",
        "reverie-signal": "//hermetic_infra/reverie/reverie-signal:cargo-manifests",
    }
    | {
        src: src
        for src in glob([
            "*/Cargo.toml",
            "Cargo.toml",
            "reverie-liteinst/extract-harness/Cargo.lock",
            "reverie-liteinst/extract-harness/Cargo.toml",
        ])
    },
    target_compatible_with = ["fbcode//opensource/macros:broken-in-oss"],
    visibility = ["//hermetic_infra/hermit:"],
)

# The Reverie sources Hermit's crates include by #[path]
# (hermit-cli/tests/liteinst_allocator.rs and liteinst_stacks.rs), at their
# repository paths, for Hermit's pinned-rustfmt contract test
# (//hermetic_infra/hermit/fb-only/contract_checks:check-rustfmt-roots-gate):
# rustfmt follows those modules from their crate roots, as cargo fmt does,
# so they must be in its tree. A new #[path] into Reverie that this list
# lacks fails that test, naming the module it cannot resolve.
buck_filegroup(
    name = "hermit-path-modules",
    srcs = [
        "reverie-liteinst/tests/support/stack_observation.rs",
        "scripts/m1_contract.rs",
    ],
    visibility = ["//hermetic_infra/hermit/fb-only/contract_checks:"],
)

# The changelog as scripts/changelog.rs sees it: the released file and
# every unreleased entry, at their paths, for the contract check in
# fb-only/contract_checks. The glob is the point, since a diff that adds
# an entry changes this target's inputs and so gets its entry checked
# without anyone listing the file here.
#
# Buck's `**` won't match a path component that starts with a dot, and the
# check's invariant covers everything in the directory, so a plain
# `changelog.d/**` would let a hidden file land here and fail only after
# export, where validation reads the real directory. The generated patterns
# name the hidden components explicitly, up to eight of them in one path,
# which is far past anything the flat directory the check reads can hold
# honestly. A path with more than eight hidden components is one shape
# this snapshot still won't materialize, and a symlink is the other limit
# worth naming: the filegroup dereferences it, so this gate judges the
# entry's content while the exported check, reading the real directory,
# refuses the link itself.
buck_filegroup(
    name = "changelog-repository",
    srcs = {
        "CHANGELOG.md": "CHANGELOG.md",
    }
    | {
        src: src
        for src in glob(
            ["changelog.d/**"]
            + [
                pattern
                for hidden in range(1, 9)
                for pattern in (
                    "changelog.d/**" + "/.*/**" * hidden,
                    "changelog.d/**" + "/.*/**" * (hidden - 1) + "/.*",
                )
            ],
        )
    },
    visibility = ["//hermetic_infra/reverie/fb-only/contract_checks:"],
)

# The changelog check: the rust-script fb-only/contract_checks builds
# unchanged and runs over the declared CHANGELOG.md + changelog.d/
# snapshot.
buck_export_file(
    name = "changelog.rs",
    src = "scripts/changelog.rs",
    visibility = ["//hermetic_infra/reverie/fb-only/contract_checks:"],
)

# The unsafe census (scripts/unsafe-census.rs), unchanged, for the fb-only gate
# that builds it.
buck_export_file(
    name = "scripts/unsafe-census.rs",
    visibility = ["//hermetic_infra/reverie/fb-only/unsafe_census:"],
)

# The exported tree as the unsafe census reads it: every .rs file and
# Cargo.toml, with the baseline and the test-only list. The glob stops at
# subpackages, so each one exports its own census-files, mapped here. The gate
# (fb-only/unsafe_census) names a missing package whose files the baseline
# holds or whose manifest a workspace lists; a newer one is caught by the
# base check in hermit/fb-only/ci.sh, which reads the exported tree from
# the checkout; Rust under fb-only/ is outside the census either way.
buck_filegroup(
    name = "census-files",
    srcs = {
        "constraints": "//hermetic_infra/reverie/constraints:census-files",
        "experimental": "//hermetic_infra/reverie/experimental:census-files",
        "liteinst": "//hermetic_infra/reverie/liteinst:census-files",
        "reverie-signal": "//hermetic_infra/reverie/reverie-signal:census-files",
        "scripts/unsafe-baseline.txt": "scripts/unsafe-baseline.txt",
        "scripts/unsafe-scope.toml": "scripts/unsafe-scope.toml",
        "tests": "//hermetic_infra/reverie/tests:census-files",
    }
    | {
        src: src
        for src in glob(
            [
                "**/*.rs",
                "**/Cargo.toml",
            ],
            exclude = ["fb-only/**"],
        )
    },
    target_compatible_with = ["fbcode//opensource/macros:broken-in-oss"],
    visibility = ["//hermetic_infra/reverie/fb-only/unsafe_census:"],
)

# Some tests don't work when a sanitizer is in use (i.e., with @mode/dev). This
# makes it easy to conditionally compile them with `#[cfg(not(sanitized))]`.
sanitized_feature = selects.apply(
    sanitizers.get_sanitizer_v2(),
    lambda san: ["--cfg=sanitized"] if san else [],
)

# The AddressSanitizer runtime only: the sanitizers whose link flags include
# -fsanitize=address (sanitizers.bzl decides ASAN_OPTIONS for exactly these).
# get_sanitizer_v2() is None when default_asan_ubsan[disabled] turns dev's
# default ASan off. ASan's fixed shadow reservation [0x7fff7000,
# 0x10007fff8000) and its pthread_create interceptor, which holds a lock across
# clone3, make ten Reverie tests infeasible; `#[cfg_attr(reverie_asan, ignore)]`
# names the mechanism on each, and their feasible assertions run in separate
# tests in every mode.
reverie_asan_feature = selects.apply(
    sanitizers.get_sanitizer_v2(),
    lambda san: (
        ["--cfg=reverie_asan"]
        if san
        in [
            "address",
            "address-undefined",
            "address-undefined-dev",
            "more-address-undefined-leak",
        ]
        else []
    ),
)

rust_library(
    name = "reverie",
    srcs = glob(["reverie/src/**/*.rs"]),
    autocargo = {
        "cargo_toml_config": {
            "features": {
                "default": [],
                "perf-fixture": [],
            },
            "package": {
                "description": "Deterministic user-space syscall and signal interception runtime — the core Reverie process-instrumentation framework.",
                "name": "reverie-core",
            },
        },
        "cargo_toml_dir": "reverie",
    },
    rustc_flags = select({
        "DEFAULT": [],
        LITEINST_RUNTIME_FLAGS_CONSTRAINT: LITEINST_RUNTIME_SELECT_RUSTC_FLAGS,
    })
    + HERMIT_X86_64_V2_RUSTC_FLAGS,
    test_deps = [
        "fbsource//third-party/rust:serde_json",
        "fbsource//third-party/rust:tracing-subscriber",
    ],
    # Run by :reverie-unittest-gated (fb-only/gated_tests).
    test_labels = run_gated_only(),
    test_rustc_flags = sanitized_feature + HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = [
        "fbsource//third-party/rust:addr2line",
        "fbsource//third-party/rust:anyhow",
        "fbsource//third-party/rust:async-trait",
        "fbsource//third-party/rust:bitflags",
        "fbsource//third-party/rust:byteorder",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:linked-hash-map",
        "fbsource//third-party/rust:memmap2",
        "fbsource//third-party/rust:never-say-never",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:object",
        "fbsource//third-party/rust:perf-event-open-sys",
        "fbsource//third-party/rust:procfs",
        "fbsource//third-party/rust:raw-cpuid",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tracing",
        "fbsource//third-party/rust:typed-arena",
        ":reverie-process",
        ":reverie-syscalls",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal",
    ],
)

gated_test(
    name = "reverie-unittest-gated",
    test = "//hermetic_infra/reverie:reverie-unittest",
)

# The reverie crate's Cargo integration tests (reverie/tests/*.rs), one target
# each, with the dependencies they use from the crate's dependencies and
# dev-dependencies, and the files each includes at compile time.
_REVERIE_TESTS = [f.removeprefix("reverie/tests/").removesuffix(".rs") for f in glob(["reverie/tests/*.rs"])]

_REVERIE_TEST_SRCS = {
    # The repository files whose CI wiring it checks.
    "validate_script_source": [
        ".github/workflows/ci.yml",
        ".github/workflows/extended.yml",
        "ci/dag/validate.json",
        "reverie-examples/e2e/run.sh",
        "reverie-liteinst/Cargo.toml",
        "reverie-liteinst/tests/allocator_contract.rs",
        "scripts/liteinst-aarch64-counts.json",
        "scripts/run-liteinst-aarch64-counts.py",
        "scripts/run-percrate-tests.sh",
        "validate.sh",
    ],
    "vdso_symbols": glob(["reverie/tests/vdso/*.txt"]),
}

[
    rust_unittest(
        name = "reverie-{}-test".format(test.replace("_", "-")),
        srcs = ["reverie/tests/{}.rs".format(test)] + _REVERIE_TEST_SRCS.get(test, []),
        autocargo = {"ignore_rule": True},
        crate = test,
        crate_root = "reverie/tests/{}.rs".format(test),
        rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
        deps = [
            "fbsource//third-party/rust:libc",
            "fbsource//third-party/rust:object",
            "fbsource//third-party/rust:procfs",
            "fbsource//third-party/rust:serde_json",
            ":reverie",
        ],
    )
    for test in _REVERIE_TESTS
]

# reverie with upstream's `perf-fixture` feature, as reverie-ptrace's Cargo
# dev-dependency declares it. Only :reverie-ptrace-unittest uses it.
rust_library(
    name = "reverie-perf-fixture",
    srcs = glob(["reverie/src/**/*.rs"]),
    autocargo = {"ignore_rule": True},
    crate = "reverie",
    crate_root = "reverie/src/lib.rs",
    features = ["perf-fixture"],
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    unittests = False,
    visibility = [":reverie-ptrace-unittest"],
    deps = [
        "fbsource//third-party/rust:addr2line",
        "fbsource//third-party/rust:anyhow",
        "fbsource//third-party/rust:async-trait",
        "fbsource//third-party/rust:bitflags",
        "fbsource//third-party/rust:byteorder",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:linked-hash-map",
        "fbsource//third-party/rust:memmap2",
        "fbsource//third-party/rust:never-say-never",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:object",
        "fbsource//third-party/rust:perf-event-open-sys",
        "fbsource//third-party/rust:procfs",
        "fbsource//third-party/rust:raw-cpuid",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tracing",
        "fbsource//third-party/rust:typed-arena",
        ":reverie-process",
        ":reverie-syscalls",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal",
    ],
)

# NOTE: This crate should not depend on any other Reverie crate. It should
# remain a generic way of spawning processes.
rust_library(
    name = "reverie-process",
    srcs = glob(["reverie-process/src/**/*.rs"]),
    autocargo = {
        "cargo_toml_config": {
            "dependencies_override": {
                "dependencies": {
                    "bitflags": {
                        "features": [
                            "serde",
                        ]
                    },
                },
            },
            "features": {
                "default": [],
                "nightly": [],
            },
            "lints": {
                "rust": {
                    "unexpected_cfgs": {
                        "check-cfg": [
                            "cfg(reverie_asan)",
                            "cfg(sanitized)",
                        ],
                        "level": "warn",
                    },
                },
            },
            "package": {
                "description": "Deterministic async process spawning and management for the Reverie framework.",
            },
        },
        "cargo_toml_dir": "reverie-process",
        "edge_features": [],
    },
    features = ["nightly"],
    rustc_flags = select({
        "DEFAULT": [],
        LITEINST_RUNTIME_FLAGS_CONSTRAINT: LITEINST_RUNTIME_SELECT_RUSTC_FLAGS,
    })
    + HERMIT_X86_64_V2_RUSTC_FLAGS,
    test_deps = [
        "fbsource//third-party/rust:num_cpus",
        "fbsource//third-party/rust:raw-cpuid",
        "fbsource//third-party/rust:tempfile",
    ],
    # Run by :reverie-process-unittest-gated (fb-only/gated_tests).
    test_labels = run_gated_only(),
    test_rustc_flags = sanitized_feature + reverie_asan_feature + HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:bitflags",
        "fbsource//third-party/rust:colored",
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tokio",
    ],
)

gated_test(
    name = "reverie-process-unittest-gated",
    env = {},
    test = "//hermetic_infra/reverie:reverie-process-unittest",
)

# reverie-process's Cargo integration tests (tests/*.rs), one target each,
# with the dependencies they use from the crate's dependencies and
# dev-dependencies. They launch processes under seccomp filters, so they run
# through gated tests (fb-only/gated_tests).
_PROCESS_TESTS = [f.removeprefix("reverie-process/tests/").removesuffix(".rs") for f in glob(["reverie-process/tests/*.rs"])]

[
    rust_unittest(
        name = "reverie-process-{}-test".format(test.replace("_", "-")),
        srcs = ["reverie-process/tests/{}.rs".format(test)] + glob(["reverie-process/tests/support/**/*.rs"]),
        autocargo = {"ignore_rule": True},
        crate = test,
        crate_root = "reverie-process/tests/{}.rs".format(test),
        labels = run_gated_only(),
        rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
        target_compatible_with = [
            "ovr_config//cpu:x86_64",
            "ovr_config//os:linux",
        ],
        deps = [
            "fbsource//third-party/rust:libc",
            ":reverie-process",
        ],
    )
    for test in _PROCESS_TESTS
]

[
    gated_test(
        name = "reverie-process-{}-test-gated".format(test.replace("_", "-")),
        test = "//hermetic_infra/reverie:reverie-process-{}-test".format(test.replace("_", "-")),
    )
    for test in _PROCESS_TESTS
]

# Command helpers for Reverie's generic conformance tests (tests/BUCK).
rust_library(
    name = "reverie-test-support",
    srcs = glob(["reverie-test-support/src/**/*.rs"]) + ["reverie-test-support/src/lifecycle_guest.c"],
    autocargo = {
        "cargo_toml_config": {
            "features": {
                "nightly": ["reverie-ptrace/nightly"],
            },
            "package": {
                "description": "Command helpers for generic Reverie conformance tests.",
                "publish": False,
            },
        },
        "cargo_toml_dir": "reverie-test-support",
    },
    features = ["nightly"],
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = [
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:syscalls",
        ":reverie-ptrace",
    ],
)

rust_library(
    name = "reverie-util",
    srcs = glob(["reverie-util/src/**/*.rs"]),
    autocargo = {
        "cargo_toml_config": {
            "package": {
                "description": "Shared utility helpers for the Reverie instrumentation framework.",
            },
        },
        "cargo_toml_dir": "reverie-util",
    },
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = [
        "fbsource//third-party/rust:anyhow",
        "fbsource//third-party/rust:chrono",
        "fbsource//third-party/rust:clap",
        "fbsource//third-party/rust:tracing",
        "fbsource//third-party/rust:tracing-appender",
        "fbsource//third-party/rust:tracing-subscriber",
    ],
)

rust_library(
    name = "reverie-ptrace",
    srcs = glob(["reverie-ptrace/src/**/*.rs"]),
    autocargo = {
        # Cargo keeps running the lib tests; Buck runs them in
        # :reverie-ptrace-unittest.
        "cargo_target_config": {
            "doctest": True,
            "test": True,
        },
        "cargo_toml_config": {
            "dependencies_override": {
                "dependencies": {
                    "safeptrace": {
                        "features": [
                            "notifier",
                            "memory",
                        ]
                    },
                },
                "dev-dependencies": {
                    "reverie": {
                        "features": ["perf-fixture"],
                    },
                },
            },
            # Match upstream's test-only perf feature and native unittest deps.
            "extra_buck_dependencies": {
                "dev-dependencies": [
                    ("reverie", ":reverie"),
                    "fbsource//third-party/rust:goblin",
                    "fbsource//third-party/rust:test-case",
                ],
            },
            "features": {
                "default": [],
                "nightly": [],
                "rcb-observation": [],
            },
            "lints": {
                "rust": {
                    "unexpected_cfgs": {
                        "check-cfg": ["cfg(reverie_asan)"],
                        "level": "warn",
                    },
                },
            },
            "package": {
                # Upstream's build.rs asks pkg-config for libunwind-ptrace's
                # link flags; Buck supplies libunwind, and the fbsource Cargo
                # check doesn't link.
                "build": False,
                "description": "ptrace-based execution backend for the Reverie instrumentation framework.",
            },
        },
        "cargo_toml_dir": "reverie-ptrace",
        "edge_features": [],
    },
    # As upstream's BUCK: clears libtest's thread-local output capture in
    # forked function guests, so their stdout reaches the tracer.
    features = ["nightly"],
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    # Built by :reverie-ptrace-unittest below.
    unittests = False,
    deps = [
        "fbsource//third-party/libunwind:unwind-ptrace",  # Used for getting remote backtraces.
        "fbsource//third-party/rust:anyhow",
        "fbsource//third-party/rust:async-trait",
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:bytes",
        "fbsource//third-party/rust:close-err",
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:num-traits",
        "fbsource//third-party/rust:paste",
        "fbsource//third-party/rust:perf-event-open-sys",
        "fbsource//third-party/rust:procfs",
        "fbsource//third-party/rust:raw-cpuid",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tokio-stream",
        "fbsource//third-party/rust:tracing",
        "fbsource//third-party/rust:tracing-subscriber",
        "fbsource//third-party/rust:unwind",
        "fbsource//third-party/rust:zerocopy",
        ":safeptrace",
    ],
)

# The library's unit tests. Cases that need x86_64 are cfg-gated, so the
# target builds and runs on aarch64 too.
rust_unittest(
    name = "reverie-ptrace-unittest",
    srcs = glob([
        "reverie-ptrace/src/**/*.rs",
        "reverie-ptrace/tests/sigtrap_steps/**/*.rs",
    ])
    + [
        "reverie-ptrace/tests/fixtures/ptrace_seccomp_filter_all_syscalls.txt",
        "reverie-ptrace/tests/fixtures/ptrace_seccomp_filter_no_syscalls.txt",
        "reverie-test-support/src/lifecycle.rs",
        "reverie-test-support/src/lifecycle_guest.c",
        "reverie-test-support/src/lifecycle_recorder.rs",
    ],
    autocargo = {"ignore_rule": True},
    crate = "reverie_ptrace",
    crate_root = "reverie-ptrace/src/lib.rs",
    features = ["nightly"],
    # Run by :reverie-ptrace-unittest-gated (fb-only/gated_tests).
    labels = run_gated_only(),
    named_deps = {"reverie": ":reverie-perf-fixture"},
    resources = [":ptrace-test-fixtures"],
    run_env = {
        # Disable leak detection for the `exit_status::test::propagate_exit`
        # test. The test does an early exit post-fork which invokes the ASAN
        # atexit handler code. The Rust test harness never has a chance to
        # deallocate its own stuff, so the ASAN atexit handler produces the
        # wrong exit code and thus causes the test to fail.
        "ASAN_OPTIONS": "detect_leaks=0",
        "CARGO_MANIFEST_DIR": "$(location :ptrace-test-fixtures)",
    },
    # Keep runtime env! paths project-relative across remote compilation.
    # rustc_action applies --env-set after canonicalizing path environment.
    rustc_flags = sanitized_feature
    + reverie_asan_feature
    + [
        "--env-set=CARGO_MANIFEST_DIR=$(location :ptrace-test-fixtures)",
    ]
    + HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/libunwind:unwind-ptrace",  # Used for getting remote backtraces.
        "fbsource//third-party/rust:anyhow",
        "fbsource//third-party/rust:async-trait",
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:bytes",
        "fbsource//third-party/rust:close-err",
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:num-traits",
        "fbsource//third-party/rust:paste",
        "fbsource//third-party/rust:perf-event-open-sys",
        "fbsource//third-party/rust:procfs",
        "fbsource//third-party/rust:raw-cpuid",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:test-case",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tokio-stream",
        "fbsource//third-party/rust:tracing",
        "fbsource//third-party/rust:tracing-subscriber",
        "fbsource//third-party/rust:unwind",
        "fbsource//third-party/rust:zerocopy",
        ":safeptrace",
    ],
)

gated_test(
    name = "reverie-ptrace-unittest-gated",
    env = {
        "ASAN_OPTIONS": "detect_leaks=0",
        "CARGO_MANIFEST_DIR": "$(location :ptrace-test-fixtures)",
    },
    labels = ["buck2_run_from_project_root"],
    pmu_probe = True,
    test = "//hermetic_infra/reverie:reverie-ptrace-unittest",
)

# reverie-ptrace's Cargo integration tests (tests/*.rs), one target each,
# with the dependencies they use from the crate's dependencies and
# dev-dependencies. No test uses reverie's `perf-fixture` API, so they link
# :reverie, as :reverie-ptrace does. They trace guests with ptrace, so they run
# through gated tests (fb-only/gated_tests).
_PTRACE_TESTS = [
    f.removeprefix("reverie-ptrace/tests/").removesuffix(".rs")
    for f in glob(
        ["reverie-ptrace/tests/*.rs"],
        # aarch64-only (#![cfg(target_arch = "aarch64")]): they define no case
        # on x86_64, where Cargo CI and the gated tests run.
        exclude = [
            "reverie-ptrace/tests/branch_step.rs",
            "reverie-ptrace/tests/branch_step_fallback.rs",
            "reverie-ptrace/tests/exclusive_step.rs",
        ],
    )
]

# The exec rules and their guest, which the tests of reverie-kvm,
# reverie-ptrace and reverie-examples share.
_EXEC_RULES_SRCS = [
    "reverie-kvm/tests/fixtures/exec_rules.c",
    "reverie-kvm/tests/fixtures/exec_rules.rs",
]

# Sources outside reverie-ptrace/tests that a test includes.
_PTRACE_TEST_EXTRA_SRCS = {
    "exec_rules": _EXEC_RULES_SRCS,
    # link_path.rs include_str!s reverie-kvm's guest source.
    "link_path": ["reverie-kvm/tests/fixtures/link_path.c"],
}

# LeakSanitizer's suppressions for these tests in an AddressSanitizer build;
# the file says why each entry is not a leak in Reverie.
buck_export_file(
    name = "ptrace-test-lsan-suppressions",
    src = "reverie-ptrace/tests/lsan-suppressions.txt",
)

# The environment of each test, and of the gated test that runs it.
_PTRACE_TEST_ENV = {
    "CARGO_MANIFEST_DIR": "$(location :ptrace-test-fixtures)",
    "LSAN_OPTIONS": "suppressions=$(location :ptrace-test-lsan-suppressions)",
}

[
    rust_unittest(
        name = "reverie-ptrace-{}-test".format(test.replace("_", "-")),
        srcs = ["reverie-ptrace/tests/{}.rs".format(test)] + glob(["reverie-ptrace/tests/*/**"]) + _PTRACE_TEST_EXTRA_SRCS.get(test, []),
        # Linked as in the Cargo build: with the system allocator, since
        # fbcode's default jemalloc starts a background thread in a guest,
        # whose creation under Reverie resets the guest's SIGTRAP handler
        # (injected_syscall_group_stop.rs); and statically, since
        # launch_descriptor_window.rs finds reverie-process's launch lock in
        # the executable's own symbol table.
        allocator = "malloc",
        autocargo = {"ignore_rule": True},
        crate = test,
        crate_root = "reverie-ptrace/tests/{}.rs".format(test),
        # The library's features, which Cargo gives the package's test crates.
        features = ["nightly"],
        labels = run_gated_only(),
        link_style = "static",
        named_deps = {"reverie": ":reverie"},
        resources = [":ptrace-test-fixtures"],
        run_env = dict(_PTRACE_TEST_ENV),
        # As :reverie-ptrace-unittest: keeps env! paths project-relative.
        rustc_flags = ["--env-set=CARGO_MANIFEST_DIR=$(location :ptrace-test-fixtures)"] + HERMIT_X86_64_V2_RUSTC_FLAGS,
        target_compatible_with = [
            "ovr_config//cpu:x86_64",
            "ovr_config//os:linux",
        ],
        deps = [
            "fbsource//third-party/rust:anyhow",
            "fbsource//third-party/rust:goblin",
            "fbsource//third-party/rust:libc",
            "fbsource//third-party/rust:procfs",
            "fbsource//third-party/rust:serde",
            "fbsource//third-party/rust:test-case",
            "fbsource//third-party/rust:tokio",
            "fbsource//third-party/rust:tracing",
            "fbsource//third-party/rust:tracing-subscriber",
            ":reverie-ptrace",
        ],
    )
    for test in _PTRACE_TESTS
]

[
    gated_test(
        name = "reverie-ptrace-{}-test-gated".format(test.replace("_", "-")),
        env = dict(_PTRACE_TEST_ENV),
        labels = ["buck2_run_from_project_root"],
        test = "//hermetic_infra/reverie:reverie-ptrace-{}-test".format(test.replace("_", "-")),
    )
    for test in _PTRACE_TESTS
]

rust_library(
    name = "reverie-syscalls",
    srcs = glob(["reverie-syscalls/src/**/*.rs"]),
    autocargo = {
        "cargo_toml_config": {
            "dependencies_override": {
                "dependencies": {
                    "bitflags": {
                        "features": [
                            "serde",
                        ]
                    },
                    "linux-raw-sys": {
                        "features": [
                            "general",
                            "net",
                            "no_std",
                        ],
                    },
                },
            },
            "package": {
                "description": "Strongly-typed Linux syscall representations and (de)serialization for the Reverie framework.",
            },
        },
        "cargo_toml_dir": "reverie-syscalls",
    },
    rustc_flags = select({
        "DEFAULT": [],
        LITEINST_RUNTIME_FLAGS_CONSTRAINT: LITEINST_RUNTIME_SELECT_RUSTC_FLAGS,
    })
    + HERMIT_X86_64_V2_RUSTC_FLAGS,
    test_deps = ["fbsource//third-party/rust:memmap2"],
    deps = [
        "fbsource//third-party/rust:bitflags",
        "fbsource//third-party/rust:derive_more",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:linux-raw-sys",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:paste",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:zerocopy",
        ":reverie-memory",
    ],
)

rust_library(
    name = "reverie-memory",
    srcs = glob(["reverie-memory/src/**/*.rs"]),
    autocargo = {
        "cargo_toml_config": {
            "package": {
                "description": "Guest-memory access primitives for the Reverie instrumentation framework.",
            },
        },
        "cargo_toml_dir": "reverie-memory",
    },
    rustc_flags = select({
        "DEFAULT": [],
        LITEINST_RUNTIME_FLAGS_CONSTRAINT: LITEINST_RUNTIME_SELECT_RUSTC_FLAGS,
    })
    + HERMIT_X86_64_V2_RUSTC_FLAGS,
    test_deps = ["fbsource//third-party/rust:libc"],
    # Also run the unit tests under Miri, as `reverie-memory-unittest-miri`:
    # a typed copy that hands uninitialized bytes to a `MemoryAccess`
    # implementation, or builds an invalid value, passes a native run and
    # fails only under Miri.
    unittests_miri = True,
    deps = [
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:zerocopy",
    ],
)

rust_library(
    name = "reverie-linuxemu-ext-procfs",
    srcs = glob([
        "reverie-linuxemu-ext-procfs/src/**/*.rs",
        # include_str! tables for the fixed procfs files.
        "reverie-linuxemu-ext-procfs/src/tables/*.txt",
    ]),
    autocargo = {
        "cargo_toml_config": {
            "package": {
                "description": "LinuxEmu extension presenting synthetic /proc content for standalone compositions; not linked by compositions whose tool serves /proc.",
            },
        },
        "cargo_toml_dir": "reverie-linuxemu-ext-procfs",
    },
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    # Depends on :reverie-linuxemu, which is x86_64-only; the pure
    # reverie-procfs it renames built on arm64, this extension does not.
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tracing",
        ":reverie-linuxemu",
        ":reverie-proc-grammar",
    ],
)

# The same crate built against the test-support instance of
# reverie-linuxemu, for the linuxemu unit tests' standalone test
# composition (buck compiles the linuxemu crate once per feature
# set, so the extension types must match the instance under test).
rust_library(
    name = "reverie-linuxemu-ext-procfs-test-support",
    srcs = glob([
        "reverie-linuxemu-ext-procfs/src/**/*.rs",
        "reverie-linuxemu-ext-procfs/src/tables/*.txt",
    ]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_linuxemu_ext_procfs",
    crate_root = "reverie-linuxemu-ext-procfs/src/lib.rs",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tracing",
        ":reverie-linuxemu-test-support",  # @manual name:reverie_linuxemu
        ":reverie-proc-grammar",
    ],
)

# reverie-linuxemu-ext-procfs's sources laid out as under CARGO_MANIFEST_DIR,
# for tests/purity.rs, which scans them.
buck_filegroup(
    name = "linuxemu-ext-procfs-sources",
    srcs = {src.removeprefix("reverie-linuxemu-ext-procfs/"): src for src in glob(["reverie-linuxemu-ext-procfs/src/**"])},
)

rust_unittest(
    name = "reverie-linuxemu-ext-procfs-purity-test",
    srcs = ["reverie-linuxemu-ext-procfs/tests/purity.rs"],
    autocargo = {"ignore_rule": True},
    crate = "purity",
    crate_root = "reverie-linuxemu-ext-procfs/tests/purity.rs",
    resources = [":linuxemu-ext-procfs-sources"],
    # The test reads the compile-time CARGO_MANIFEST_DIR (env!). Keep it
    # project-relative across remote compilation, as :reverie-ptrace-unittest
    # does.
    rustc_flags = ["--env-set=CARGO_MANIFEST_DIR=$(location :linuxemu-ext-procfs-sources)"] + HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = ["fbsource//third-party/rust:syn"],
)

rust_library(
    name = "reverie-linuxemu-ext-standalone",
    srcs = glob(["reverie-linuxemu-ext-standalone/src/**/*.rs"]),
    autocargo = {
        "cargo_toml_config": {
            "package": {
                "description": "LinuxEmu extension answering the syscalls a tool decides where one runs, for standalone compositions; not linked by tool-hosted compositions.",
            },
        },
        "cargo_toml_dir": "reverie-linuxemu-ext-standalone",
    },
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    # Depends on :reverie-linuxemu, which is x86_64-only.
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    # Its unit tests need a test identity, which production code can't
    # make, so they run on the test-support variant below instead.
    unittests = False,
    deps = [
        "fbsource//third-party/rust:libc",
        ":reverie-linuxemu",
    ],
)

# The same crate over the test-support reverie-linuxemu, for the
# composition test below, as :reverie-linuxemu-ext-procfs-test-support
# is over its variant.
rust_library(
    name = "reverie-linuxemu-ext-standalone-test-support",
    srcs = glob(["reverie-linuxemu-ext-standalone/src/**/*.rs"]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_linuxemu_ext_standalone",
    crate_root = "reverie-linuxemu-ext-standalone/src/lib.rs",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:libc",
        ":reverie-linuxemu-test-support",  # @manual name:reverie_linuxemu
    ],
)

# One standalone table carrying the standalone handlers and the
# procfs claims, driven through checked dispatch. It needs no KVM
# device, so it runs ungated.
rust_unittest(
    name = "reverie-linuxemu-ext-standalone-composition-test",
    srcs = ["reverie-linuxemu-ext-standalone/tests/composition.rs"],
    autocargo = {"ignore_rule": True},
    crate = "composition",
    crate_root = "reverie-linuxemu-ext-standalone/tests/composition.rs",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:libc",
        ":reverie-linuxemu-ext-procfs-test-support",  # @manual name:reverie_linuxemu_ext_procfs
        ":reverie-linuxemu-ext-standalone-test-support",  # @manual name:reverie_linuxemu_ext_standalone
        ":reverie-linuxemu-test-support",  # @manual name:reverie_linuxemu
    ],
)

# Grammar-backed parsers/renderers for the /proc per-task files. A pure
# leaf: no dependencies, no policy (consumers own every rewrite).
rust_library(
    name = "reverie-proc-grammar",
    srcs = glob(["reverie-proc-grammar/src/**/*.rs"]),
    autocargo = {
        "cargo_toml_config": {
            "package": {
                "description": "Pure, grammar-backed parsers and renderers for Linux /proc per-task files (stat, status, comm, fdinfo, io, sched, statm, mountinfo).",
            },
        },
        "cargo_toml_dir": "reverie-proc-grammar",
    },
    rustc_flags = select({
        "DEFAULT": [],
        LITEINST_RUNTIME_FLAGS_CONSTRAINT: LITEINST_RUNTIME_SELECT_RUSTC_FLAGS,
    })
    + HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = [],
)

# The corpus fixtures laid out as under CARGO_MANIFEST_DIR for the
# crate's integration tests (tests/corpus.rs reads tests/fixtures).
buck_filegroup(
    name = "proc-grammar-test-fixtures",
    srcs = {src.removeprefix("reverie-proc-grammar/"): src for src in glob(["reverie-proc-grammar/tests/fixtures/**"])},
)

rust_unittest(
    name = "reverie-proc-grammar-corpus-test",
    srcs = ["reverie-proc-grammar/tests/corpus.rs"] + glob(["reverie-proc-grammar/tests/fixtures/**"]),
    autocargo = {"ignore_rule": True},
    compile_env = {
        "CARGO_MANIFEST_DIR": "$(location :proc-grammar-test-fixtures)",
    },
    crate = "corpus",
    crate_root = "reverie-proc-grammar/tests/corpus.rs",
    resources = [":proc-grammar-test-fixtures"],
    run_env = {
        "CARGO_MANIFEST_DIR": "$(location :proc-grammar-test-fixtures)",
    },
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = [
        ":reverie-proc-grammar",
    ],
)

rust_unittest(
    name = "reverie-proc-grammar-properties-test",
    srcs = ["reverie-proc-grammar/tests/properties.rs"],
    autocargo = {"ignore_rule": True},
    crate = "properties",
    crate_root = "reverie-proc-grammar/tests/properties.rs",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = [
        "fbsource//third-party/rust:quickcheck",
        "fbsource//third-party/rust:quickcheck_macros",
        ":reverie-proc-grammar",
    ],
)

# Reads the host's live /proc and creates real kernel objects; gated
# like the other host-dependent suites.
rust_unittest(
    name = "reverie-proc-grammar-kernel-oracle-test",
    srcs = ["reverie-proc-grammar/tests/kernel_oracle.rs"],
    autocargo = {"ignore_rule": True},
    crate = "kernel_oracle",
    crate_root = "reverie-proc-grammar/tests/kernel_oracle.rs",
    # Run by :reverie-proc-grammar-kernel-oracle-test-gated (fb-only/gated_tests).
    labels = run_gated_only(),
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:libc",
        ":reverie-proc-grammar",
    ],
)

gated_test(
    name = "reverie-proc-grammar-kernel-oracle-test-gated",
    test = "//hermetic_infra/reverie:reverie-proc-grammar-kernel-oracle-test",
)

# The crate's sources laid out as under CARGO_MANIFEST_DIR, for
# tests/purity.rs, which scans them.
buck_filegroup(
    name = "proc-grammar-sources",
    srcs = {src.removeprefix("reverie-proc-grammar/"): src for src in glob(["reverie-proc-grammar/src/**"])},
)

rust_unittest(
    name = "reverie-proc-grammar-purity-test",
    srcs = ["reverie-proc-grammar/tests/purity.rs"],
    autocargo = {"ignore_rule": True},
    compile_env = {
        "CARGO_MANIFEST_DIR": "$(location :proc-grammar-sources)",
    },
    crate = "purity",
    crate_root = "reverie-proc-grammar/tests/purity.rs",
    resources = [":proc-grammar-sources"],
    run_env = {
        "CARGO_MANIFEST_DIR": "$(location :proc-grammar-sources)",
    },
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = ["fbsource//third-party/rust:syn"],
)

# Pure model of Linux mount namespaces and mount tables. A leaf:
# no dependencies, no I/O; identity, time, presentation, and host
# performance are injected by its consumers. Its dependency guards
# (linux-ns-model/tests/dependency_guard.rs and
# scripts/check-linux-ns-model-deps.py) keep it that way.
rust_library(
    name = "linux-ns-model",
    srcs = glob(["linux-ns-model/src/**/*.rs"]),
    autocargo = {
        "cargo_toml_config": {
            "package": {
                "description": "Pure model of Linux mount namespaces and mount tables: bind and unmount admission, propagation, and rendering, with identity, time, presentation, and host performance injected by the consumer.",
            },
        },
        "cargo_toml_dir": "linux-ns-model",
    },
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = [],
)

rust_unittest(
    name = "linux-ns-model-bind-umount-cases-test",
    srcs = [
        "linux-ns-model/tests/bind_umount_cases.rs",
        "linux-ns-model/tests/common/mod.rs",
    ],
    autocargo = {"ignore_rule": True},
    crate = "bind_umount_cases",
    crate_root = "linux-ns-model/tests/bind_umount_cases.rs",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = [
        ":linux-ns-model",
    ],
)

rust_unittest(
    name = "linux-ns-model-transition-contract-test",
    srcs = [
        "linux-ns-model/tests/common/mod.rs",
        "linux-ns-model/tests/transition_contract.rs",
    ],
    autocargo = {"ignore_rule": True},
    crate = "transition_contract",
    crate_root = "linux-ns-model/tests/transition_contract.rs",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = [
        ":linux-ns-model",
    ],
)

# The crate's sources (and manifest) laid out as under
# CARGO_MANIFEST_DIR, for tests/dependency_guard.rs, which scans
# them.
buck_filegroup(
    name = "linux-ns-model-sources",
    srcs = {src.removeprefix("linux-ns-model/"): src for src in glob(["linux-ns-model/src/**"])}
    | {
        "Cargo.toml": "linux-ns-model/Cargo.toml",
        "README.md": "linux-ns-model/README.md",
    },
)

rust_unittest(
    name = "linux-ns-model-dependency-guard-test",
    srcs = ["linux-ns-model/tests/dependency_guard.rs"],
    autocargo = {"ignore_rule": True},
    compile_env = {
        "CARGO_MANIFEST_DIR": "$(location :linux-ns-model-sources)",
    },
    crate = "dependency_guard",
    crate_root = "linux-ns-model/tests/dependency_guard.rs",
    resources = [":linux-ns-model-sources"],
    run_env = {
        "CARGO_MANIFEST_DIR": "$(location :linux-ns-model-sources)",
    },
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = [],
)

# Runs the same bind/unmount sequences on the real kernel in a
# rootless user namespace; gated like the other host-dependent
# suites.
rust_unittest(
    name = "linux-ns-model-kernel-differential-test",
    srcs = [
        "linux-ns-model/tests/common/mod.rs",
        "linux-ns-model/tests/kernel_differential.rs",
    ],
    autocargo = {"ignore_rule": True},
    crate = "kernel_differential",
    crate_root = "linux-ns-model/tests/kernel_differential.rs",
    # Run by :linux-ns-model-kernel-differential-test-gated (fb-only/gated_tests).
    labels = run_gated_only(),
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:libc",
        ":linux-ns-model",
    ],
)

gated_test(
    name = "linux-ns-model-kernel-differential-test-gated",
    test = "//hermetic_infra/reverie:linux-ns-model-kernel-differential-test",
)

# The workspace-wide half of the dependency guards (forward
# closure + incoming edges), run by hand in a git checkout; in
# fbsource the cquery forms quoted in the script are the guard.
python_binary(
    name = "check-linux-ns-model-deps",
    srcs = ["scripts/check-linux-ns-model-deps.py"],
    labels = ["autodeps2_generated"],
    main_module = "hermetic_infra.reverie.scripts.check-linux-ns-model-deps",
)

rust_library(
    name = "safeptrace",
    srcs = glob(["safeptrace/src/**/*.rs"]) + ["safeptrace/src/retired_tid_fixture.c"],
    autocargo = {
        "cargo_toml_config": {
            "features": {
                "default": [],
                "memory": ["reverie-memory"],
                "notifier": [],
            },
            "lints": {
                "rust": {
                    "unexpected_cfgs": {
                        "check-cfg": ["cfg(sanitized)"],
                        "level": "warn",
                    },
                },
            },
            "package": {
                "description": "Safe, ergonomic Rust wrappers around the Linux ptrace(2) API.",
            },
        },
        "cargo_toml_dir": "safeptrace",
    },
    features = [
        "notifier",
        "memory",
    ],
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    test_deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:quickcheck",
        "fbsource//third-party/rust:quickcheck_macros",
        "fbsource//third-party/rust:tokio",
    ],
    # Run by :safeptrace-unittest-gated (fb-only/gated_tests).
    test_labels = run_gated_only(),
    test_rustc_flags = sanitized_feature + HERMIT_X86_64_V2_RUSTC_FLAGS,
    deps = [
        "fbsource//third-party/rust:bitflags",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:parking_lot",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:thiserror",
        ":reverie-memory",
        ":reverie-process",
    ],
)

gated_test(
    name = "safeptrace-unittest-gated",
    env = {},
    test = "//hermetic_infra/reverie:safeptrace-unittest",
)

# safeptrace's Cargo integration tests (tests/*.rs), one target each, compiled
# with the crate's features, as Cargo compiles them. They trace child
# processes, so they run through gated tests (fb-only/gated_tests).
_SAFEPTRACE_TESTS = [f.removeprefix("safeptrace/tests/").removesuffix(".rs") for f in glob(["safeptrace/tests/*.rs"])]

[
    rust_unittest(
        name = "safeptrace-{}-test".format(test.replace("_", "-")),
        srcs = ["safeptrace/tests/{}.rs".format(test)],
        autocargo = {"ignore_rule": True},
        crate = test,
        crate_root = "safeptrace/tests/{}.rs".format(test),
        features = [
            "notifier",
            "memory",
        ],
        labels = run_gated_only(),
        rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
        target_compatible_with = [
            "ovr_config//cpu:x86_64",
            "ovr_config//os:linux",
        ],
        deps = [
            "fbsource//third-party/rust:libc",
            "fbsource//third-party/rust:tokio",
            ":safeptrace",
        ],
    )
    for test in _SAFEPTRACE_TESTS
]

[
    gated_test(
        name = "safeptrace-{}-test-gated".format(test.replace("_", "-")),
        test = "//hermetic_infra/reverie:safeptrace-{}-test".format(test.replace("_", "-")),
    )
    for test in _SAFEPTRACE_TESTS
]

cpp_library(
    name = "reverie-linuxemu-terminal-read",
    srcs = ["reverie-linuxemu/src/terminal_read.c"],
    headers = ["reverie-linuxemu/src/terminal_read.h"],
    compiler_flags = ["-std=c11", "-pthread", "-fexceptions"] + HERMIT_X86_64_V2_COMPILER_FLAGS,
    exported_linker_flags = ["-pthread"],
)

rust_library(
    name = "reverie-linuxemu",
    srcs = glob([
        "reverie-linuxemu/src/**/*.rs",
        # src/lib.rs path-includes the shared broker test adapter in its tests.
        "reverie-linuxemu/tests/support/**/*.rs",
    ]),
    autocargo = {
        "cargo_toml_config": {
            # Buck compiles terminal_read.c through
            # :reverie-linuxemu-terminal-read; only Cargo runs build.rs.
            "extra_buck_dependencies": {
                "build-dependencies": [
                    "fbsource//third-party/rust:cc",
                ],
            },
            "features": {
                "default": [],
                "native-test-support": [],
                "test-support": [],
            },
            "package": {
                "build": "build.rs",
                "description": "Linux syscall emulation for the Reverie KVM backend.",
            },
        },
        "cargo_toml_dir": "reverie-linuxemu",
    },
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    # Built by :reverie-linuxemu-unittest, against the test-support variant.
    unittests = False,
    deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tracing",
        ":reverie-kvm-core",
        ":reverie-linuxemu-terminal-read",
        ":reverie-proc-grammar",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal",
    ],
)

# Runs a guest's instructions in the calling process, at the guest's own
# addresses. It has no LinuxEmu in it, so a caller brings its own.
rust_library(
    name = "reverie-window-core",
    srcs = glob(["reverie-window-core/src/**/*.rs"]),
    autocargo = {
        "cargo_toml_config": {
            "lints": {
                "rust": {
                    "unexpected_cfgs": {
                        "check-cfg": ["cfg(reverie_asan)"],
                        "level": "warn",
                    },
                },
            },
            "package": {
                "description": "Lower layer of reverie-window: the addresses guests run at in the calling process, and the way in and out of a guest.",
            },
        },
        "cargo_toml_dir": "reverie-window-core",
    },
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:kvm-bindings",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:perf-event-open-sys",
        ":reverie-kvm-core",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal",
    ],
)

# The crate's Cargo integration tests, one target each: the same guests on
# reverie-kvm's run loop with KVM and with this crate's processors (run_loop),
# and the exec rules on these processors (exec_rules), whose guest and known
# gaps are reverie-kvm's. Linked above the guests' addresses, as
# :reverie-window-runner is.
_WINDOW_CORE_TESTS = {
    "exec_rules": glob(["reverie-kvm/tests/fixtures/exec_rules*"]),
    "run_loop": [],
}

[
    rust_unittest(
        name = "reverie-window-core-{}-test".format(test.replace("_", "-")),
        srcs = ["reverie-window-core/tests/{}.rs".format(test)] + fixtures,
        allocator = "malloc",
        autocargo = {"ignore_rule": True},
        crate = test,
        crate_root = "reverie-window-core/tests/{}.rs".format(test),
        # Run by the gated test of the same name (fb-only/gated_tests).
        labels = run_gated_only(),
        link_style = "static_pic",
        linker_flags = [
            "-Wl,--no-pie",
            "-Wl,--image-base=0x7e0000000000",
        ],
        named_deps = {"reverie": ":reverie"},
        run_env = {"REVERIE_REQUIRE_KVM": "1"},
        rustc_flags = reverie_asan_feature + HERMIT_X86_64_V2_RUSTC_FLAGS,
        target_compatible_with = [
            "ovr_config//cpu:x86_64",
            "ovr_config//os:linux",
        ],
        deps = [
            "fbsource//third-party/rust:futures",
            ":reverie-kvm",
            ":reverie-kvm-core",
            ":reverie-window-core",
        ],
    )
    for test, fixtures in _WINDOW_CORE_TESTS.items()
]

[
    gated_test(
        name = "reverie-window-core-{}-test-gated".format(test.replace("_", "-")),
        env = {"REVERIE_REQUIRE_KVM": "1"},
        guest_clock_probe = True,
        pmu_probe = True,
        test = "//hermetic_infra/reverie:reverie-window-core-{}-test".format(test.replace("_", "-")),
    )
    for test in _WINDOW_CORE_TESTS
]

# The runner's library: guest processes over reverie-window-core and LinuxEmu.
rust_library(
    name = "reverie-window",
    srcs = glob(
        ["reverie-window/src/**/*.rs"],
        exclude = ["reverie-window/src/main.rs"],
    ),
    autocargo = {
        "cargo_toml_config": {
            "package": {
                "description": "Runs Linux guests in the calling process, over LinuxEmu, with no virtual machine and no tracer.",
            },
        },
        "cargo_toml_dir": "reverie-window",
    },
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:libc",
        ":reverie-kvm-core",
        ":reverie-linuxemu",
        ":reverie-linuxemu-ext-procfs",
        ":reverie-linuxemu-ext-standalone",
        ":reverie-window-core",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal",
    ],
)

rust_binary(
    name = "reverie-window-runner",
    srcs = ["reverie-window/src/main.rs"],
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    crate = "reverie_window_runner",
    crate_root = "reverie-window/src/main.rs",
    # The guests use every address below 0x7d0000000000, so the runner is a
    # fixed-address program above them (reverie-window/build.rs for Cargo).
    # Its code stays position-independent, which reaches any address. The
    # linker itself is told, since the compiler driver's -pie comes later.
    link_style = "static_pic",
    linker_flags = [
        "-Wl,--no-pie",
        "-Wl,--image-base=0x7e0000000000",
    ],
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        ":reverie-linuxemu",
        ":reverie-window",
    ],
)

# reverie-window's Cargo integration tests: the runner over the test binary
# itself as a guest, and over this machine's own programs, each compared with
# its native run. They need no KVM device.
rust_unittest(
    name = "reverie-window-guests-test",
    srcs = ["reverie-window/tests/guests.rs"],
    # As a guest this binary has to have one thread, which fbcode's jemalloc
    # doesn't promise.
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    crate = "guests",
    crate_root = "reverie-window/tests/guests.rs",
    resources = [":reverie-window-runner"],
    # Read by env! at compile time, and project-relative like the paths of
    # :reverie-ptrace-unittest.
    rustc_flags = ["--env-set=CARGO_BIN_EXE_reverie-window=$(location :reverie-window-runner)"] + HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:libc",
        ":reverie-window-core",
    ],
)

rust_unittest(
    name = "reverie-window-programs-test",
    srcs = ["reverie-window/tests/programs.rs"],
    autocargo = {"ignore_rule": True},
    crate = "programs",
    crate_root = "reverie-window/tests/programs.rs",
    resources = [":reverie-window-runner"],
    # Read by env! at compile time, and project-relative like the paths of
    # :reverie-ptrace-unittest.
    rustc_flags = ["--env-set=CARGO_BIN_EXE_reverie-window=$(location :reverie-window-runner)"] + HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = ["fbsource//third-party/rust:libc"],
)

rust_library(
    name = "reverie-kvm",
    srcs = glob([
        "reverie-kvm/src/**/*.rs",
        # src/lib.rs path-includes reverie-linuxemu's broker test adapter.
        "reverie-linuxemu/tests/support/**/*.rs",
    ]),
    autocargo = {
        "cargo_toml_config": {
            "dependencies_override": {
                "dependencies": {
                    "futures": {
                        "features": [
                            "async-await",
                        ],
                    },
                    "goblin": {
                        "features": [
                            "elf32",
                            "elf64",
                            "endian_fd",
                        ],
                    },
                },
            },
            "features": {
                "default": [],
                "native-test-support": [],
            },
            "lints": {
                "rust": {
                    "unexpected_cfgs": {
                        "check-cfg": ["cfg(reverie_kvm_scratch_probe)"],
                        "level": "warn",
                    },
                },
            },
            "package": {
                "description": "KVM-based execution backend for the Reverie instrumentation framework.",
            },
        },
        "cargo_toml_dir": "reverie-kvm",
        "edge_features": [],
    },
    features = [],
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    # Built by :reverie-kvm-unittest, against the test-support variants.
    unittests = False,
    deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:kvm-bindings",
        "fbsource//third-party/rust:kvm-ioctls",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:perf-event-open-sys",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tracing",
        ":reverie-kvm-core",
        ":reverie-linuxemu",
    ],
)

# Upstream's KVM unit tests use helpers that reverie-kvm-core and
# reverie-linuxemu compile only for their own tests or under `test-support`,
# which Cargo turns on through reverie-kvm's dev-dependencies. Buck builds a
# crate once, so the unit tests link these variants instead.
rust_library(
    name = "reverie-kvm-core-test-support",
    srcs = glob([
        "reverie-kvm-core/src/**/*.rs",
        "reverie-kvm-core/tests/**",
    ]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_kvm_core",
    crate_root = "reverie-kvm-core/src/lib.rs",
    features = ["test-support"],
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:kvm-bindings",
        "fbsource//third-party/rust:kvm-ioctls",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tracing",
    ],
)

rust_library(
    name = "reverie-linuxemu-test-support",
    srcs = glob([
        "reverie-linuxemu/src/**/*.rs",
        "reverie-linuxemu/tests/support/**/*.rs",
    ]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_linuxemu",
    crate_root = "reverie-linuxemu/src/lib.rs",
    features = ["test-support"],
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tracing",
        ":reverie-kvm-core-test-support",  # @manual name:reverie_kvm_core
        ":reverie-linuxemu-terminal-read",
        ":reverie-proc-grammar",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal",
    ],
)

rust_unittest(
    name = "reverie-kvm-unittest",
    srcs = glob([
        "reverie-kvm/src/**/*.rs",
        "reverie-kvm/tests/fixtures/**",
        "reverie-kvm/tests/support/**/*.rs",
        "reverie-linuxemu/tests/support/**/*.rs",
    ])
    + [
        "reverie-test-support/src/lifecycle.rs",
        "reverie-test-support/src/lifecycle_guest.c",
        "reverie-test-support/src/lifecycle_recorder.rs",
    ],
    autocargo = {"ignore_rule": True},
    compile_env = {
        "CARGO_MANIFEST_DIR": "$(location :kvm-signal-abi-fixtures)",
        "CARGO_PKG_NAME": "reverie-kvm",
    },
    crate = "reverie_kvm",
    crate_root = "reverie-kvm/src/lib.rs",
    # Run by :reverie-kvm-unittest-gated (fb-only/gated_tests).
    labels = run_gated_only(),
    named_deps = {"reverie": ":reverie"},
    resources = [
        ":kvm-signal-abi-fixtures",
        ":reverie-kvm-broker-test-launcher",
    ],
    run_env = {
        "REVERIE_KVM_SIGNAL_ABI_FIXTURES": "$(location :kvm-signal-abi-fixtures)",
        # The broker-routed library tests re-run themselves under Cargo's
        # ordinary-main launcher bin (tests/support/broker_library_tests.rs).
        "REVERIE_KVM_TEST_BROKER_LAUNCHER": "$(location :reverie-kvm-broker-test-launcher)",
        "REVERIE_REQUIRE_KVM": "1",
    },
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:io-uring",
        "fbsource//third-party/rust:kvm-bindings",
        "fbsource//third-party/rust:kvm-ioctls",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:perf-event-open-sys",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tracing",
        ":reverie-kvm-core-test-support",  # @manual name:reverie_kvm_core
        ":reverie-linuxemu-ext-procfs-test-support",  # @manual name:reverie_linuxemu_ext_procfs
        ":reverie-linuxemu-test-support",
    ],
)

# reverie-linuxemu's own unit tests: CI builds them; they need /dev/kvm and
# upstream's source tree to run, which Cargo provides.
rust_unittest(
    name = "reverie-linuxemu-unittest",
    srcs = glob([
        "reverie-linuxemu/src/**/*.rs",
        "reverie-linuxemu/tests/**",
    ]),
    # The system allocator, as in the Cargo build.
    # host_resources_tests.rs lowers RLIMIT_AS to a margin above the process's
    # address space and expects an exec's 64 MiB image buffer to need new
    # address space. fbcode's default jemalloc keeps the 64 MiB the test freed
    # mapped and hands it back, so the exec fails at a later reservation.
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    # tests/support/broker_library_tests.rs names its launcher with env!.
    compile_env = {"CARGO_PKG_NAME": "reverie-linuxemu"},
    crate = "reverie_linuxemu",
    crate_root = "reverie-linuxemu/src/lib.rs",
    features = ["broker-metadata-skip"],
    labels = run_gated_only(),
    named_deps = {"reverie": ":reverie"},
    resources = [":reverie-kvm-broker-test-launcher"],
    run_env = {
        # Relative to the directory the test runs in: this tree's
        # reverie-linuxemu, wherever fb-only/defs.bzl says Reverie's sources are.
        "CARGO_MANIFEST_DIR": REVERIE_SOURCE_ROOT + "/reverie-linuxemu",
        # The broker-routed library tests re-run themselves under Cargo's
        # ordinary-main launcher bin (tests/support/broker_library_tests.rs).
        "REVERIE_KVM_TEST_BROKER_LAUNCHER": "$(location :reverie-kvm-broker-test-launcher)",
    },
    # vm_flags_tests.rs reads upstream's source tree through env!, the
    # compile-time CARGO_MANIFEST_DIR. rustc_action applies --env-set after
    # canonicalizing path environment, so a remote compile keeps it relative,
    # as the run-time value is.
    rustc_flags = ["--env-set=CARGO_MANIFEST_DIR=" + REVERIE_SOURCE_ROOT + "/reverie-linuxemu"] + HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:kvm-bindings",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tracing",
        ":reverie-kvm-core-test-support",  # @manual name:reverie_kvm_core
        ":reverie-linuxemu-terminal-read",
        ":reverie-proc-grammar",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal",
    ],
)

gated_test(
    name = "reverie-kvm-unittest-gated",
    env = {"CARGO_MANIFEST_DIR": "$(location :kvm-signal-abi-fixtures)"},
    test = "//hermetic_infra/reverie:reverie-kvm-unittest",
)

gated_test(
    name = "reverie-linuxemu-unittest-gated",
    env = {
        "REVERIE_KVM_TEST_BROKER_LAUNCHER": "$(location :reverie-kvm-broker-test-launcher)",
    },
    # Measures the native socket-name copyout order for the two
    # socket_query_copyout_name_* cases (gates.bzl); 0.5.5 moved the executor
    # tests from reverie-kvm into reverie-linuxemu.
    native_abi_probe = True,
    test = "//hermetic_infra/reverie:reverie-linuxemu-unittest",
)

gated_test(
    name = "reverie-linuxemu-direct-io-required",
    env = {
        "REVERIE_KVM_TEST_BROKER_LAUNCHER": "$(location :reverie-kvm-broker-test-launcher)",
    },
    # The direct-I/O case alone, required rather than counted. In
    # :reverie-linuxemu-unittest-gated its statx-dioalign gate carries a
    # SKIP-ISSUE (gates.bzl, minibeads dh-rzsf1y), and require_gates
    # deliberately exempts a counted skip on a measured capability
    # kind, so that target stays green on every host that lacks
    # DIOALIGN. This target names the same probe without the citation,
    # which makes an absent measurement a failure by name. A pass here
    # therefore means the case executed.
    #
    # Provisioning is the missing piece, and this target does not
    # supply it. Nothing in CI gives the fixture a directory on kernel
    # ext4 or xfs: the measured hosts put /tmp, the checkout and scratch
    # on btrfs or tmpfs, none of which reports DIOALIGN, and a FUSE
    # ext4 image does not either. Whoever runs this target points
    # REVERIE_DIRECT_IO_TEST_DIR at a private directory they provisioned
    # (`-- --env REVERIE_DIRECT_IO_TEST_DIR=<dir>`); the fixture fails an
    # unusable override by name, so no path belongs in the tree.
    #
    # CI builds this target and does not run it, and dropping the
    # skip_test label is not the whole remaining change once a pool
    # exists. gated_test routes only cpuid-only gates to remote
    # execution, so this target would still land on mixed Sandcastle
    # hosts without routing of its own. A provisioned directory also
    # has to reach the fixture, which only looks at
    # REVERIE_DIRECT_IO_TEST_DIR, /tmp, the temp directory and the
    # binary's directory, so somebody puts the path in this target's
    # environment or makes one of those defaults kernel ext4, with the
    # right owner and permissions for every schedule the label removal
    # re-enables. The original target's SKIP-ISSUE goes stale in
    # whichever way that lands, so the follow-up also decides whether
    # the duplicate gate in gates.bzl stays.
    #
    # The nightly Buck sweep is a separate decision, and this target
    # does not make it. The sweep lists every reverie target and runs a
    # plain buck2 test, which does not read CI labels, so it will run
    # this target red every night until somebody provisions an ext4
    # directory on the sweep host and passes the variable through,
    # names an exclusion, or accepts the honest red.
    gates = {
        "executor::tests::positioned_vectored_io_preserves_direct_io_alignment_and_shape": (
            "statx-dioalign",
            "required: this target exists to execute the direct-I/O case, so a host whose fixture directories report no statx STATX_DIOALIGN (mask bit 0x2000 and both alignments nonzero on a real O_DIRECT file) fails it by name. Provision a private directory on kernel ext4 or xfs and point REVERIE_DIRECT_IO_TEST_DIR at it; minibeads dh-rzsf1y tracks provisioning one in CI",
        ),
    },
    labels = ci.labels(ci.map(ci.skip_test())),
    only_cases = [
        "executor::tests::positioned_vectored_io_preserves_direct_io_alignment_and_shape",
    ],
    require_gates = True,
    test = "//hermetic_infra/reverie:reverie-linuxemu-unittest",
)

rust_library(
    name = "reverie-kvm-core",
    srcs = glob(["reverie-kvm-core/src/**/*.rs"]),
    autocargo = {
        "cargo_toml_config": {
            "lints": {
                "rust": {
                    "unexpected_cfgs": {
                        "check-cfg": ["cfg(reverie_asan)"],
                        "level": "warn",
                    },
                },
            },
            "package": {
                "description": "Lowest layer of the Reverie KVM backend: its error type and guest address map.",
            },
        },
        "cargo_toml_dir": "reverie-kvm-core",
    },
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    test_rustc_flags = reverie_asan_feature + HERMIT_X86_64_V2_RUSTC_FLAGS,
    # src/lib.rs path-includes tests/support/alias_failure.rs in its tests.
    test_srcs = glob(["reverie-kvm-core/tests/**"]),
    deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:kvm-bindings",
        "fbsource//third-party/rust:kvm-ioctls",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tracing",
    ],
)

# The deprecated re-export of reverie::provider, kept for one release
# (reverie-linux-provider/src/lib.rs). Its Cargo manifest is the open-source
# one, reverie-linux-provider/Cargo.toml, not autocargo's.
rust_library(
    name = "reverie-linux-provider",
    srcs = glob(["reverie-linux-provider/src/**/*.rs"]),
    autocargo = {"ignore_rule": True},
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
)

# Cargo's reverie-kvm-broker-test-launcher bin: the ordinary-main launcher the
# broker-routed tests re-run themselves under.
rust_binary(
    name = "reverie-kvm-broker-test-launcher",
    srcs = glob(["reverie-linuxemu/tests/support/**/*.rs"]),
    autocargo = {"ignore_rule": True},
    crate_root = "reverie-linuxemu/tests/support/broker_test_launcher.rs",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:libc",
        ":reverie-linuxemu",
    ],
)

# Native owner for the complete existing Cargo static_elf integration suite.
# Cargo already discovers this test; keep its generated package metadata intact.
rust_unittest(
    name = "reverie-kvm-static-elf-test",
    srcs = [
        "reverie-kvm/tests/static_elf.rs",
    ]
    + glob(["reverie-kvm-core/tests/**"])
    + glob([
        "reverie-kvm/tests/fixtures/**",
        "reverie-kvm/tests/support/**/*.rs",
        "reverie-linuxemu/tests/support/**/*.rs",
    ]),
    autocargo = {"ignore_rule": True},
    compile_env = {
        "CARGO_BIN_EXE_reverie-kvm-broker-test-launcher": "$(location :reverie-kvm-broker-test-launcher)",
        "CARGO_MANIFEST_DIR": "$(location :kvm-signal-abi-fixtures)",
    },
    crate = "static_elf",
    crate_root = "reverie-kvm/tests/static_elf.rs",
    # Run by :reverie-kvm-static-elf-test-gated (fb-only/gated_tests).
    labels = run_gated_only(),
    named_deps = {"reverie": ":reverie"},
    resources = [
        ":kvm-signal-abi-fixtures",
        ":reverie-kvm-broker-test-launcher",
    ],
    run_env = {
        # fbcode's jemalloc starts background threads during a run, and the
        # dropped_public_run_* host-thread census would count them as leftovers.
        "MALLOC_CONF": "background_thread:false",
        "REVERIE_KVM_TEST_BROKER_LAUNCHER": "$(location :reverie-kvm-broker-test-launcher)",
        "REVERIE_REQUIRE_KVM": "1",
    },
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:kvm-ioctls",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        ":reverie-kvm",
        ":reverie-linuxemu",
        ":reverie-linuxemu-ext-procfs",
    ],
)

gated_test(
    name = "reverie-kvm-static-elf-test-gated",
    env = {
        "CARGO_BIN_EXE_reverie-kvm-broker-test-launcher": "$(location :reverie-kvm-broker-test-launcher)",
        "CARGO_MANIFEST_DIR": "$(location :kvm-signal-abi-fixtures)",
        "MALLOC_CONF": "background_thread:false",
        "REVERIE_KVM_TEST_BROKER_LAUNCHER": "$(location :reverie-kvm-broker-test-launcher)",
        "REVERIE_REQUIRE_KVM": "1",
    },
    # The four cases that GATES gates on writable:/dev/kvm+pmu+guestclock
    # (gated_tests gates.bzl) were #[ignore]d under fbcode_build while their
    # first pool lacked /dev/kvm and exact PMU branch counts. require_gates
    # makes a host without writable /dev/kvm or an exact PMU counter FAIL
    # those cases by name, never a green run with them unexecuted; a host
    # whose guest-clock probe measures the exclusion absent reports them as
    # counted skips for the open issue their guestclock reason names.
    # Ungated cases are unaffected.
    guest_clock_probe = True,
    pmu_probe = True,
    require_gates = True,
    test = "//hermetic_infra/reverie:reverie-kvm-static-elf-test",
)

# reverie-kvm as Cargo builds it for its integration tests: our Cargo CI enables
# `native-test-support` in it, reverie-kvm-core and reverie-linuxemu
# (scripts/stable-features.sh), and reverie-kvm's dev-dependencies turn on
# `test-support` in the latter two. Only the tests/*.rs targets below link
# these variants; a test binary holds one variant of each crate.
rust_library(
    name = "reverie-kvm-core-native-test-support",
    srcs = glob([
        "reverie-kvm-core/src/**/*.rs",
        "reverie-kvm-core/tests/**",
    ]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_kvm_core",
    crate_root = "reverie-kvm-core/src/lib.rs",
    features = [
        "native-test-support",
        "test-support",
    ],
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:kvm-bindings",
        "fbsource//third-party/rust:kvm-ioctls",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tracing",
    ],
)

rust_library(
    name = "reverie-linuxemu-native-test-support",
    srcs = glob([
        "reverie-linuxemu/src/**/*.rs",
        "reverie-linuxemu/tests/support/**/*.rs",
    ]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_linuxemu",
    crate_root = "reverie-linuxemu/src/lib.rs",
    features = [
        "native-test-support",
        "test-support",
    ],
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:goblin",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tracing",
        ":reverie-kvm-core-native-test-support",  # @manual name:reverie_kvm_core
        ":reverie-linuxemu-terminal-read",
        ":reverie-proc-grammar",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal",
    ],
)

# reverie-linuxemu-ext-procfs over the variant above, for the tests that
# register it on a guest: an extension table is typed by the reverie-linuxemu
# it is built against, so it must be the one the test binary links.
rust_library(
    name = "reverie-linuxemu-ext-procfs-native-test-support",
    srcs = glob([
        "reverie-linuxemu-ext-procfs/src/**/*.rs",
        "reverie-linuxemu-ext-procfs/src/tables/*.txt",
    ]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_linuxemu_ext_procfs",
    crate_root = "reverie-linuxemu-ext-procfs/src/lib.rs",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tracing",
        ":reverie-linuxemu-native-test-support",  # @manual name:reverie_linuxemu
        ":reverie-proc-grammar",
    ],
)

rust_library(
    name = "reverie-kvm-native-test-support",
    srcs = glob([
        "reverie-kvm/src/**/*.rs",
        "reverie-linuxemu/tests/support/**/*.rs",
    ]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_kvm",
    crate_root = "reverie-kvm/src/lib.rs",
    features = ["native-test-support"],
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:futures",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:kvm-bindings",
        "fbsource//third-party/rust:kvm-ioctls",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:perf-event-open-sys",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tracing",
        ":reverie-kvm-core-native-test-support",  # @manual name:reverie_kvm_core
        ":reverie-linuxemu-native-test-support",  # @manual name:reverie_linuxemu
    ],
)

# reverie-kvm's other Cargo integration tests (tests/*.rs), one target each,
# with the dependencies they use from the crate's dependencies and
# dev-dependencies and the crate feature our Cargo CI enables. They run guests
# in KVM and compile their C fixtures with the host's gcc, so they run through
# gated tests (fb-only/gated_tests), as static_elf does.
_KVM_TESTS = [
    f.removeprefix("reverie-kvm/tests/").removesuffix(".rs")
    for f in glob(
        ["reverie-kvm/tests/*.rs"],
        exclude = ["reverie-kvm/tests/static_elf.rs"],
    )
]

# The tests that register the procfs extension on their guests.
_KVM_TESTS_WITH_PROCFS_EXTENSION = [
    "descriptor_status",
    "link_path",
    "memory_map",
]

[
    rust_unittest(
        name = "reverie-kvm-{}-test".format(test.replace("_", "-")),
        srcs = [
            "reverie-kvm/src/terminal_read.c",
            "reverie-kvm/src/terminal_read.h",
            "reverie-kvm/tests/{}.rs".format(test),
        ]
        + glob([
            "reverie-kvm/tests/*.c",
            "reverie-kvm/tests/fixtures/**",
            "reverie-kvm/tests/support/**/*.rs",
        ]),
        autocargo = {"ignore_rule": True},
        crate = test,
        crate_root = "reverie-kvm/tests/{}.rs".format(test),
        features = ["native-test-support"],
        labels = run_gated_only(),
        named_deps = {"reverie": ":reverie"},
        run_env = {
            # As for static_elf: no jemalloc background threads, which the
            # Cargo build's system allocator never starts.
            "MALLOC_CONF": "background_thread:false",
            "REVERIE_REQUIRE_KVM": "1",
        },
        rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
        target_compatible_with = [
            "ovr_config//cpu:x86_64",
            "ovr_config//os:linux",
        ],
        deps = [
            "fbsource//third-party/rust:futures",
            "fbsource//third-party/rust:goblin",
            "fbsource//third-party/rust:kvm-ioctls",
            "fbsource//third-party/rust:libc",
            "fbsource//third-party/rust:serde",
            "fbsource//third-party/rust:tokio",
            ":reverie-kvm-native-test-support",  # @manual name:reverie_kvm
            ":reverie-linuxemu-native-test-support",  # @manual name:reverie_linuxemu
            ":reverie-ptrace",
        ]
        + (
            [":reverie-linuxemu-ext-procfs-native-test-support"]  # @manual name:reverie_linuxemu_ext_procfs
            if test in _KVM_TESTS_WITH_PROCFS_EXTENSION
            else []
        ),
    )
    for test in _KVM_TESTS
]

[
    gated_test(
        name = "reverie-kvm-{}-test-gated".format(test.replace("_", "-")),
        env = {
            "MALLOC_CONF": "background_thread:false",
            "REVERIE_REQUIRE_KVM": "1",
        },
        test = "//hermetic_infra/reverie:reverie-kvm-{}-test".format(test.replace("_", "-")),
    )
    for test in _KVM_TESTS
]

rust_library(
    name = "reverie-loader",
    srcs = glob(["reverie-loader/src/**/*.rs"]),
    autocargo = {
        "cargo_toml_config": {
            "package": {
                "description": "Hermit's in-guest loader: validation of the fixed-address loader and runtime images, and the loader's initialization stages.",
                "publish": False,
            },
        },
        "cargo_toml_dir": "reverie-loader",
    },
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
)

rust_library(
    name = "reverie-inguest",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie-test-support/src/lifecycle.rs", "reverie-test-support/src/lifecycle_guest.c", "reverie/src/cargo_layout.rs"],
    autocargo = {
        "cargo_target_config": {
            "crate_type": [
                "cdylib",
                "rlib",
            ],
            # Cargo keeps running the lib tests; Buck runs them in
            # :reverie-inguest-unittest.
            "doctest": True,
            "test": True,
        },
        "cargo_toml_config": {
            "bin": [
                {
                    "name": "reverie-inguest-probe",
                    "path": "src/bin/preload_probe.rs",
                },
                {
                    "name": "reverie-inguest-pkey-buffers",
                    "path": "src/bin/pkey_buffers.rs",
                },
                {
                    "name": "reverie-inguest-native-syscall-result",
                    "path": "src/bin/native_syscall_result.rs",
                },
            ],
            "dependencies_override": {
                "dependencies": {
                    "bincode": {
                        "features": [
                            "serde",
                        ],
                        "optional": True,
                    },
                    "nix": {
                        "features": ["fs", "process", "signal"],
                        "optional": True,
                    },
                    "reverie": {
                        "optional": True,
                    },
                    "reverie-loader": {
                        "optional": True,
                    },
                    "reverie-memory": {
                        "optional": True,
                    },
                    "reverie-ptrace": {
                        "optional": True,
                    },
                    "reverie-rpc-transport": {
                        "optional": True,
                    },
                    "safeptrace": {
                        "features": ["memory", "notifier"],
                        "optional": True,
                    },
                    "serde": {
                        "features": [
                            "derive",
                        ],
                        "optional": True,
                    },
                    "tempfile": {
                        "optional": True,
                    },
                    "tokio": {
                        "features": ["macros", "net", "rt", "time"],
                        "optional": True,
                    },
                    "tracing": {
                        "optional": True,
                    },
                },
            },
            # Keep Cargo-only optional launcher dependencies out of the native
            # default-feature library's dependency graph.
            "extra_buck_dependencies": {
                "dependencies": [
                    ("nix", "fbsource//third-party/rust:nix"),
                    ("reverie-loader", ":reverie-loader"),
                    ("reverie-memory", ":reverie-memory"),
                    ("reverie-ptrace", ":reverie-ptrace"),
                    ("safeptrace", ":safeptrace"),
                    ("tempfile", "fbsource//third-party/rust:tempfile"),
                    ("tokio", "fbsource//third-party/rust:tokio"),
                    ("tracing", "fbsource//third-party/rust:tracing"),
                ],
                "dev-dependencies": [
                    "fbsource//third-party/rust:iced-x86",
                ],
            },
            "features": {
                "allocator-fixture": [],
                "coordinator-rpc": [
                    "dep:serde",
                    "dep:bincode",
                    "dep:reverie",
                    "dep:reverie-rpc-transport",
                ],
                "default": [
                    "preload-constructor",
                ],
                # Keep backend feature names declared; Cargo's exec-stop tests
                # require the upstream launcher dependency edges below.
                "exec-native-injection": [],
                "exec-private-init": [
                    "fixed-syscall-gates",
                ],
                "exec-private-successor": [],
                "exec-stop": [
                    "launcher",
                    "dep:reverie-loader",
                    "dep:safeptrace",
                    "dep:reverie-memory",
                    "dep:nix",
                ],
                "fixed-syscall-gates": [],
                "launcher": [
                    "coordinator-rpc",
                    "dep:tempfile",
                    "dep:tokio",
                    "dep:tracing",
                ],
                "loader-private-runtime": [
                    "exec-private-init",
                    "dep:reverie-loader",
                ],
                "native-exec-state": [],
                "native-exec-state-fixture": [],
                "preload-constructor": [],
                "rcb-clock": [
                    "dep:reverie",
                    "dep:reverie-ptrace",
                ],
                "rpc-io-fixture": [],
                "stage1a-probe": [],
            },
            "package": {
                "description": "Shared LD_PRELOAD + seccomp/SIGSYS instrumentation runtime for Reverie in-guest backends (e9patch, LiteInst, SaBRe)",
            },
            "test": [
                {
                    "name": "smoke",
                    "path": "tests/smoke.rs",
                },
                {
                    "name": "pkeys",
                    "path": "tests/pkeys.rs",
                },
            ],
        },
        "cargo_toml_dir": "reverie-inguest",
        "edge_features": [
            "coordinator-rpc",
            "rcb-clock",
        ],
    },
    features = [
        "coordinator-rpc",
        "rcb-clock",
    ],
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    # Built by :reverie-inguest-unittest below, with the system allocator.
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

# reverie-inguest as Cargo builds it for a downstream test build that unifies a
# dev-dependency on it (`exec-stop`, which implies `launcher` and
# `coordinator-rpc`) with reverie-liteinst's dependency (`coordinator-rpc`,
# `launcher`, `rcb-clock`) into one crate. Only that test build uses it
# (DOWNSTREAM_TEST_VISIBILITY), directly and through :reverie-liteinst-exec-stop
# below; the libraries above keep fbsource's feature sets. A binary must hold
# one reverie-inguest: two feature variants define its per-image entry symbols
# twice, which a static (opt) link refuses.
rust_library(
    name = "reverie-inguest-exec-stop",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie-test-support/src/lifecycle.rs", "reverie-test-support/src/lifecycle_guest.c", "reverie/src/cargo_layout.rs"],
    autocargo = {"ignore_rule": True},
    crate = "reverie_inguest",
    crate_root = "reverie-inguest/src/lib.rs",
    features = [
        "coordinator-rpc",
        "exec-stop",
        "launcher",
        "rcb-clock",
    ],
    named_deps = {"reverie": ":reverie"},
    # As :reverie-inguest-liteinst: its per-image symbols need a static link.
    preferred_linkage = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    visibility = DOWNSTREAM_TEST_VISIBILITY,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie-memory",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        ":safeptrace",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

# reverie-inguest as Cargo builds it for the production hermit binary with
# `exec-stop-launcher`: reverie-liteinst's dependency (`coordinator-rpc`,
# `launcher`, `rcb-clock`) unified with hermit's direct dependency
# (`exec-stop` and `loader-private-runtime`, the latter implying
# `exec-private-init` and `fixed-syscall-gates`) into one crate. Only the
# production hermit build uses it, directly and through
# :reverie-liteinst-exec-stop-private below; a binary must hold one
# reverie-inguest, as at :reverie-inguest-exec-stop. No test-only feature
# (producer, fixture, probe or observation) is enabled, and the musl-only
# `private-libc-exports` stays with the private image's own build.
rust_library(
    name = "reverie-inguest-exec-stop-private",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie-test-support/src/lifecycle.rs", "reverie-test-support/src/lifecycle_guest.c", "reverie/src/cargo_layout.rs"],
    autocargo = {"ignore_rule": True},
    crate = "reverie_inguest",
    crate_root = "reverie-inguest/src/lib.rs",
    features = [
        "coordinator-rpc",
        "exec-private-init",
        "exec-stop",
        "fixed-syscall-gates",
        "launcher",
        "loader-private-runtime",
        "rcb-clock",
    ],
    named_deps = {"reverie": ":reverie"},
    # As :reverie-inguest-liteinst: its per-image symbols need a static link.
    preferred_linkage = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    visibility = ["//hermetic_infra/hermit/hermit-cli:"],
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie-loader",
        ":reverie-memory",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        ":safeptrace",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

# reverie-inguest with the features reverie-liteinst's Cargo dependency
# declares: `launcher` (which implies `coordinator-rpc`) and `rcb-clock`.
rust_library(
    name = "reverie-inguest-liteinst",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie-test-support/src/lifecycle.rs", "reverie-test-support/src/lifecycle_guest.c", "reverie/src/cargo_layout.rs"],
    autocargo = {"ignore_rule": True},
    compatible_with = [
        "ovr_config//os:linux-arm64",
        "ovr_config//os:linux-x86_64",
    ],
    crate = "reverie_inguest",
    crate_root = "reverie-inguest/src/lib.rs",
    features = [
        "coordinator-rpc",
        "launcher",
        "rcb-clock",
    ],
    named_deps = {"reverie": ":reverie"},
    # The generic entry and installed-callback symbols are hidden per-image
    # contracts (guest/tool_region_constructor.rs), so a shared object of this
    # library cannot provide them; link it statically into each final image.
    preferred_linkage = "static",
    rustc_flags = select({
        "DEFAULT": [],
        LITEINST_RUNTIME_FLAGS_CONSTRAINT: LITEINST_RUNTIME_SELECT_RUSTC_FLAGS,
    })
    + HERMIT_X86_64_V2_RUSTC_FLAGS,
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

# :reverie-inguest-liteinst with Cargo's `fixed-syscall-gates` added, as an
# embedder that enables reverie-liteinst's feature of that name unifies it:
# the runtime's syscall gates and signal restorers sit on one page at a
# fixed address in every program image, and a seccomp filter the process
# inherited stays beneath the runtime's. A separate variant rather than a
# feature on the shared target, because Reverie's own preload links that
# one and its Cargo build doesn't ask for fixed gates. One final image must
# hold one reverie_inguest, so consumers pick exactly one variant.
rust_library(
    name = "reverie-inguest-liteinst-fixed-gates",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie-test-support/src/lifecycle.rs", "reverie-test-support/src/lifecycle_guest.c", "reverie/src/cargo_layout.rs"],
    autocargo = {"ignore_rule": True},
    compatible_with = [
        "ovr_config//os:linux-arm64",
        "ovr_config//os:linux-x86_64",
    ],
    crate = "reverie_inguest",
    crate_root = "reverie-inguest/src/lib.rs",
    features = [
        "coordinator-rpc",
        "fixed-syscall-gates",
        "launcher",
        "rcb-clock",
    ],
    named_deps = {"reverie": ":reverie"},
    # The generic entry and installed-callback symbols are hidden per-image
    # contracts (guest/tool_region_constructor.rs), so a shared object of this
    # library cannot provide them; link it statically into each final image.
    preferred_linkage = "static",
    rustc_flags = select({
        "DEFAULT": [],
        LITEINST_RUNTIME_FLAGS_CONSTRAINT: LITEINST_RUNTIME_SELECT_RUSTC_FLAGS,
    })
    + HERMIT_X86_64_V2_RUSTC_FLAGS,
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

# :reverie-inguest-liteinst with Cargo's `allocator-fixture` feature (D2
# prep): the diagnostic exports the allocator/stack fixture images carry
# (for example ConstructorStackRecord and its query). Only
# :reverie-liteinst-sitepatch-allocator-fixture links it; one final image
# must hold one reverie_inguest, so consumers pick exactly one variant.
# GATED OFF until D1c qualifies the Buck-built bytes and D2 wires the
# bundle producer: ci.skip_target() excludes this target from
# Citadel/target-determinator selection, and the contradictory
# linux+macos target_compatible_with makes even an explicit `buck2 build`
# report it incompatible/skipped. Remove both gates there.
rust_library(
    name = "reverie-inguest-liteinst-allocator-fixture",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie-test-support/src/lifecycle.rs", "reverie-test-support/src/lifecycle_guest.c", "reverie/src/cargo_layout.rs"],
    autocargo = {"ignore_rule": True},
    crate = "reverie_inguest",
    crate_root = "reverie-inguest/src/lib.rs",
    features = [
        "allocator-fixture",
        "coordinator-rpc",
        "launcher",
        "rcb-clock",
    ],
    # GATED OFF (see header): excluded from CI selection and incompatible
    # on every platform until D1c qualification and D2 bundle wiring.
    labels = [ci.skip_target()],
    named_deps = {"reverie": ":reverie"},
    # The generic entry and installed-callback symbols are hidden per-image
    # contracts (guest/tool_region_constructor.rs), so a shared object of this
    # library cannot provide them; link it statically into each final image.
    preferred_linkage = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
        "ovr_config//os:macos",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

# :reverie-inguest-liteinst-allocator-fixture with `fixed-syscall-gates`
# added, for the fixture preload of an embedder whose Cargo manifest enables
# that feature unconditionally: Cargo gives its fixture build fixed gates
# too, so Buck must be able to say the same thing. GATED OFF exactly as the
# variant above it is, with the same reason and the same way out.
rust_library(
    name = "reverie-inguest-liteinst-allocator-fixture-fixed-gates",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie-test-support/src/lifecycle.rs", "reverie-test-support/src/lifecycle_guest.c", "reverie/src/cargo_layout.rs"],
    autocargo = {"ignore_rule": True},
    crate = "reverie_inguest",
    crate_root = "reverie-inguest/src/lib.rs",
    features = [
        "allocator-fixture",
        "coordinator-rpc",
        "fixed-syscall-gates",
        "launcher",
        "rcb-clock",
    ],
    # GATED OFF (see header): excluded from CI selection and incompatible
    # on every platform until D1c qualification and D2 bundle wiring.
    labels = [ci.skip_target()],
    named_deps = {"reverie": ":reverie"},
    # The generic entry and installed-callback symbols are hidden per-image
    # contracts (guest/tool_region_constructor.rs), so a shared object of this
    # library cannot provide them; link it statically into each final image.
    preferred_linkage = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
        "ovr_config//os:macos",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

# The library's unit tests, with the system allocator as in the Cargo build.
# fbcode's default jemalloc starts a background thread that the SIGSYS filter
# under test kills (https://github.com/rrnewton/reverie/issues/867).
rust_unittest(
    name = "reverie-inguest-unittest",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie-test-support/src/lifecycle.rs", "reverie-test-support/src/lifecycle_guest.c", "reverie/src/cargo_layout.rs"],
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    crate = "reverie_inguest",
    crate_root = "reverie-inguest/src/lib.rs",
    features = [
        "coordinator-rpc",
        "rcb-clock",
    ],
    # A dev-mode shared link maps hundreds of libraries, more than the
    # tool-region tests' bounded /proc/self/maps buffer holds.
    link_style = "static",
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tokio",
        ":reverie-loader",
        ":reverie-ptrace",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

# The launcher unit tests (serve-until, drain, statistics capture and burst
# regressions) live behind the `launcher` feature, which the slim unittest
# above does not enable, so fbsource CI never ran them. This target builds
# the same crate with that feature so those tests run in CI.
rust_unittest(
    name = "reverie-inguest-unittest-launcher",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie-test-support/src/lifecycle.rs", "reverie-test-support/src/lifecycle_guest.c", "reverie/src/cargo_layout.rs"],
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    crate = "reverie_inguest",
    crate_root = "reverie-inguest/src/lib.rs",
    features = [
        "coordinator-rpc",
        "launcher",
        "rcb-clock",
    ],
    # A dev-mode shared link maps hundreds of libraries, more than the
    # tool-region tests' bounded /proc/self/maps buffer holds.
    link_style = "static",
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        "fbsource//third-party/rust:tracing-subscriber",
        ":reverie-loader",
        ":reverie-ptrace",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

# The slim unit tests with fixed syscall gates: the retained-configuration
# denial plant discriminates the gate-publication ordering only in this
# configuration, which neither unittest above enables.
rust_unittest(
    name = "reverie-inguest-unittest-fixed-gates",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie-inguest/native_exec/private-entry.S"]
    + ["reverie-test-support/src/lifecycle.rs", "reverie-test-support/src/lifecycle_guest.c", "reverie/src/cargo_layout.rs"],
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    crate = "reverie_inguest",
    crate_root = "reverie-inguest/src/lib.rs",
    features = [
        "coordinator-rpc",
        "fixed-syscall-gates",
        "rcb-clock",
    ],
    # A dev-mode shared link maps hundreds of libraries, more than the
    # tool-region tests' bounded /proc/self/maps buffer holds.
    link_style = "static",
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tokio",
        ":reverie-loader",
        ":reverie-ptrace",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

# The branch-count case on its own, through the PMU probe. It's #[ignore]d
# under fbcode_build in the unittest above, where a mixed Sandcastle host
# may have no exact counter; this target runs only that case, one test
# thread in a fresh process, wherever the probe measures one, and reports
# a counted skip where it doesn't. Cargo runs the case by default and
# names the same skip itself.
gated_test(
    name = "reverie-inguest-branch-count-test-gated",
    gates = {
        "trap::fixed_gates::tests::the_paused_restorer_retires_no_conditional_branch_after_the_resume": (
            "pmu",
            "asserts exact retired-branch counts over 20,000 marked returns through the fixed gate page's paused restorer; runs where the pmu probe measures an exact counter PRESENT",
        ),
    },
    only_cases = [
        "trap::fixed_gates::tests::the_paused_restorer_retires_no_conditional_branch_after_the_resume",
    ],
    pmu_probe = True,
    run_ignored_cases = [
        "trap::fixed_gates::tests::the_paused_restorer_retires_no_conditional_branch_after_the_resume",
    ],
    test = "//hermetic_infra/reverie:reverie-inguest-unittest-fixed-gates",
)

# The exec-stop unit tests. The supervisor and birth bridge live behind
# `exec-stop`, which no unittest above enables, and the integration tests
# compile the library without cfg(test), so fbsource CI never ran these
# cases. The features match the production exec-stop library, because
# the birth bridge also needs loader-private-runtime. They spawn and
# trace real children, so the gated runner owns them.
rust_unittest(
    name = "reverie-inguest-unittest-exec-stop",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie-inguest/native_exec/private-entry.S"]
    + ["reverie-test-support/src/lifecycle.rs", "reverie-test-support/src/lifecycle_guest.c", "reverie/src/cargo_layout.rs"],
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    crate = "reverie_inguest",
    crate_root = "reverie-inguest/src/lib.rs",
    features = [
        "coordinator-rpc",
        "exec-private-init",
        "exec-stop",
        "fixed-syscall-gates",
        "launcher",
        "loader-private-runtime",
        "rcb-clock",
    ],
    labels = run_gated_only(),
    # A dev-mode shared link maps hundreds of libraries, more than the
    # tool-region tests' bounded /proc/self/maps buffer holds.
    link_style = "static",
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        "fbsource//third-party/rust:tracing-subscriber",
        ":reverie-loader",
        ":reverie-memory",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        ":safeptrace",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

gated_test(
    name = "reverie-inguest-unittest-exec-stop-gated",
    env = {"GATED_TEST_CASE_TMPDIR": "1"},
    labels = ["buck2_run_from_project_root"],
    test = "//hermetic_infra/reverie:reverie-inguest-unittest-exec-stop",
)

# reverie-inguest with the features its Cargo integration tests are built with:
# the default `preload-constructor` and the package's stable features
# (scripts/stable-features.sh), except `allocator-fixture`, whose variants stay
# gated off (above). Only the integration tests, their helper binaries and the
# preload below link it; each image holds this one reverie_inguest.
_INGUEST_TEST_FEATURES = [
    "coordinator-rpc",
    "exec-native-injection",
    "exec-private-init",
    "exec-private-successor",
    "exec-stop",
    "exec-stop-producer",
    "fixed-syscall-gates",
    "launcher",
    "loader-private-runtime",
    "native-entry-observer",
    "native-exec-state",
    "native-exec-state-fixture",
    "preload-constructor",
    "rcb-clock",
    "rpc-io-fixture",
    "stage1a-probe",
    "test-thread-admission",
]

# The other sources that reverie-inguest's native-exec and exec-stop features
# embed with include_bytes!.
_INGUEST_EMBEDDED_SRCS = glob([
    "reverie-inguest/native_exec/**",
    "reverie-liteinst/src/**/*.rs",
    "reverie-process/src/**/*.rs",
    "reverie-rpc-transport/src/**/*.rs",
    "reverie/src/**/*.rs",
])

rust_library(
    name = "reverie-inguest-test-features",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie/src/cargo_layout.rs"]
    + _INGUEST_EMBEDDED_SRCS,
    autocargo = {"ignore_rule": True},
    crate = "reverie_inguest",
    crate_root = "reverie-inguest/src/lib.rs",
    features = _INGUEST_TEST_FEATURES,
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    # Its per-image symbols need a static link, as :reverie-inguest-liteinst's
    # do: every consumer below links statically, and smoke.rs preloads its
    # [cdylib].
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:serde_json",
        "fbsource//third-party/rust:sha2",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie-loader",
        ":reverie-memory",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        ":safeptrace",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

# reverie-inguest's Cargo [[bin]]s, which its integration tests run. As in the
# Cargo build, they use the system allocator: fbcode's default jemalloc starts a
# background thread that the SIGSYS filters under test kill.
[
    rust_binary(
        name = name,
        srcs = ["reverie-inguest/src/bin/{}".format(src)] + glob(["reverie-inguest/src/bin/{}/**".format(src.removesuffix(".rs"))]),
        allocator = "malloc",
        autocargo = {"ignore_rule": True},
        crate_root = "reverie-inguest/src/bin/{}".format(src),
        link_style = "static",
        rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
        target_compatible_with = [
            "ovr_config//cpu:x86_64",
            "ovr_config//os:linux",
        ],
        unittests = False,
        deps = ["fbsource//third-party/rust:libc"] + ([":reverie-inguest-test-features"] if inguest else []),  # @manual name:reverie_inguest
    )
    for name, src, inguest in [
        ("reverie-inguest-native-syscall-result", "native_syscall_result.rs", True),
        ("reverie-inguest-pkey-buffers", "pkey_buffers.rs", True),
        ("reverie-inguest-probe", "preload_probe.rs", False),
    ]
]

rust_binary(
    name = "reverie-loader-stage1a-probe",
    srcs = glob(["reverie-inguest/src/bin/stage1a_probe/**/*.rs"]) + ["reverie-inguest/tests/fixtures/probe_protocol.rs"],
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    crate_root = "reverie-inguest/src/bin/stage1a_probe/main.rs",
    features = _INGUEST_TEST_FEATURES,
    link_style = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:hex",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:serde_json",
        "fbsource//third-party/rust:sha2",
        ":reverie-inguest-test-features",  # @manual name:reverie_inguest
        ":reverie-loader",
        ":reverie-memory",
        ":safeptrace",
    ],
)

# smoke.rs preloads the libreverie_inguest.so that Cargo builds beside the
# reverie-inguest-probe binary.
buck_filegroup(
    name = "inguest-preload-probe",
    srcs = {
        "libreverie_inguest.so": ":reverie-inguest-test-features[cdylib]",
        "reverie-inguest-probe": ":reverie-inguest-probe",
    },
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
)

# The files reverie-inguest's integration tests read through
# CARGO_MANIFEST_DIR, laid out as in the source tree; exec_stop.rs also reads
# reverie-loader's fixtures beside it.
buck_filegroup(
    name = "inguest-test-fixtures",
    srcs = glob([
        "reverie-inguest/native_exec/**",
        "reverie-inguest/tests/fixtures/**",
        "reverie-loader/tests/fixtures/**",
    ]),
)

_INGUEST_BIN_EXE = {
    "CARGO_BIN_EXE_reverie-inguest-native-syscall-result": "$(location :reverie-inguest-native-syscall-result)",
    "CARGO_BIN_EXE_reverie-inguest-pkey-buffers": "$(location :reverie-inguest-pkey-buffers)",
    "CARGO_BIN_EXE_reverie-inguest-probe": "$(location :inguest-preload-probe)/reverie-inguest-probe",
    "CARGO_BIN_EXE_reverie-loader-stage1a-probe": "$(location :reverie-loader-stage1a-probe)",
}

# reverie-inguest's Cargo integration tests (tests/*.rs), one target each,
# built with the package's test features, with the system allocator and a
# static link as :reverie-inguest-unittest. Most launch guests under seccomp
# filters and SIGSYS handlers, so they run through gated tests
# (fb-only/gated_tests); these only compute (on x86_64,
# aarch64_trap_probe.rs builds only its parser tests and
# ordinary_musl_private_runtime.rs, a musl-only file, builds no test).
_INGUEST_PURE_TESTS = [
    "aarch64_trap_probe",
    "mapped_scalar_host",
    "ordinary_musl_private_runtime",
]

# These link fixture images at test time with `$RUSTC` (else rustc from PATH):
# downstream_source_exports() defines their gated tests, with a rustc.
_INGUEST_RUSTC_TESTS = [
    "counter_inguest",
    "exec_stop",
]

_INGUEST_TESTS = [f.removeprefix("reverie-inguest/tests/").removesuffix(".rs") for f in glob(["reverie-inguest/tests/*.rs"])]

[
    rust_unittest(
        name = "reverie-inguest-{}-test".format(test.replace("_", "-")),
        srcs = [
            "reverie-inguest/tests/{}.rs".format(test),
            "reverie-rpc-transport/tests/fixtures/owned_lifecycle.rs",
        ]
        + glob([
            "reverie-inguest/src/**",
            "reverie-inguest/tests/fixtures/**",
        ]),
        allocator = "malloc",
        autocargo = {"ignore_rule": True},
        crate = test,
        crate_root = "reverie-inguest/tests/{}.rs".format(test),
        features = _INGUEST_TEST_FEATURES,
        labels = [] if test in _INGUEST_PURE_TESTS else run_gated_only(),
        link_style = "static",
        resources = [
            ":inguest-preload-probe",
            ":inguest-test-fixtures",
            ":reverie-inguest-native-syscall-result",
            ":reverie-inguest-pkey-buffers",
            ":reverie-loader-stage1a-probe",
        ],
        # Compile-time env! paths, kept project-relative as in
        # :reverie-ptrace-unittest. CARGO_TARGET_TMPDIR stays unset: the tests
        # then take their scratch space from TMPDIR at run time.
        rustc_flags = [
            "--env-set=CARGO_MANIFEST_DIR=$(location :inguest-test-fixtures)/reverie-inguest",
        ]
        + ["--env-set={}={}".format(k, v) for k, v in _INGUEST_BIN_EXE.items()]
        + HERMIT_X86_64_V2_RUSTC_FLAGS,
        target_compatible_with = [
            "ovr_config//cpu:x86_64",
            "ovr_config//os:linux",
        ],
        deps = [
            "fbsource//third-party/rust:iced-x86",
            "fbsource//third-party/rust:libc",
            "fbsource//third-party/rust:nix",
            "fbsource//third-party/rust:object",
            "fbsource//third-party/rust:serde_json",
            "fbsource//third-party/rust:syscalls",
            ":reverie",
            ":reverie-inguest-test-features",  # @manual name:reverie_inguest
            ":reverie-loader",
        ],
    )
    for test in _INGUEST_TESTS
]

[
    gated_test(
        name = "reverie-inguest-{}-test-gated".format(test.replace("_", "-")),
        # The fixture-compiling tests require a caller-set TMPDIR, which
        # scripts/run-percrate-tests.sh creates per run and the test runner
        # does not set. The gated runner gives each case one inside the case's
        # own scratch directory, and removes it with the case.
        env = {"GATED_TEST_CASE_TMPDIR": "1"},
        labels = ["buck2_run_from_project_root"],
        test = "//hermetic_infra/reverie:reverie-inguest-{}-test".format(test.replace("_", "-")),
    )
    for test in _INGUEST_TESTS
    if test not in _INGUEST_PURE_TESTS + _INGUEST_RUSTC_TESTS
]

rpc_transport_library(
    name = "reverie-rpc-transport",
    srcs = glob(["reverie-rpc-transport/src/**/*.rs"]),
    autocargo = {
        "cargo_target_config": {"edition": "2021"},
        "cargo_toml_config": {
            "bin": [
                {
                    "name": "mapped_rpc_fork_fixture",
                    "path": "tests/fixtures/mapped_rpc_fork_fixture.rs",
                },
                {
                    "name": "guest_log_lifecycle_fixture",
                    "path": "tests/fixtures/guest_log_lifecycle_fixture.rs",
                },
            ],
            "dependencies_override": {
                "dependencies": {
                    "bincode": {
                        "features": [
                            "serde",
                        ],
                    },
                    "serde": {
                        "features": [
                            "derive",
                        ],
                    },
                    "tokio": {
                        "features": [
                            "io-util",
                            "net",
                            "rt",
                            "sync",
                            "macros",
                        ],
                    },
                },
                "dev-dependencies": {
                    "tokio": {
                        "features": [
                            "full",
                            "test-util",
                        ],
                    },
                },
            },
            "features": {
                "test-guest-log": [],
            },
            "package": {
                "description": "Cross-process transport for the Reverie GlobalTool RPC (Unix-domain sockets + bincode). Shared by non-ptrace backends (DBT, KVM, ...) that must run GlobalState in a separate coordinator process.",
                "edition": "2021",
            },
        },
        "cargo_toml_dir": "reverie-rpc-transport",
        "edge_features": [],
    },
    # Cargo sets this; the guest_log split tests read it with env!.
    compile_env = {"CARGO_CRATE_NAME": "reverie_rpc_transport"},
    features = [],
    named_deps = {"reverie": ":reverie"},
    rustc_flags = select({
        "DEFAULT": [],
        LITEINST_RUNTIME_FLAGS_CONSTRAINT: LITEINST_RUNTIME_SELECT_RUSTC_FLAGS,
    })
    + HERMIT_X86_64_V2_RUSTC_FLAGS,
    test_deps = [
        "fbsource//third-party/rust:tokio",
    ],
    deps = [
        "fbsource//third-party/rust:async-trait",
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:sha2",
        "fbsource//third-party/rust:thiserror",
        "fbsource//third-party/rust:tokio",
    ],
)

# reverie-rpc-transport's Cargo [[bin]]s, which its integration tests spawn
# through CARGO_BIN_EXE_<name>. They use the system allocator, as their Cargo
# builds do: they assert that they are single-threaded before they fork, and
# fbcode's default jemalloc starts a background thread.
rust_binary(
    name = "reverie-rpc-transport-mapped-rpc-fork-fixture",
    srcs = ["reverie-rpc-transport/tests/fixtures/mapped_rpc_fork_fixture.rs"],
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    crate_root = "reverie-rpc-transport/tests/fixtures/mapped_rpc_fork_fixture.rs",
    # Its #[global_allocator] tracks an allocation the library makes
    # (mapped_rpc_fork_fixture.rs:378); in a dev-mode shared link that
    # allocation does not reach it.
    link_style = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:async-trait",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tokio",
        ":reverie",
        ":reverie-rpc-transport",
    ],
)

rust_binary(
    name = "reverie-rpc-transport-guest-log-lifecycle-fixture",
    srcs = [
        "reverie-rpc-transport/tests/fixtures/guest_log_lifecycle_fixture.rs",
        "reverie-rpc-transport/tests/fixtures/owned_lifecycle.rs",
    ],
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    crate_root = "reverie-rpc-transport/tests/fixtures/guest_log_lifecycle_fixture.rs",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:async-trait",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tokio",
        ":reverie",
        ":reverie-rpc-transport",
    ],
)

# reverie-rpc-transport/tests laid out as under CARGO_MANIFEST_DIR.
buck_filegroup(
    name = "rpc-transport-test-fixtures",
    srcs = {src.removeprefix("reverie-rpc-transport/"): src for src in glob(["reverie-rpc-transport/tests/**"])},
)

# reverie-rpc-transport's Cargo integration tests (tests/*.rs), one target each,
# with the dependencies they use from the crate's dependencies and
# dev-dependencies. None uses the API of the `test-guest-log` feature, so they
# link the library above. As in Cargo, each test sees every [[bin]] as
# CARGO_BIN_EXE_<name> and a CARGO_MANIFEST_DIR, whose ../target mapped_rpc
# writes its children's output to. The tests that spawn fixture processes
# (namespaces, io_uring, pidfds, /proc of their children) run through gated
# tests (fb-only/gated_tests).
_RPC_TRANSPORT_TESTS = [f.removeprefix("reverie-rpc-transport/tests/").removesuffix(".rs") for f in glob(["reverie-rpc-transport/tests/*.rs"])]

_RPC_TRANSPORT_GATED_TESTS = [
    "guest_log_lifecycle",
    "inherited_client",
    "mapped_rpc",
    "split_capture_lifecycle",
]

_RPC_TRANSPORT_TEST_ENV = {
    "CARGO_BIN_EXE_guest_log_lifecycle_fixture": "$(location :reverie-rpc-transport-guest-log-lifecycle-fixture)",
    "CARGO_BIN_EXE_mapped_rpc_fork_fixture": "$(location :reverie-rpc-transport-mapped-rpc-fork-fixture)",
    "CARGO_MANIFEST_DIR": "$(location :rpc-transport-test-fixtures)",
}

[
    rust_unittest(
        name = "reverie-rpc-transport-{}-test".format(test.replace("_", "-")),
        srcs = ["reverie-rpc-transport/tests/{}.rs".format(test)] + glob(["reverie-rpc-transport/tests/*/**/*.rs"]),
        autocargo = {"ignore_rule": True},
        crate = test,
        crate_root = "reverie-rpc-transport/tests/{}.rs".format(test),
        labels = run_gated_only() if test in _RPC_TRANSPORT_GATED_TESTS else [],
        resources = [
            ":reverie-rpc-transport-guest-log-lifecycle-fixture",
            ":reverie-rpc-transport-mapped-rpc-fork-fixture",
            ":rpc-transport-test-fixtures",
        ],
        run_env = _RPC_TRANSPORT_TEST_ENV,
        # Keep the env! paths project-relative across remote compilation.
        rustc_flags = ["--env-set={}={}".format(k, v) for k, v in _RPC_TRANSPORT_TEST_ENV.items()] + HERMIT_X86_64_V2_RUSTC_FLAGS,
        target_compatible_with = [
            "ovr_config//cpu:x86_64",
            "ovr_config//os:linux",
        ],
        deps = [
            "fbsource//third-party/rust:async-trait",
            "fbsource//third-party/rust:libc",
            "fbsource//third-party/rust:serde",
            "fbsource//third-party/rust:sha2",
            "fbsource//third-party/rust:tokio",
            ":reverie",
            ":reverie-rpc-transport",
        ],
    )
    for test in _RPC_TRANSPORT_TESTS
]

[
    gated_test(
        name = "reverie-rpc-transport-{}-test-gated".format(test.replace("_", "-")),
        env = _RPC_TRANSPORT_TEST_ENV,
        labels = ["buck2_run_from_project_root"],
        test = "//hermetic_infra/reverie:reverie-rpc-transport-{}-test".format(test.replace("_", "-")),
    )
    for test in _RPC_TRANSPORT_GATED_TESTS
]

rust_library(
    name = "reverie-liteinst",
    srcs = glob(["reverie-liteinst/src/**/*.rs"]),
    autocargo = {
        "cargo_toml_config": {
            # The Buck dependency, :reverie-inguest-liteinst, is autocargo's
            # ignore_rule feature variant of reverie-inguest; the Cargo build
            # (fb-only/ci.sh) names the package with the same features.
            "dependencies_override": {
                "dependencies": {
                    "reverie-inguest": {
                        "default-features": False,
                        "features": [
                            "coordinator-rpc",
                            "launcher",
                            "rcb-clock",
                        ],
                    },
                },
            },
            "extra_buck_dependencies": {
                "dependencies": [
                    ("reverie-inguest", "//hermetic_infra/reverie:reverie-inguest"),
                ],
            },
            # Cargo's default `liteinst` feature adds the liteinst crate
            # (liteinst/) for site patching; this target builds the crate
            # without it.
            "features": {
                "default": ["preload-constructor"],
                "liteinst": [],
                "preload-constructor": [],
            },
            "package": {
                "description": "Experimental in-process syscall instrumentation for Reverie",
                "documentation": "https://docs.rs/reverie-liteinst",
            },
        },
        "cargo_toml_dir": "reverie-liteinst",
    },
    compatible_with = [
        "ovr_config//os:linux-arm64",
        "ovr_config//os:linux-x86_64",
    ],
    # selected_backing() reads the hidden descriptor a final image defines
    # with a declare_* macro; a shared link of this library alone cannot
    # resolve that per-image symbol, so link it statically into consumers.
    preferred_linkage = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    # Built by :reverie-liteinst-unittest below, with the system allocator.
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie",
        ":reverie-inguest-liteinst",  # @manual name:reverie_inguest
        ":reverie-rpc-transport",
        "//hermetic_infra/reverie/liteinst:liteinst-aarch64",
        "//hermetic_infra/reverie/liteinst:liteinst-aarch64-patch",
    ],
)

# The workspace's Cargo manifests at their workspace paths, for the unit tests
# below: no_manifest_enables_the_aarch64_test_selector reads them from the
# parent of the run-time CARGO_MANIFEST_DIR. experimental/ is its own package,
# so its manifests come from there.
buck_filegroup(
    name = "liteinst-workspace-manifests",
    srcs = {
        "experimental": "//hermetic_infra/reverie/experimental:cargo-manifests",
        "liteinst": "//hermetic_infra/reverie/liteinst:cargo-manifests",
        "reverie-signal": "//hermetic_infra/reverie/reverie-signal:cargo-manifests",
    }
    | {src: src for src in glob(["**/Cargo.toml"])},
)

# The library's unit tests, linked as in the Cargo build. Under the trusted-gate
# seccomp filter, lazy_promote's test lets only gate syscalls run, and two of
# fbcode's defaults make others: jemalloc's background threads (a futex wake),
# and a dev-mode shared link, whose /proc/self/maps outgrows the malloc arena
# while it is read (an mmap).
rust_unittest(
    name = "reverie-liteinst-unittest",
    srcs = glob(["reverie-liteinst/src/**/*.rs"]),
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    crate = "reverie_liteinst",
    crate_root = "reverie-liteinst/src/lib.rs",
    link_style = "static",
    resources = [":liteinst-workspace-manifests"],
    run_env = {
        # reverie-liteinst/ in the staged manifests; fbcode test runners
        # rewrite the run-time value to the staged resources path.
        "CARGO_MANIFEST_DIR": "$(location :liteinst-workspace-manifests)/reverie-liteinst",
    },
    rustc_flags = reverie_asan_feature + HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        "fbsource//third-party/rust:tracing-subscriber",
        ":reverie",
        ":reverie-inguest-liteinst",  # @manual name:reverie_inguest
        ":reverie-rpc-transport",
        "//hermetic_infra/reverie/liteinst:liteinst-aarch64",
        "//hermetic_infra/reverie/liteinst:liteinst-aarch64-patch",
    ],
)

# reverie-inguest and reverie-liteinst with the features Cargo builds
# reverie-liteinst's integration tests with: the package's default `liteinst`
# and its stable features (scripts/stable-features.sh), forwarded to
# reverie-inguest with the dev-dependency's `native-exec-state-fixture`.
# `allocator-fixture` stays off, as its variants above do. Only the
# integration tests and their guest binaries below link these; each image holds
# this one reverie_inguest and reverie_liteinst.
_LITEINST_TEST_FEATURES = [
    "exec-native-injection",
    "exec-private-init",
    "exec-private-successor",
    "fixed-syscall-gates",
    "liteinst",
    "loader-private-runtime",
    "native-exec-state",
    "preload-constructor",
    "rpc-io-fixture",
]

rust_library(
    name = "reverie-inguest-liteinst-test-features",
    srcs = glob(["reverie-inguest/src/**/*.rs"])
    + ["reverie-inguest/src/guest/tool_region_keyed_oracle_probe.S"]
    + ["reverie/src/cargo_layout.rs"]
    + _INGUEST_EMBEDDED_SRCS,
    autocargo = {"ignore_rule": True},
    crate = "reverie_inguest",
    crate_root = "reverie-inguest/src/lib.rs",
    features = [
        "coordinator-rpc",
        "exec-native-injection",
        "exec-private-init",
        "exec-private-successor",
        "fixed-syscall-gates",
        "launcher",
        "loader-private-runtime",
        "native-exec-state",
        "native-exec-state-fixture",
        "rcb-clock",
        "rpc-io-fixture",
    ],
    named_deps = {"reverie": ":reverie"},
    # Linked statically into each final image, as :reverie-inguest-liteinst
    # is: its generic entry and installed-callback symbols are hidden
    # per-image contracts that a shared object cannot provide.
    preferred_linkage = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:sha2",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie-loader",
        ":reverie-rpc-transport",
        ":reverie-syscalls",
        "//hermetic_infra/reverie/reverie-signal:reverie-signal-bare",  # @manual name:reverie_signal
    ],
)

rust_library(
    name = "reverie-liteinst-test-features",
    srcs = glob(["reverie-liteinst/src/**/*.rs"]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_liteinst",
    crate_root = "reverie-liteinst/src/lib.rs",
    features = _LITEINST_TEST_FEATURES,
    # Linked statically into each consumer, as :reverie-liteinst is:
    # selected_backing() reads a hidden descriptor that the final image
    # defines, which a shared link of this library alone cannot resolve.
    preferred_linkage = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie",
        ":reverie-inguest-liteinst-test-features",  # @manual name:reverie_inguest
        ":reverie-rpc-transport",
        "//hermetic_infra/reverie/liteinst:liteinst",
    ],
)

# reverie-liteinst's Cargo [[bin]]s that its integration tests run, with the
# system allocator as in the Cargo build: fbcode's default jemalloc starts a
# background thread that the SIGSYS filters under test kill.
_LITEINST_TEST_BINARIES = [
    "exec_guest",
    "fork_guest",
    "grouped_admission_spike",
    "lifecycle_guest",
    "rpc_tool_guest",
    "spoof_guest",
    "strace",
    "trap_count_guest",
]

[
    rust_binary(
        name = "reverie-liteinst-{}".format(src.replace("_", "-")),
        srcs = ["reverie-liteinst/src/bin/{}.rs".format(src)]
        + glob([
            "reverie-liteinst/src/bin/{}/**".format(src),
            "reverie-liteinst/src/bin/real_bodies/*.rs",
        ]),
        allocator = "malloc",
        autocargo = {"ignore_rule": True},
        crate_root = "reverie-liteinst/src/bin/{}.rs".format(src),
        features = _LITEINST_TEST_FEATURES,
        # The lifecycle guest also links in opt in CI. The package builds
        # dev-nosan only, whose codegen partitioning kept the guest's clock
        # assembly and the Rust code naming it in one unit, so local
        # assembly symbols linked there and failed only in the nightly
        # opt sweep. fbcode//mode/opt is opt with no sanitizer, and the
        # PACKAGE pins clang 21, which is the sweep shape exactly.
        labels = ci.labels(ci.linux(ci.mode("fbcode//mode/opt"))) if src == "lifecycle_guest" else [],
        link_style = "static",
        # Export no symbols, as Cargo's executable link: fbcode's default
        # --export-dynamic keeps the library's C entry points live, and they read
        # the allocator backing descriptor that the guests declaring no backing
        # lack (an undefined hidden reverie_liteinst_allocator_backing_v1).
        linker_flags = ["-Wl,--no-export-dynamic"],
        rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
        target_compatible_with = [
            "ovr_config//cpu:x86_64",
            "ovr_config//os:linux",
        ],
        unittests = False,
        deps = [
            "fbsource//third-party/rust:libc",
            "fbsource//third-party/rust:serde",
            "fbsource//third-party/rust:syscalls",
            "fbsource//third-party/rust:tokio",
            ":reverie",
            ":reverie-inguest-liteinst-test-features",  # @manual name:reverie_inguest
            ":reverie-liteinst-test-features",  # @manual name:reverie_liteinst
            ":reverie-rpc-transport",
        ],
    )
    for src in _LITEINST_TEST_BINARIES
]

# The Reverie files reverie-liteinst's integration tests read, laid out as in
# the source tree: their fixtures, and the sources and manifests
# tests/support/liteinst_runtime.rs path-includes reverie-liteinst-artifact to
# pin, which its unit tests embed or read through CARGO_MANIFEST_DIR's parent.
_LITEINST_TEST_TREE = glob([
    "**/Cargo.toml",
    "reverie-inguest/src/**",
    "reverie-liteinst-artifact/src/**",
    "reverie-liteinst-artifact/tests/fixtures/**",
    "reverie-liteinst-preload/src/**",
    "reverie-liteinst/src/**",
    "reverie-liteinst/tests/fixtures/**",
    "reverie-loader/src/**",
    "reverie-rpc-transport/src/**",
    "reverie-syscalls/src/**",
    "reverie/src/**",
]) + [
    "Cargo.toml",
    "scripts/m1_contract.rs",
]

# With every workspace member's manifest (experimental/ and reverie-signal/
# are their own packages), as
# the artifact tests that read the workspace through the run-time
# CARGO_MANIFEST_DIR expect.
buck_filegroup(
    name = "liteinst-test-tree",
    srcs = {
        "experimental": "//hermetic_infra/reverie/experimental:cargo-manifests",
        "liteinst": "//hermetic_infra/reverie/liteinst:cargo-manifests",
        "reverie-signal": "//hermetic_infra/reverie/reverie-signal:cargo-manifests",
    }
    | {src: src for src in _LITEINST_TEST_TREE},
)

_LITEINST_BIN_EXE = {
    "CARGO_BIN_EXE_reverie-liteinst-{}".format(src.replace("_", "-")): "$(location :reverie-liteinst-{})".format(src.replace("_", "-"))
    for src in _LITEINST_TEST_BINARIES
}

# reverie-liteinst's Cargo integration tests (tests/*.rs), one target each,
# built with the package's test features, with the system allocator and a
# static link as :reverie-liteinst-unittest. Most launch guests under seccomp
# filters and SIGSYS handlers, so they run through gated tests
# (fb-only/gated_tests); the pure ones patch only their own code. Left out: the
# `allocator-fixture` tests (Cargo required-features), which need the
# allocator-fixture variants that stay gated off above.
_LITEINST_PURE_TESTS = [
    "concurrent_patching",
    "nop_window",
]

_LITEINST_ALLOCATOR_FIXTURE_TESTS = [
    "allocator_contract",
    "fixed_arena",
    "generic_bootstrap",
    "mapping_integrity",
    "region_stacks",
    "standalone_constructor",
    "tool_tls",
]

_LITEINST_TESTS = [
    f.removeprefix("reverie-liteinst/tests/").removesuffix(".rs")
    for f in glob(
        ["reverie-liteinst/tests/*.rs"],
        exclude = ["reverie-liteinst/tests/{}.rs".format(test) for test in _LITEINST_ALLOCATOR_FIXTURE_TESTS]
        + [
            # Each has one aarch64-only case (#[cfg(target_arch = "aarch64")]):
            # neither defines a case on x86_64, where these targets build and run.
            "reverie-liteinst/tests/aarch64_trap_install.rs",
            "reverie-liteinst/tests/aarch64_trap_serve.rs",
        ],
    )
]

[
    rust_unittest(
        name = "reverie-liteinst-{}-test".format(test.replace("_", "-")),
        srcs = ["reverie-liteinst/tests/{}.rs".format(test)]
        + _LITEINST_TEST_TREE
        + glob([
            "reverie-liteinst/tests/lifecycle/**/*.rs",
            "reverie-liteinst/tests/support/**/*.rs",
        ]),
        allocator = "malloc",
        autocargo = {"ignore_rule": True},
        crate = test,
        crate_root = "reverie-liteinst/tests/{}.rs".format(test),
        features = _LITEINST_TEST_FEATURES,
        labels = [] if test in _LITEINST_PURE_TESTS else run_gated_only(),
        link_style = "static",
        # As the guest binaries above.
        linker_flags = ["-Wl,--no-export-dynamic"],
        resources = [":liteinst-test-tree"]
        + [":reverie-liteinst-{}".format(src.replace("_", "-")) for src in _LITEINST_TEST_BINARIES]
        # The libcrypto rpc_tool's dlopen case measures, declared where
        # fb-only/defs.bzl names one; empty where the test searches the
        # system paths instead.
        + (RPC_TOOL_LIBCRYPTO_RESOURCES if test == "rpc_tool" else []),
        run_env = {
            # As Cargo sets it when it runs a test; the artifact tests read the
            # workspace through it at run time.
            "CARGO_MANIFEST_DIR": "$(location :liteinst-test-tree)/reverie-liteinst",
            # The runtime the tests preload into compatibility guests. Cargo CI
            # names its allocator-fixture build, whose variant stays gated off.
            "REVERIE_LITEINST_PRELOAD": "$(location :reverie-liteinst-preload[cdylib])",
        }
        | (RPC_TOOL_LIBCRYPTO_ENV if test == "rpc_tool" else {}),
        # Compile-time env! paths, kept project-relative as in
        # :reverie-ptrace-unittest.
        rustc_flags = [
            # Cargo sets this to its own path.
            "--env-set=CARGO=cargo",
            "--env-set=CARGO_MANIFEST_DIR=$(location :liteinst-test-tree)/reverie-liteinst",
        ]
        + ["--env-set={}={}".format(k, v) for k, v in _LITEINST_BIN_EXE.items()]
        + HERMIT_X86_64_V2_RUSTC_FLAGS,
        target_compatible_with = [
            "ovr_config//cpu:x86_64",
            "ovr_config//os:linux",
        ],
        deps = [
            "fbsource//third-party/rust:goblin",
            "fbsource//third-party/rust:hex",
            "fbsource//third-party/rust:libc",
            "fbsource//third-party/rust:serde",
            "fbsource//third-party/rust:serde_json",
            "fbsource//third-party/rust:sha2",
            "fbsource//third-party/rust:syscalls",
            "fbsource//third-party/rust:tempfile",
            "fbsource//third-party/rust:tokio",
            ":reverie",
            ":reverie-inguest-liteinst-test-features",  # @manual name:reverie_inguest
            ":reverie-liteinst-test-features",  # @manual name:reverie_liteinst
            ":reverie-rpc-transport",
            "//hermetic_infra/reverie/liteinst:liteinst",
        ],
    )
    for test in _LITEINST_TESTS
]

[
    gated_test(
        name = "reverie-liteinst-{}-test-gated".format(test.replace("_", "-")),
        env = {
            "CARGO_MANIFEST_DIR": "$(location :liteinst-test-tree)/reverie-liteinst",
            "REVERIE_LITEINST_PRELOAD": "$(location :reverie-liteinst-preload[cdylib])",
        }
        | (RPC_TOOL_LIBCRYPTO_ENV if test == "rpc_tool" else {}),
        labels = ["buck2_run_from_project_root"],
        test = "//hermetic_infra/reverie:reverie-liteinst-{}-test".format(test.replace("_", "-")),
    )
    for test in _LITEINST_TESTS
    if test not in _LITEINST_PURE_TESTS
]

# reverie-liteinst built against :reverie-inguest-exec-stop, for the same
# downstream test build only, so each of its test binaries holds the single
# reverie-inguest that its Cargo build holds.
rust_library(
    name = "reverie-liteinst-exec-stop",
    srcs = glob(["reverie-liteinst/src/**/*.rs"]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_liteinst",
    crate_root = "reverie-liteinst/src/lib.rs",
    # As :reverie-liteinst: selected_backing() needs the final image's link.
    preferred_linkage = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    visibility = DOWNSTREAM_TEST_VISIBILITY,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie",
        ":reverie-inguest-exec-stop",  # @manual name:reverie_inguest
        ":reverie-rpc-transport",
    ],
)

# reverie-liteinst built against :reverie-inguest-exec-stop-private, for
# the production hermit build only, so that binary holds the single
# reverie-inguest that its Cargo build with `exec-stop-launcher` holds.
# As :reverie-liteinst, the crate itself stays trap-only: hermit's
# `liteinst` feature forwards no reverie-liteinst feature.
rust_library(
    name = "reverie-liteinst-exec-stop-private",
    srcs = glob(["reverie-liteinst/src/**/*.rs"]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_liteinst",
    crate_root = "reverie-liteinst/src/lib.rs",
    # As :reverie-liteinst: selected_backing() needs the final image's link.
    preferred_linkage = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    visibility = ["//hermetic_infra/hermit/hermit-cli:"],
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie",
        ":reverie-inguest-exec-stop-private",  # @manual name:reverie_inguest
        ":reverie-rpc-transport",
    ],
)

# reverie-liteinst with Cargo's default `liteinst` feature: site patching
# over the liteinst trampoline builder (liteinst/) and iced-x86. :reverie-liteinst
# above builds the same crate without it (trap-only); the in-guest preloads
# (:reverie-liteinst-preload, Hermit's detcore-liteinst) link this variant, as
# their Cargo builds do. One final image must hold one reverie_liteinst:
# consumers pick exactly one of the variants.
rust_library(
    name = "reverie-liteinst-sitepatch",
    srcs = glob(["reverie-liteinst/src/**/*.rs"]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_liteinst",
    crate_root = "reverie-liteinst/src/lib.rs",
    features = ["liteinst"],
    # As :reverie-liteinst: selected_backing() needs the final image's link.
    preferred_linkage = "static",
    rustc_flags = select({
        "DEFAULT": [],
        LITEINST_RUNTIME_FLAGS_CONSTRAINT: LITEINST_RUNTIME_SELECT_RUSTC_FLAGS,
    })
    + HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie",
        ":reverie-inguest-liteinst",  # @manual name:reverie_inguest
        ":reverie-rpc-transport",
        "//hermetic_infra/reverie/liteinst:liteinst",
    ],
)

# :reverie-liteinst-sitepatch with Cargo's `fixed-syscall-gates` added, over
# :reverie-inguest-liteinst-fixed-gates, as Cargo's forwarding
# (`fixed-syscall-gates = ["reverie-inguest/fixed-syscall-gates"]`) unifies
# them. An embedder whose Cargo manifest enables that feature links this
# variant; :reverie-liteinst-preload keeps the shared one, because its
# manifest doesn't. One final image must hold one reverie_liteinst.
rust_library(
    name = "reverie-liteinst-sitepatch-fixed-gates",
    srcs = glob(["reverie-liteinst/src/**/*.rs"]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_liteinst",
    crate_root = "reverie-liteinst/src/lib.rs",
    features = [
        "fixed-syscall-gates",
        "liteinst",
    ],
    # As :reverie-liteinst: selected_backing() needs the final image's link.
    preferred_linkage = "static",
    rustc_flags = select({
        "DEFAULT": [],
        LITEINST_RUNTIME_FLAGS_CONSTRAINT: LITEINST_RUNTIME_SELECT_RUSTC_FLAGS,
    })
    + HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie",
        ":reverie-inguest-liteinst-fixed-gates",  # @manual name:reverie_inguest
        ":reverie-rpc-transport",
        "//hermetic_infra/reverie/liteinst:liteinst",
    ],
)

# :reverie-liteinst-sitepatch with Cargo's `allocator-fixture` feature
# (D2 prep), over :reverie-inguest-liteinst-allocator-fixture, as Cargo's
# forwarding (`allocator-fixture = ["reverie-inguest/allocator-fixture"]`)
# unifies them. Only the two fixture preloads link it; one final image
# must hold one reverie_liteinst, so consumers pick exactly one variant.
# GATED OFF until D1c qualifies the Buck-built bytes and D2 wires the
# bundle producer: ci.skip_target() excludes this target from
# Citadel/target-determinator selection, and the contradictory
# linux+macos target_compatible_with makes even an explicit `buck2 build`
# report it incompatible/skipped. Remove both gates there.
rust_library(
    name = "reverie-liteinst-sitepatch-allocator-fixture",
    srcs = glob(["reverie-liteinst/src/**/*.rs"]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_liteinst",
    crate_root = "reverie-liteinst/src/lib.rs",
    features = ["allocator-fixture", "liteinst"],
    # GATED OFF (see header): excluded from CI selection and incompatible
    # on every platform until D1c qualification and D2 bundle wiring.
    labels = [ci.skip_target()],
    # As :reverie-liteinst: selected_backing() needs the final image's link.
    preferred_linkage = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
        "ovr_config//os:macos",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie",
        ":reverie-inguest-liteinst-allocator-fixture",  # @manual name:reverie_inguest
        ":reverie-rpc-transport",
        "//hermetic_infra/reverie/liteinst:liteinst",
    ],
)

# :reverie-liteinst-sitepatch-allocator-fixture with `fixed-syscall-gates`
# added, over the fixed-gate inguest fixture variant, as Cargo's forwarding
# unifies them. Reverie's own fixture preload keeps the shared variant.
# GATED OFF exactly as the variant above it is.
rust_library(
    name = "reverie-liteinst-sitepatch-allocator-fixture-fixed-gates",
    srcs = glob(["reverie-liteinst/src/**/*.rs"]),
    autocargo = {"ignore_rule": True},
    crate = "reverie_liteinst",
    crate_root = "reverie-liteinst/src/lib.rs",
    features = [
        "allocator-fixture",
        "fixed-syscall-gates",
        "liteinst",
    ],
    # GATED OFF (see header): excluded from CI selection and incompatible
    # on every platform until D1c qualification and D2 bundle wiring.
    labels = [ci.skip_target()],
    # As :reverie-liteinst: selected_backing() needs the final image's link.
    preferred_linkage = "static",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
        "ovr_config//os:macos",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:bincode",
        "fbsource//third-party/rust:iced-x86",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tempfile",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie",
        ":reverie-inguest-liteinst-allocator-fixture-fixed-gates",  # @manual name:reverie_inguest
        ":reverie-rpc-transport",
        "//hermetic_infra/reverie/liteinst:liteinst",
    ],
)

# Request :reverie-liteinst-preload[cdylib] explicitly. The default is a
# check output; [shared]/[dylib] is not this preload's C ABI artifact.
rust_library(
    name = "reverie-liteinst-preload",
    srcs = glob(
        ["reverie-liteinst-preload/src/**/*.rs"],
        # The non-PIE glibc-compat test guest; Cargo's [[bin]], not the leaf.
        exclude = ["reverie-liteinst-preload/src/bin/**"],
    )
    + ["reverie-liteinst-preload/build.rs"],
    autocargo = {"ignore_rule": True},
    compile_env = {"NIX_DONT_SET_RPATH_x86_64_unknown_linux_gnu": "1"},
    crate = "reverie_liteinst_preload",
    crate_root = "reverie-liteinst-preload/src/lib.rs",
    doctests = False,
    # Site patching comes from the :reverie-liteinst-sitepatch dependency,
    # as Cargo's default `liteinst` feature forwards it there; this crate's
    # own sources read no feature cfg.
    features = [],
    linker_flags = ["-Wl,-u,_Unwind_RaiseException"],
    preferred_linkage = "any",
    # Keep Cargo build.rs's static unwinder / no build-root RUNPATH policy
    # in the native output (reverie-liteinst-preload/build.rs).
    rustc_flags = ["-lstatic:-bundle=gcc_eh"] + HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:libc",
        ":reverie",
        ":reverie-liteinst-sitepatch",  # @manual name:reverie_liteinst
    ],
)

# Cargo's reverie-liteinst-glibc-compat-guest bin: the non-PIE subject of
# tests/glibc_compat.rs. As build.rs links it: non-PIE, with the unwinder from
# libgcc_eh.a rather than libgcc_s.so.1. The archive is the platform toolchain's
# GCC's: the -L directory precedes the build host's own GCC directories, which
# the compiler driver also searches.
rust_binary(
    name = "reverie-liteinst-glibc-compat-guest",
    srcs = [
        "reverie-liteinst-preload/src/bin/glibc_compat_guest.rs",
        "reverie-liteinst-preload/src/glibc_compat.rs",
    ],
    autocargo = {"ignore_rule": True},
    crate_root = "reverie-liteinst-preload/src/bin/glibc_compat_guest.rs",
    link_style = "static",
    linker_flags = [
        "-no-pie",
        "-Wl,-u,_Unwind_RaiseException",
        "-L$(location fbcode//third-party-buck/platform010/tools/gcc:lib/gcc/x86_64-redhat-linux-gnu/trunk)",
        "-lgcc_eh",
    ],
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    # As Cargo's `test = false`: glibc_compat.rs's unit tests run in the
    # preload's library.
    unittests = False,
    deps = [
        "fbsource//third-party/rust:libc",
        ":reverie",
    ],
)

# reverie-liteinst-preload's Cargo integration test. It compiles a shared
# object with the host's cc, so it runs through a gated test
# (fb-only/gated_tests).
rust_unittest(
    name = "reverie-liteinst-preload-glibc-compat-test",
    srcs = ["reverie-liteinst-preload/tests/glibc_compat.rs"],
    autocargo = {"ignore_rule": True},
    crate = "glibc_compat",
    crate_root = "reverie-liteinst-preload/tests/glibc_compat.rs",
    labels = run_gated_only(),
    resources = [":reverie-liteinst-glibc-compat-guest"],
    rustc_flags = ["--env-set=CARGO_BIN_EXE_reverie-liteinst-glibc-compat-guest=$(location :reverie-liteinst-glibc-compat-guest)"] + HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = ["fbsource//third-party/rust:tempfile"],
)

gated_test(
    name = "reverie-liteinst-preload-glibc-compat-test-gated",
    labels = ["buck2_run_from_project_root"],
    test = "//hermetic_infra/reverie:reverie-liteinst-preload-glibc-compat-test",
)

# The fbcode link wraps libstdc++/libatomic/libmvec in
# --push-state,--no-as-needed into every Rust cdylib, so no
# target-level linker flag on :reverie-liteinst-preload can drop
# them, and it links libgcc_s for an unwinder this preload already
# bundles statically, so no undefined symbol needs it either. This
# fbsource-only post-link step removes exactly those
# four DT_NEEDED entries and refuses if the cdylib ever gains an
# undefined symbol that could belong to one of them. The
# open-source link has no such wrap; its artifact is unchanged.
# Each of the four libraries may appear at most once: a duplicate
# still fails the hermit fbpkg build, and that failure is this step
# asking for a re-check, not a defect to silence. An absent library
# needs no removal. Every entry left after the removal must be in
# the artifact's allowed glibc set, so a newly linked library fails
# here by name instead of riding through unstripped.
rust_binary(
    name = "preload-needed-strip",
    srcs = glob(["fb-only/preload-needed-strip/**/*.rs"]),
    autocargo = {"ignore_rule": True},
    crate_root = "fb-only/preload-needed-strip/main.rs",
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = ["fbcode//opensource/macros:broken-in-oss"],
    # The artifact qualifier's lib.rs is a test-only source so the
    # unit tests can include_str! it and fail if this tool's local
    # ALLOWED_NEEDED copy drifts from it (as _PTRACE_TEST_EXTRA_SRCS
    # stages reverie-kvm's guest source for link_path.rs above); the
    # shipped binary never sees it and gains no dependency on it.
    test_srcs = ["reverie-liteinst-artifact/src/lib.rs"],
)

buck_genrule(
    name = "reverie-liteinst-preload-stripped",
    out = "libreverie_liteinst.so",
    cmd = "$(exe :preload-needed-strip) $(location :reverie-liteinst-preload[cdylib]) $OUT",
    target_compatible_with = [
        "fbcode//opensource/macros:broken-in-oss",
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    visibility = [
        "//hermetic_infra/hermit/fb-only:",
        "//hermetic_infra/hermit/hermit-cli:",
    ],
)

# :reverie-liteinst-preload over the allocator-fixture sitepatch variant
# (D2 prep): the standalone fixture leaf (libreverie_liteinst.so with
# Cargo features allocator-fixture+liteinst) that
# ci/build-liteinst-allocator-fixtures.rs builds and qualifies in OSS.
# As :reverie-liteinst-preload, this crate's own sources read no feature
# cfg; the fixture ABI comes from the dependency variant. Request
# :reverie-liteinst-preload-allocator-fixture[cdylib] explicitly. No
# bundle, staging or test target references it yet.
# GATED OFF until D1c qualifies the Buck-built bytes and D2 wires the
# bundle producer: ci.skip_target() excludes this target from
# Citadel/target-determinator selection, and the contradictory
# linux+macos target_compatible_with makes even an explicit `buck2 build`
# report it incompatible/skipped. Remove both gates there.
rust_library(
    name = "reverie-liteinst-preload-allocator-fixture",
    srcs = glob(
        ["reverie-liteinst-preload/src/**/*.rs"],
        # The non-PIE glibc-compat test guest; Cargo's [[bin]], not the leaf.
        exclude = ["reverie-liteinst-preload/src/bin/**"],
    )
    + ["reverie-liteinst-preload/build.rs"],
    autocargo = {"ignore_rule": True},
    compile_env = {"NIX_DONT_SET_RPATH_x86_64_unknown_linux_gnu": "1"},
    crate = "reverie_liteinst_preload",
    crate_root = "reverie-liteinst-preload/src/lib.rs",
    doctests = False,
    # Site patching comes from the :reverie-liteinst-sitepatch dependency,
    # as Cargo's default `liteinst` feature forwards it there; this crate's
    # own sources read no feature cfg.
    features = [],
    # GATED OFF (see header): excluded from CI selection and incompatible
    # on every platform until D1c qualification and D2 bundle wiring.
    labels = [ci.skip_target()],
    linker_flags = ["-Wl,-u,_Unwind_RaiseException"],
    preferred_linkage = "any",
    # Keep Cargo build.rs's static unwinder / no build-root RUNPATH policy
    # in the native output (reverie-liteinst-preload/build.rs).
    rustc_flags = ["-lstatic:-bundle=gcc_eh"] + HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
        "ovr_config//os:macos",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:libc",
        ":reverie",
        ":reverie-liteinst-sitepatch-allocator-fixture",  # @manual name:reverie_liteinst
    ],
)

# reverie-kvm/tests/fixtures laid out as under CARGO_MANIFEST_DIR.
buck_filegroup(
    name = "kvm-signal-abi-fixtures",
    srcs = {src.removeprefix("reverie-kvm/"): src for src in glob(["reverie-kvm/tests/fixtures/**"])},
)

# reverie-ptrace/tests/fixtures laid out as under CARGO_MANIFEST_DIR.
buck_filegroup(
    name = "ptrace-test-fixtures",
    srcs = {src.removeprefix("reverie-ptrace/"): src for src in glob(["reverie-ptrace/tests/fixtures/**"])},
)

# The native smoke workflow exercises the original ptrace process-tree contract.
# Keep the shared tool bytes; the OSS all-backend launcher has a wider graph.
# Its main source, fb-only/counter1_ptrace_smoke.rs, is the one Rust file under
# fb-only/, which the open-source tree does not carry: the glob finds it only
# in fbsource, and the target is fbsource-only.
rust_binary(
    name = "counter1-ptrace-smoke",
    srcs = glob(["fb-only/*.rs"])
    + [
        "reverie-examples/counter1_tool.rs",
    ],
    autocargo = {"ignore_rule": True},
    crate_root = "fb-only/counter1_ptrace_smoke.rs",
    named_deps = {"reverie": ":reverie"},
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = ["fbcode//opensource/macros:broken-in-oss"],
    deps = [
        "fbsource//third-party/rust:clap",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie-ptrace",
        ":reverie-util",
    ],
)

# The reverie-examples features our Cargo CI tests the crate with
# (STABLE_FEATURES), which Cargo enables on each of its targets.
_EXAMPLES_FEATURES = [
    "conformance-tools",
    "host",
    "runtime",
    "test-support",
]

# The reverie-examples library: the example Tools, the shared host API and the
# example preload (its cdylib, libreverie_examples.so). It is built here for
# the crate's Cargo integration tests below; Cargo runs its unit tests.
rust_library(
    name = "reverie-examples",
    srcs = glob(
        ["reverie-examples/**/*.rs"],
        exclude = [
            "reverie-examples/e2e/**",
            "reverie-examples/tests/**",
        ],
    ),
    autocargo = {"ignore_rule": True},
    crate = "reverie_examples",
    crate_root = "reverie-examples/src/lib.rs",
    features = _EXAMPLES_FEATURES,
    # src/lib.rs path-includes the generic conformance Tools and guests.
    mapped_srcs = {"//hermetic_infra/reverie/tests:reverie-examples-srcs": "tests"},
    rustc_flags = sanitized_feature,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:anyhow",
        "fbsource//third-party/rust:clap",
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:nix",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:serde_json",
        "fbsource//third-party/rust:syscalls",
        "fbsource//third-party/rust:tokio",
        "fbsource//third-party/rust:tracing",
        ":reverie",
        ":reverie-kvm",
        ":reverie-linuxemu-ext-procfs",
        ":reverie-liteinst-sitepatch",  # @manual name:reverie_liteinst
        ":reverie-ptrace",
        ":reverie-util",
    ],
)

# The Cargo [[bin]]s reverie-examples' integration tests run, by Cargo name:
# (crate root, dependencies beyond the ones every launcher uses). They use
# the system allocator and link statically, as their Cargo builds do; a copy
# of one runs from :reverie-examples-bins.
_EXAMPLES_BINS = {
    "chaos": ("reverie-examples/chaos_launcher.rs", [":reverie-linuxemu-ext-procfs"]),
    "chrome_trace": (
        "reverie-examples/chrome-trace/launcher.rs",
        [
            "fbsource//third-party/rust:serde",
            "fbsource//third-party/rust:serde_json",
            "fbsource//third-party/rust:syscalls",
            ":reverie-linuxemu-ext-procfs",
        ],
    ),
    "chunky_print": (
        "reverie-examples/chunky_print_launcher.rs",
        [
            "fbsource//third-party/rust:serde",
            "fbsource//third-party/rust:syscalls",
            "fbsource//third-party/rust:tracing",
            ":reverie-linuxemu-ext-procfs",
        ],
    ),
    "counter1": (
        "reverie-examples/counter1.rs",
        [
            "fbsource//third-party/rust:serde",
            "fbsource//third-party/rust:syscalls",
            "fbsource//third-party/rust:tracing",
            ":reverie-linuxemu-ext-procfs",
        ],
    ),
    "counter2": (
        "reverie-examples/counter2.rs",
        [
            "fbsource//third-party/rust:serde",
            "fbsource//third-party/rust:syscalls",
            "fbsource//third-party/rust:tracing",
            ":reverie-linuxemu-ext-procfs",
        ],
    ),
    "debug": ("reverie-examples/debug_launcher.rs", [":reverie-linuxemu-ext-procfs"]),
    "noop": (
        "reverie-examples/noop.rs",
        [
            "fbsource//third-party/rust:syscalls",
            ":reverie-linuxemu-ext-procfs",
        ],
    ),
    "recorder": ("reverie-examples/recorder.rs", [":reverie-linuxemu-ext-procfs"]),
    "reverie-liteinst-env-guest": ("reverie-examples/liteinst_env_guest.rs", []),
    "reverie-liteinst-examples": (
        "reverie-examples/liteinst.rs",
        [
            "fbsource//third-party/rust:serde",
            "fbsource//third-party/rust:serde_json",
            "fbsource//third-party/rust:syscalls",
            "fbsource//third-party/rust:tracing",
            ":reverie-linuxemu-ext-procfs",
        ],
    ),
    # The standalone composition root: no tool, so it links the
    # extension a tool-hosted runner must never carry.
    "reverie-standalone": (
        "reverie-examples/standalone.rs",
        [
            ":reverie-linuxemu",
            ":reverie-linuxemu-ext-procfs",
            ":reverie-linuxemu-ext-standalone",
        ],
    ),
    "strace": (
        "reverie-examples/strace/main.rs",
        [
            "fbsource//third-party/rust:serde",
            "fbsource//third-party/rust:syscalls",
            ":reverie-linuxemu-ext-procfs",
        ],
    ),
    "strace_minimal": (
        "reverie-examples/strace_minimal_launcher.rs",
        [
            "fbsource//third-party/rust:syscalls",
            ":reverie-linuxemu-ext-procfs",
        ],
    ),
}

[
    rust_binary(
        name = "reverie-examples-{}".format(bin.replace("_", "-")),
        srcs = glob(
            ["reverie-examples/**/*.rs"],
            exclude = [
                "reverie-examples/e2e/**",
                "reverie-examples/tests/**",
            ],
        ),
        allocator = "malloc",
        autocargo = {"ignore_rule": True},
        crate = bin.replace("-", "_"),
        crate_root = crate_root,
        features = _EXAMPLES_FEATURES,
        link_style = "static",
        target_compatible_with = [
            "ovr_config//cpu:x86_64",
            "ovr_config//os:linux",
        ],
        unittests = False,
        deps = [
            "fbsource//third-party/rust:anyhow",
            "fbsource//third-party/rust:clap",
            "fbsource//third-party/rust:libc",
            "fbsource//third-party/rust:tokio",
            ":reverie",
            ":reverie-examples",
            ":reverie-kvm",
            ":reverie-liteinst-sitepatch",  # @manual name:reverie_liteinst
            ":reverie-ptrace",
            ":reverie-util",
        ]
        + extra_deps,
    )
    for bin, (crate_root, extra_deps) in _EXAMPLES_BINS.items()
]

rust_binary(
    name = "reverie-examples-parallel-tasks",
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    crate = "parallel_tasks",
    crate_root = "tests/standalone/parallel_tasks.rs",
    link_style = "static",
    mapped_srcs = {"//hermetic_infra/reverie/tests:reverie-examples-srcs": "tests"},
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:tokio",
        ":reverie",
        ":reverie-ptrace",
    ],
)

# The launchers whose in-guest backends the tests run, beside the example
# preload, as Cargo lays out its target directory: a launcher hosts those
# backends' tools in the libreverie_examples.so beside its own executable
# (backend.rs).
_EXAMPLES_PRELOAD_LAUNCHERS = [
    "counter1",
    "noop",
    "recorder",
    "strace_minimal",
]

buck_filegroup(
    name = "reverie-examples-bins",
    srcs = {bin: ":reverie-examples-{}".format(bin.replace("_", "-")) for bin in _EXAMPLES_PRELOAD_LAUNCHERS}
    | {"libreverie_examples.so": ":reverie-examples[cdylib]"},
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
)

# reverie-examples/tests laid out as under CARGO_MANIFEST_DIR.
buck_filegroup(
    name = "examples-test-fixtures",
    srcs = {src.removeprefix("reverie-examples/"): src for src in glob(["reverie-examples/tests/fixtures/**"])},
)

# reverie-examples' Cargo integration tests (tests/*.rs), one target each, with
# the dependencies they use from the crate's dependencies and
# dev-dependencies. As in Cargo, each test sees the [[bin]]s as
# CARGO_BIN_EXE_<name> and a CARGO_MANIFEST_DIR. They run tools on guests on
# every first-party backend, so they run through gated tests
# (fb-only/gated_tests). As in our Cargo CI's host-dependent job, they require
# /dev/kvm (REVERIE_REQUIRE_KVM) rather than pass without it.
# tests/e2e_run_ledger.rs and tests/e2e_compare_coverage.rs run
# reverie-examples/e2e/run.sh and its comparator (e2e/compare.rs, the
# reverie-e2e-compare [[bin]]), which this file does not build
# (reverie-examples/e2e/** is excluded above), so they are excluded here by
# name: no target provides CARGO_BIN_EXE_reverie-e2e-compare or a
# CARGO_MANIFEST_DIR holding e2e/. Cargo runs them with the workspace tests.
_EXAMPLES_TESTS = [
    f.removeprefix("reverie-examples/tests/").removesuffix(".rs")
    for f in glob(
        ["reverie-examples/tests/*.rs"],
        exclude = [
            "reverie-examples/tests/e2e_compare_coverage.rs",
            "reverie-examples/tests/e2e_run_ledger.rs",
            # Has a target of its own, :reverie-examples-exec-rules-test.
            "reverie-examples/tests/exec_rules.rs",
        ],
    )
]

# Tests that find libreverie_examples.so beside their own executable (the
# Cargo profile root), which a Buck test executable never has: their gated
# tests run a copy placed beside it (fb-only/defs.bzl).
_EXAMPLES_COPIED_TESTS = ["liteinst"]

# tests/liteinst.rs uses reverie-liteinst but not the library. reverie-liteinst's
# exported entry points reference the allocator-backing descriptor a final
# image declares (allocator_backing.rs); the test declares none, and lld
# refuses the undefined hidden reference although no live code uses it
# (--gc-sections does not drop it). The library declares it, so `force` links
# the library although the test does not name it.
_EXAMPLES_TEST_FLAGGED_DEPS = {"liteinst": [(":reverie-examples", ["force"])]}

_EXAMPLES_TEST_DEPS = {
    "liteinst": [
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:serde",
        "fbsource//third-party/rust:serde_json",
        "fbsource//third-party/rust:tempfile",
        ":reverie",
        ":reverie-liteinst-sitepatch",  # @manual name:reverie_liteinst
    ],
}

_EXAMPLES_TEST_PATHS = dict(
    {
        "CARGO_BIN_EXE_" + bin: (
            "$(location :reverie-examples-bins)/" + bin
            if bin in _EXAMPLES_PRELOAD_LAUNCHERS
            else "$(location :reverie-examples-{})".format(bin.replace("_", "-"))
        )
        for bin in _EXAMPLES_BINS
    },
    CARGO_BIN_EXE_parallel_tasks = "$(location :reverie-examples-parallel-tasks)",
    CARGO_MANIFEST_DIR = "$(location :examples-test-fixtures)",
    # Cargo's target/tmp, beside CARGO_MANIFEST_DIR as target/ is beside the
    # crate directory.
    CARGO_TARGET_TMPDIR = "$(location :examples-test-fixtures)/../target/tmp",
)

[
    rust_unittest(
        name = "reverie-examples-{}-test".format(test.replace("_", "-")),
        srcs = ["reverie-examples/tests/{}.rs".format(test)] + glob(["reverie-examples/tests/*/**"]),
        autocargo = {"ignore_rule": True},
        crate = test,
        crate_root = "reverie-examples/tests/{}.rs".format(test),
        flagged_deps = _EXAMPLES_TEST_FLAGGED_DEPS.get(test, []),
        labels = run_gated_only(),
        # A dev-mode shared link keeps reverie-liteinst's selected_backing(),
        # which needs the per-image allocator declaration (allocator_backing.rs)
        # these images do not make; a static link, as Cargo's, drops it.
        link_style = "static",
        resources = [
            ":examples-test-fixtures",
            ":reverie-examples-bins",
            ":reverie-examples-parallel-tasks",
        ]
        + [":reverie-examples-{}".format(bin.replace("_", "-")) for bin in _EXAMPLES_BINS],
        run_env = dict(_EXAMPLES_TEST_PATHS, REVERIE_REQUIRE_KVM = "1"),
        # Keep the env! paths project-relative across remote compilation.
        rustc_flags = ["--env-set={}={}".format(k, v) for k, v in _EXAMPLES_TEST_PATHS.items()],
        target_compatible_with = [
            "ovr_config//cpu:x86_64",
            "ovr_config//os:linux",
        ],
        deps = _EXAMPLES_TEST_DEPS.get(
            test,
            [
                "fbsource//third-party/rust:libc",
                "fbsource//third-party/rust:serde_json",
                "fbsource//third-party/rust:tempfile",
                ":reverie-examples",
            ],
        ),
    )
    for test in _EXAMPLES_TESTS
]

[
    gated_test(
        name = "reverie-examples-{}-test-gated".format(test.replace("_", "-")),
        env = dict(_EXAMPLES_TEST_PATHS, REVERIE_REQUIRE_KVM = "1"),
        labels = ["buck2_run_from_project_root"],
        test = "//hermetic_infra/reverie:reverie-examples-{}-test".format(test.replace("_", "-")),
    )
    for test in _EXAMPLES_TESTS
    if test not in _EXAMPLES_COPIED_TESTS
]

# The library that tests/exec_rules.rs preloads into its guest: the in-guest
# runtime with the test's own tool, which is Cargo's [[example]]
# exec_rules_preload. Request its [cdylib], as of :reverie-liteinst-preload,
# and it links as that one does, but with the fixed gates, without which the
# runtime refuses an exec.
rust_library(
    name = "reverie-examples-exec-rules-preload",
    srcs = ["reverie-examples/tests/fixtures/exec_rules_preload.rs"] + _EXEC_RULES_SRCS,
    autocargo = {"ignore_rule": True},
    compile_env = {"NIX_DONT_SET_RPATH_x86_64_unknown_linux_gnu": "1"},
    crate = "exec_rules_preload",
    crate_root = "reverie-examples/tests/fixtures/exec_rules_preload.rs",
    doctests = False,
    linker_flags = ["-Wl,-u,_Unwind_RaiseException"],
    preferred_linkage = "any",
    rustc_flags = ["-lstatic:-bundle=gcc_eh"] + HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    unittests = False,
    deps = [
        "fbsource//third-party/rust:libc",
        ":reverie",
        ":reverie-liteinst-sitepatch-fixed-gates",  # @manual name:reverie_liteinst
    ],
)

_EXEC_RULES_ENV = {
    "REVERIE_EXEC_RULES_PRELOAD": "$(location :reverie-examples-exec-rules-preload[cdylib])",
}

# reverie-examples' tests/exec_rules.rs: the exec rules on the in-guest
# backends. It uses none of the crate's own targets.
rust_unittest(
    name = "reverie-examples-exec-rules-test",
    srcs = ["reverie-examples/tests/exec_rules.rs"] + _EXEC_RULES_SRCS,
    allocator = "malloc",
    autocargo = {"ignore_rule": True},
    crate = "exec_rules",
    crate_root = "reverie-examples/tests/exec_rules.rs",
    labels = run_gated_only(),
    # As reverie-liteinst's own tests are linked.
    link_style = "static",
    linker_flags = ["-Wl,--no-export-dynamic"],
    resources = [":reverie-examples-exec-rules-preload[cdylib]"],
    run_env = _EXEC_RULES_ENV,
    rustc_flags = HERMIT_X86_64_V2_RUSTC_FLAGS,
    target_compatible_with = [
        "ovr_config//cpu:x86_64",
        "ovr_config//os:linux",
    ],
    deps = [
        "fbsource//third-party/rust:libc",
        "fbsource//third-party/rust:tokio",
        ":reverie",
        ":reverie-liteinst-test-features",  # @manual name:reverie_liteinst
    ],
)

gated_test(
    name = "reverie-examples-exec-rules-test-gated",
    env = _EXEC_RULES_ENV,
    labels = ["buck2_run_from_project_root"],
    test = "//hermetic_infra/reverie:reverie-examples-exec-rules-test",
)
