#!/usr/bin/env -S rust-script --force
//! Copyright (c) Meta Platforms, Inc. and affiliates.
//! All rights reserved.
//!
//! This source code is licensed under the BSD-style license found in the
//! LICENSE file in the root directory of this source tree.
//!
//! ```cargo
//! [dependencies]
//! proc-macro2 = "1"
//! quote = "1"
//! serde_json = "1"
//! syn = { version = "2", features = ["full", "visit"] }
//! toml = "0.8"
//!
//! [lints.rust]
//! unexpected_cfgs = { level = "warn", check-cfg = ['cfg(buck_build)'] }
//! ```
//!
//! Unsafe census and ratchet for a Cargo repository: every `unsafe` keyword
//! token in every package, sorted into buckets by what compiles it, with the
//! production count per file held to a checked-in baseline.
//!
//! The unit is the lexed `unsafe` keyword token: unsafe blocks, fns, impls,
//! traits and extern blocks, `unsafe fn` pointer types, `unsafe(...)`
//! attributes, and the keyword inside macro bodies (which cannot be expanded
//! here). Every unsafe syntax site (block, fn, impl, trait, extern block) is
//! one such token. Comments, doc comments and strings never count, and
//! neither does the raw identifier `r#unsafe`.
//!
//! Which code a token belongs to comes from the Cargo manifests themselves,
//! not from `cargo metadata`, so the census needs no Cargo, git or network
//! (git only to find a base revision, Cargo only for
//! `compare-cargo-metadata`, which checks this derivation against Cargo's):
//! - Every `Cargo.toml` with a `[package]` under the root is a package, except
//!   in directories a workspace excludes or `--exclude-dir` names. An exclude
//!   doesn't by itself make a directory another repository's, since Cargo
//!   builds a path dependency that sits in one, so a production path
//!   dependency (normal and build dependencies in their plain and
//!   `[target.*]` forms, `[workspace.dependencies]`, `[patch.*]`, `[replace]`)
//!   must land on a counted package or under an external root the scope list
//!   declares. The baseline holds each root, and a new one needs a justify
//!   line. Its targets are the lib (`[lib]` or `src/lib.rs`), the bins
//!   (`[[bin]]`, `src/main.rs`, `src/bin/`), the build script, and the
//!   tests, benches and examples, with Cargo's auto-discovery unless the
//!   manifest turns it off.
//! - From each target's root file the census follows, to the files they
//!   compile: out-of-line `mod` declarations at item level, in inline modules
//!   and in blocks (a block needs `#[path]`), with `#[path]` and Cargo's side
//!   of `cfg_attr(not(buck_build), path = ...)`; `include!` of a literal path
//!   in every position (item, statement, expression, and inside macro call
//!   arguments), where a target that is not a whole file is counted from its
//!   tokens and a whole file owns its directory as `mod.rs` does (rustc
//!   resolves its `mod x;` beside it).
//! - The walk refuses, wherever reached code (test code included) holds it,
//!   a construct it recognizes but cannot place: a declaration that resolves
//!   to no file, an `include!` whose path is not a literal, a `cfg_attr` that
//!   sets `path` on any other predicate, an out-of-line `mod` in a block
//!   without `#[path]`, an out-of-line `mod` declared by a `macro_rules!`
//!   body, in an `include!` fragment, or in any macro call (a macro may
//!   place its input anywhere: under a wrapper module, or as a module a
//!   fragment names, whether it is this repository's, another crate's or
//!   procedural; no macro is trusted by name), an `include!` in a
//!   `macro_rules!` body (rustc resolves it against each caller's file), a
//!   `macro_rules!` body that wraps its input in an inline module (rustc
//!   places the input's `mod x;` under it), and `include` named without
//!   being called: a `use` that imports it under any name in parsed code,
//!   and the bare identifier in a macro body, macro call or `include!`
//!   fragment. There is no escape hatch: rewrite such a construct with a
//!   literal path. Two consequences to expect: `cfg_if! { mod x; }`
//!   refuses (declare the module outside the call, with `#[cfg]`), and so
//!   does a field or variable named `include` inside a macro call. Not
//!   covered by the walk: an attribute macro on a module declaration
//!   (`#[attr] mod x;`), which could place the module elsewhere.
//! - The compiler decides: `compare-dep-info` runs `cargo check` (default
//!   features, no tests) for every workspace and reads rustc's dependency
//!   output (the `.d` files) for each production target. Every source file
//!   rustc compiles there must be one the census counts as production, and
//!   a compiled file that is not `.rs` must hold no Rust code with an
//!   `unsafe` token. So a module the walk resolves differently from rustc
//!   (a path attribute, `cfg_attr`, a macro, a raw identifier, anything
//!   the walk does not model) refuses there by construction, and the walk
//!   above is a pre-check that mirrors it. It covers exactly what it
//!   builds: every workspace for the host target with default features
//!   (`cargo check --locked --workspace`), plus each `--check-target` and
//!   `--extra-pass` the caller names; a workspace left out with
//!   `--skip-workspace` is printed with its reason. Code that only other
//!   features or targets compile is guarded by the walk alone. A production
//!   target whose dependency-info file is missing, a compiled file outside
//!   the root or in an unscanned directory, and a crate rustc built under the
//!   root that no counted package owns and no external root covers, refuse.
//!   The walk doesn't get to decide which crates the compiler may speak
//!   about. Cargo must find every dependency offline in its
//!   cache, as the repository's own build nodes do.
//! - Production code may not compile a file in a directory the census does
//!   not scan (a workspace exclude, an `--exclude-dir`, or above the root);
//!   test code may, since such a file is another repository's to count.
//! - The backstop: every `.rs` file in the scanned tree that no target
//!   reaches is held per file, so a new one refuses. It does not cover
//!   files outside the scanned tree (directories named `target`, dot
//!   directories, workspace excludes, `--exclude-dir`), files that do not
//!   end in `.rs`, or code that only tests reach. Production code reaching
//!   them is closed by the walk's refusals above, not by the backstop; code
//!   that nothing in the scanned tree builds, in a directory the caller
//!   excluded, carries no ceiling at all.
//! - Known exclusion: code that only Buck builds has no Cargo target, so it is
//!   unreached here (in Reverie today, `experimental/scrape-syscalls/main.rs`,
//!   whose autocargo manifest sits in the workspace-excluded
//!   `public_autocargo/experimental` and names a path that does not exist).
//!   Unsafe produced by a procedural macro from strings is out of scope.
//!
//! Buckets, strongest first:
//! - **production:** reached by a lib, proc-macro, bin or build-script target
//!   outside test scope. Test scope is an item, module or file under
//!   `#[test]`, `cfg(test)` or `cfg(all(test, ...))`; `cfg(any(test, ...))`
//!   and `cfg(not(test))` can hold in production builds and do not hide a
//!   token. Other cfg branches all count: this is a source census, not a
//!   compiled-artifact count.
//! - **test-guest:** reached only by bins declared as guests in the test-only
//!   list.
//! - **test:** reached only by test, bench and example targets, by packages
//!   declared test-only, or only in test scope.
//! - **unreached:** a `.rs` file no target reaches.
//!
//! The baseline holds, per file and exactly in both directions, the
//! production tokens, and every unreached file (present even with no
//! unsafe tokens, with its token count). It also holds, per package, the
//! production tokens outside the package's unsafe module (`src/unsafe.rs`
//! or `src/unsafe/`, what `mod r#unsafe;` resolves to): each such `outside`
//! line is a ceiling that no justification raises, and a new package with
//! unsafe outside its unsafe module is a raise. New unsafe goes into the
//! unsafe module. A real fall may move with `write --moved FROM=TO:N`; check validates moved lines against the base. The per-file lines of files outside it are information, so
//! a site may move between a package's files, or a file be renamed, with no
//! justify line. Any other rise, and a new unreached file, refuses unless
//! the baseline records it with a justify line for the review seat to judge,
//! and a fall or a vanished unreached file refuses until `write` locks it
//! in. So do `allow(unsafe_code)` and `expect(unsafe_code)` attributes
//! outside tests (on any node: items, statements, expressions, fields, match
//! arms), and each test-only declaration: a new one moves code out of
//! production, so it needs a justify line like a raise. Renaming a file in
//! an unsafe module is a raise for the new path. `check --base auto` needs a git
//! checkout with origin/<landing branch> fetched; elsewhere give
//! `--base-file`. Run it on the tree the repository exports: in a checkout
//! that also holds directories the export drops, leave them out with
//! `--exclude-dir`. A token count is not a safety proof; it is a mechanical
//! record that cannot drift silently.
//!
//! Exit codes: 0 PASS, 1 REFUSE, 2 CHECKER ERROR (fail closed).

// @lint-ignore-every LICENSELINT rust-script reads the embedded Cargo manifest only from the file's first comment, which must therefore be the doc comment above; the license header is its first lines.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::ExitCode;

use proc_macro2::Delimiter;
use proc_macro2::TokenStream;
use proc_macro2::TokenTree;
use quote::ToTokens;
use syn::visit::Visit;

const CHECKER_ERROR: u8 = 2;

// ----------------------------------------------------------------- tokens

/// One file's `unsafe` tokens, split by scope, and its unsafe-code lint
/// attributes.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
struct FileSites {
    /// `unsafe` tokens outside test scope.
    outside_tests: usize,
    /// `unsafe` tokens under `#[test]`, `cfg(test)` or `cfg(all(test, ...))`.
    in_tests: usize,
    /// `allow(unsafe_code)` or `expect(unsafe_code)` outside test scope,
    /// as outer or inner attributes, including inside `cfg_attr`.
    unsafe_code_allowances: usize,
}

fn is_test_scoped(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let name = attr.path().get_ident().map(unraw).unwrap_or_default();
        if name == "test" {
            return true;
        }
        name == "cfg"
            && attr
                .meta
                .require_list()
                .map(|list| cfg_is_test_only(&list.tokens))
                .unwrap_or(false)
    })
}

/// Whether a `cfg(...)` predicate can only hold in test builds: exactly
/// `test`, or `all(...)` with a test-only conjunct (recursively).
/// `any(test, ...)` and `not(test)` can hold in production builds (notably
/// `feature = "test-support"`), so they never hide a token.
fn cfg_is_test_only(tokens: &TokenStream) -> bool {
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    match trees.as_slice() {
        [TokenTree::Ident(ident)] => unraw(ident) == "test",
        [TokenTree::Ident(ident), TokenTree::Group(group)] if unraw(ident) == "all" => {
            split_commas(&group.stream()).iter().any(cfg_is_test_only)
        }
        _ => false,
    }
}

/// Split a token stream at top-level commas.
fn split_commas(tokens: &TokenStream) -> Vec<TokenStream> {
    let mut parts = Vec::new();
    let mut current = TokenStream::new();
    for tree in tokens.clone() {
        match &tree {
            TokenTree::Punct(punct) if punct.as_char() == ',' => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.extend([tree]),
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}

/// The `unsafe` keyword tokens in a token stream, at any depth. Comments,
/// doc comments and strings are literals or absent after lexing, so they
/// never count, and the raw identifier `r#unsafe` (a module name) is not the
/// keyword.
fn count_unsafe_tokens(tokens: TokenStream) -> usize {
    tokens
        .into_iter()
        .map(|tree| match tree {
            TokenTree::Ident(ident) => usize::from(ident == "unsafe"),
            TokenTree::Group(group) => count_unsafe_tokens(group.stream()),
            _ => 0,
        })
        .sum()
}

/// Whether a token stream names the `unsafe_code` lint at its top level or
/// inside a nested group.
fn names_unsafe_code_lint(tokens: &TokenStream) -> bool {
    tokens.clone().into_iter().any(|tree| match tree {
        TokenTree::Ident(ident) => unraw(&ident) == "unsafe_code",
        TokenTree::Group(group) => names_unsafe_code_lint(&group.stream()),
        _ => false,
    })
}

fn cfg_attr_allows_unsafe_code(tokens: &TokenStream) -> bool {
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    trees.windows(2).any(|pair| match pair {
        [TokenTree::Ident(ident), TokenTree::Group(group)]
            if matches!(unraw(ident).as_str(), "allow" | "expect") =>
        {
            names_unsafe_code_lint(&group.stream())
        }
        _ => false,
    })
}

/// Whether an attribute's bracketed contents allow or expect `unsafe_code`,
/// directly or inside `cfg_attr`.
fn attr_allows_unsafe_code(contents: &TokenStream) -> bool {
    let trees: Vec<TokenTree> = contents.clone().into_iter().collect();
    match trees.as_slice() {
        [TokenTree::Ident(name), TokenTree::Group(args)]
            if matches!(unraw(name).as_str(), "allow" | "expect") =>
        {
            names_unsafe_code_lint(&args.stream())
        }
        [TokenTree::Ident(name), TokenTree::Group(args)] if unraw(name) == "cfg_attr" => {
            cfg_attr_allows_unsafe_code(&args.stream())
        }
        _ => false,
    }
}

/// The `allow(unsafe_code)` and `expect(unsafe_code)` attributes in a token
/// stream, outer or inner, on any node (items, statements, expressions,
/// fields, match arms), including inside `cfg_attr` and macro bodies.
fn count_unsafe_code_allowances(tokens: TokenStream) -> usize {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let mut count = 0;
    let mut i = 0;
    while i < trees.len() {
        if let TokenTree::Punct(hash) = &trees[i] {
            if hash.as_char() == '#' {
                let mut j = i + 1;
                if let Some(TokenTree::Punct(bang)) = trees.get(j) {
                    if bang.as_char() == '!' {
                        j += 1;
                    }
                }
                if let Some(TokenTree::Group(group)) = trees.get(j) {
                    if group.delimiter() == Delimiter::Bracket
                        && attr_allows_unsafe_code(&group.stream())
                    {
                        count += 1;
                        i = j + 1;
                        continue;
                    }
                }
            }
        }
        if let TokenTree::Group(group) = &trees[i] {
            count += count_unsafe_code_allowances(group.stream());
        }
        i += 1;
    }
    count
}

/// Finds the outermost test-scoped nodes and counts their `unsafe` tokens and
/// unsafe-code allowances. Nodes that carry attributes are items, impl items,
/// trait items and foreign items; a test-only cfg on any other node (a field,
/// a statement) is not seen, so its tokens count as production: the census
/// can over-count production, never hide it.
#[derive(Default)]
struct TestScopes {
    in_tests: usize,
    allowances_in_tests: usize,
}

impl TestScopes {
    /// Counts `node` as test if `attrs` scope it so; otherwise lets
    /// `descend` continue into it.
    fn enter(
        &mut self,
        attrs: &[syn::Attribute],
        node: &dyn quote::ToTokens,
        descend: impl FnOnce(&mut Self),
    ) {
        if is_test_scoped(attrs) {
            self.in_tests += count_unsafe_tokens(node.to_token_stream());
            self.allowances_in_tests += count_unsafe_code_allowances(node.to_token_stream());
        } else {
            descend(self);
        }
    }
}

fn item_attrs(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Const(i) => &i.attrs,
        syn::Item::Enum(i) => &i.attrs,
        syn::Item::ExternCrate(i) => &i.attrs,
        syn::Item::Fn(i) => &i.attrs,
        syn::Item::ForeignMod(i) => &i.attrs,
        syn::Item::Impl(i) => &i.attrs,
        syn::Item::Macro(i) => &i.attrs,
        syn::Item::Mod(i) => &i.attrs,
        syn::Item::Static(i) => &i.attrs,
        syn::Item::Struct(i) => &i.attrs,
        syn::Item::Trait(i) => &i.attrs,
        syn::Item::TraitAlias(i) => &i.attrs,
        syn::Item::Type(i) => &i.attrs,
        syn::Item::Union(i) => &i.attrs,
        syn::Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn impl_item_attrs(item: &syn::ImplItem) -> &[syn::Attribute] {
    match item {
        syn::ImplItem::Const(i) => &i.attrs,
        syn::ImplItem::Fn(i) => &i.attrs,
        syn::ImplItem::Macro(i) => &i.attrs,
        syn::ImplItem::Type(i) => &i.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &syn::TraitItem) -> &[syn::Attribute] {
    match item {
        syn::TraitItem::Const(i) => &i.attrs,
        syn::TraitItem::Fn(i) => &i.attrs,
        syn::TraitItem::Macro(i) => &i.attrs,
        syn::TraitItem::Type(i) => &i.attrs,
        _ => &[],
    }
}

fn foreign_item_attrs(item: &syn::ForeignItem) -> &[syn::Attribute] {
    match item {
        syn::ForeignItem::Fn(i) => &i.attrs,
        syn::ForeignItem::Macro(i) => &i.attrs,
        syn::ForeignItem::Static(i) => &i.attrs,
        syn::ForeignItem::Type(i) => &i.attrs,
        _ => &[],
    }
}

impl<'ast> Visit<'ast> for TestScopes {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        self.enter(item_attrs(node), node, |this| {
            syn::visit::visit_item(this, node)
        });
    }
    fn visit_impl_item(&mut self, node: &'ast syn::ImplItem) {
        self.enter(impl_item_attrs(node), node, |this| {
            syn::visit::visit_impl_item(this, node)
        });
    }
    fn visit_trait_item(&mut self, node: &'ast syn::TraitItem) {
        self.enter(trait_item_attrs(node), node, |this| {
            syn::visit::visit_trait_item(this, node)
        });
    }
    fn visit_foreign_item(&mut self, node: &'ast syn::ForeignItem) {
        self.enter(foreign_item_attrs(node), node, |this| {
            syn::visit::visit_foreign_item(this, node)
        });
    }
}

/// Counts a parsed file. `in_test` is whether the file is reached only in
/// test scope, which makes every token in it a test token.
fn count_file(file: &syn::File, in_test: bool) -> FileSites {
    let tokens = file.to_token_stream();
    if in_test || is_test_scoped(&file.attrs) {
        return count_tokens(tokens, true);
    }
    let total = count_unsafe_tokens(tokens.clone());
    let allowances = count_unsafe_code_allowances(tokens);
    let mut scopes = TestScopes::default();
    scopes.visit_file(file);
    FileSites {
        outside_tests: total - scopes.in_tests,
        in_tests: scopes.in_tests,
        unsafe_code_allowances: allowances - scopes.allowances_in_tests,
    }
}

/// Counts a fragment that is not a whole file (the target of an expression
/// `include!`), all in the scope of the place that includes it.
fn count_tokens(tokens: TokenStream, in_test: bool) -> FileSites {
    let total = count_unsafe_tokens(tokens.clone());
    if in_test {
        return FileSites {
            outside_tests: 0,
            in_tests: total,
            unsafe_code_allowances: 0,
        };
    }
    FileSites {
        outside_tests: total,
        in_tests: 0,
        unsafe_code_allowances: count_unsafe_code_allowances(tokens),
    }
}

fn count_source(source: &str) -> Result<FileSites, String> {
    let file = syn::parse_file(source).map_err(|err| err.to_string())?;
    Ok(count_file(&file, false))
}

// ------------------------------------------------------------- module tree

/// A module declaration that names a file.
#[derive(Debug, PartialEq, Eq)]
struct ModFile {
    /// The candidates tried, in order; the first that exists is the file.
    candidates: Vec<PathBuf>,
    /// Whether the file owns its directory, as a crate root or `mod.rs` does,
    /// so that its own `mod` declarations resolve beside it.
    owns_dir: bool,
    /// Whether the declaration is in test scope.
    in_test: bool,
}

/// A literal `include!` target, in any position.
#[derive(Debug, PartialEq, Eq)]
struct Include {
    /// The file, resolved against the including file's directory.
    path: PathBuf,
    /// Whether the `include!` is in test scope.
    in_test: bool,
}

/// What one file's source says about the other files it compiles.
#[derive(Debug, Default)]
struct FileRefs {
    mods: Vec<ModFile>,
    includes: Vec<Include>,
    /// Constructs that could compile another file the census cannot place.
    unfollowable: Vec<String>,
}

/// A module's path attribute, from the two forms the census evaluates: a plain
/// `#[path = "..."]`, or Cargo's side of one
/// `#[cfg_attr(not(buck_build), path = "...")]`. Buck's side,
/// `#[cfg_attr(buck_build, path = "...")]` in the same form, is never active
/// under Cargo and is passed over (Buck maps sources itself).
/// Any other attribute that could set `path` is unfollowable: a nested
/// `cfg_attr`, another predicate, `path` beside other attributes, a value that
/// is not a string literal, or more than one path setting on the module
/// (rustc takes the first in attribute order). Names compare unraw'd, so
/// `r#path` and `r#cfg_attr` are the same attributes.
fn path_attr(attrs: &[syn::Attribute]) -> Result<Option<String>, String> {
    let mut found = Vec::new();
    for attr in attrs {
        let Some(name) = attr.path().get_ident().map(unraw) else {
            continue;
        };
        if name == "path" {
            let syn::Meta::NameValue(nv) = &attr.meta else {
                return Err("a #[path] attribute that is not `path = \"...\"`".to_string());
            };
            let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
            else {
                return Err("a #[path] attribute whose value is not a string literal".to_string());
            };
            found.push(s.value());
        } else if name == "cfg_attr" {
            let Ok(list) = attr.meta.require_list() else {
                continue;
            };
            if !sets_path(&list.tokens) {
                continue;
            }
            let parts = split_commas(&list.tokens);
            let [predicate, rest] = parts.as_slice() else {
                return Err("a cfg_attr that sets path among other attributes".to_string());
            };
            // Cargo's side is `not(buck_build)`; Buck's side, `buck_build`, is
            // never active under Cargo (Buck maps sources itself), but must be
            // in the same exact form.
            let predicate_text = predicate.to_string().replace(' ', "");
            let cargo_side = predicate_text == "not(buck_build)";
            if !cargo_side && predicate_text != "buck_build" {
                return Err(format!(
                    "a cfg_attr({predicate}, ...) that sets path, which the census cannot evaluate"
                ));
            }
            let trees: Vec<TokenTree> = rest.clone().into_iter().collect();
            let [
                TokenTree::Ident(ident),
                TokenTree::Punct(eq),
                TokenTree::Literal(lit),
            ] = trees.as_slice()
            else {
                return Err(format!(
                    "a cfg_attr({predicate_text}, ...) that sets path other than as `path = \"...\"`"
                ));
            };
            let value = match syn::parse_str::<syn::Lit>(&lit.to_string()) {
                Ok(syn::Lit::Str(s)) if unraw(ident) == "path" && eq.as_char() == '=' => s.value(),
                _ => {
                    return Err(format!(
                        "a cfg_attr({predicate_text}, path = ...) without a string literal"
                    ));
                }
            };
            if cargo_side {
                found.push(value);
            }
        }
    }
    match found.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one.clone())),
        _ => Err("more than one path attribute on one module".to_string()),
    }
}

/// Whether attribute tokens set `path` anywhere: a `path` identifier, raw or
/// not, at any depth, so a nested `cfg_attr` cannot hide one.
fn sets_path(tokens: &TokenStream) -> bool {
    tokens.clone().into_iter().any(|tree| match tree {
        TokenTree::Ident(ident) => unraw(&ident) == "path",
        TokenTree::Group(group) => sets_path(&group.stream()),
        _ => false,
    })
}

/// Walks one file's syntax tree, everywhere the compiler could pull in
/// another file: out-of-line `mod` declarations at item level, in inline
/// modules and in blocks (function bodies), and `include!` in any position.
/// A macro call is scanned as tokens, where an out-of-line `mod` is
/// unfollowable and a literal `include!` is followed. A
/// `macro_rules!` body is scanned too: an `include!` in it, an out-of-line
/// `mod` it declares, and an inline module it wraps around its input are
/// unfollowable, since only its expansions would say which file each
/// compiles.
struct RefWalker<'a> {
    file: &'a Path,
    file_dir: &'a Path,
    /// Where `mod foo;` without `#[path]` looks for `foo.rs`/`foo/mod.rs`.
    child_dir: PathBuf,
    /// Inside an inline module, where `#[path]` is relative to `child_dir`.
    inline: bool,
    in_test: bool,
    /// Inside a block, where an out-of-line `mod` needs `#[path]`.
    in_block: bool,
    refs: FileRefs,
}

impl RefWalker<'_> {
    fn scoped(&mut self, attrs: &[syn::Attribute], visit: impl FnOnce(&mut Self)) {
        let outer = self.in_test;
        self.in_test = outer || is_test_scoped(attrs);
        visit(self);
        self.in_test = outer;
    }

    fn unfollowable(&mut self, what: String) {
        self.refs
            .unfollowable
            .push(format!("{}: {what}", self.file.display()));
    }

    fn include(&mut self, tokens: &TokenStream) {
        match syn::parse2::<syn::LitStr>(tokens.clone()) {
            Ok(lit) => self.refs.includes.push(Include {
                path: self.file_dir.join(lit.value()),
                in_test: self.in_test,
            }),
            Err(_) => self.unfollowable(format!(
                "include!({tokens}) of a path that is not a literal"
            )),
        }
    }

    /// Scans one level of raw tokens (no descent into groups) for `include!`
    /// and `mod` declarations, by what `place` allows; see [`TokenPlace`]. A
    /// `macro_rules!` definition among the tokens is scanned as one, and the
    /// indices of its body groups are returned so the caller does not descend
    /// into them a second time.
    fn scan_level(&mut self, trees: &[TokenTree], place: TokenPlace) -> BTreeSet<usize> {
        let mut bodies = BTreeSet::new();
        for (i, tree) in trees.iter().enumerate() {
            let TokenTree::Ident(ident) = tree else {
                continue;
            };
            let name = unraw(ident);
            if name == "include" {
                match (trees.get(i + 1), trees.get(i + 2)) {
                    (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(group)))
                        if bang.as_char() == '!' =>
                    {
                        if place == TokenPlace::MacroRulesBody {
                            // rustc resolves it against each caller's file.
                            self.unfollowable(format!("{} calls include!", place.name()));
                        } else {
                            self.include(&group.stream());
                        }
                    }
                    // Named without being called: a `use` path segment or a
                    // rename, which would let a call under another name
                    // escape the scan, as a parsed `use` would.
                    _ => self.unfollowable(format!(
                        "{} names include without calling it (a use or a rename)",
                        place.name()
                    )),
                }
            } else if name == "macro_rules" && place != TokenPlace::MacroRulesBody {
                if let (
                    Some(TokenTree::Punct(bang)),
                    Some(TokenTree::Ident(_)),
                    Some(TokenTree::Group(body)),
                ) = (trees.get(i + 1), trees.get(i + 2), trees.get(i + 3))
                {
                    if bang.as_char() == '!' {
                        self.scan_tokens(body.stream(), TokenPlace::MacroRulesBody);
                        bodies.insert(i + 3);
                    }
                }
            } else if name == "mod" {
                match module_shape(&trees[i + 1..]) {
                    Some(ModShape::OutOfLine) => self
                        .unfollowable(format!("{} declares an out-of-line module", place.name())),
                    Some(ModShape::InlineAroundInput) if place == TokenPlace::MacroRulesBody => {
                        // rustc places the input's `mod x;` under the wrapper.
                        self.unfollowable(format!(
                            "{} wraps its input in an inline module",
                            place.name()
                        ))
                    }
                    _ => {}
                }
            }
        }
        bodies
    }

    /// Scans raw tokens at every depth, by what `place` allows.
    fn scan_tokens(&mut self, tokens: TokenStream, place: TokenPlace) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let bodies = self.scan_level(&trees, place);
        for (i, tree) in trees.iter().enumerate() {
            if let TokenTree::Group(group) = tree {
                if !bodies.contains(&i) {
                    self.scan_tokens(group.stream(), place);
                }
            }
        }
    }
}

/// An identifier's name without a raw prefix: `r#include` names `include`,
/// as it does for rustc.
fn unraw(ident: &proc_macro2::Ident) -> String {
    let name = ident.to_string();
    match name.strip_prefix("r#") {
        Some(bare) => bare.to_string(),
        None => name,
    }
}

/// Where raw tokens that do not parse as items come from, which decides what
/// [`RefWalker::scan_level`] does with an `include!` or a `mod` among them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TokenPlace {
    /// A `macro_rules!` definition. Its expansions decide where its `include!`
    /// resolves (against each caller's file) and where its out-of-line `mod`
    /// goes, so both refuse. So does an inline module around the input (a
    /// `$` metavariable): it moves an out-of-line `mod` in the input under
    /// itself, while the census follows the call's items at the call site.
    MacroRulesBody,
    /// An `include!` target that is not a whole file: a literal `include!` is
    /// followed, and an out-of-line `mod` refuses.
    IncludeFragment,
    /// A macro call: a literal `include!` is followed, and an out-of-line
    /// `mod` refuses.
    MacroCall,
}

impl TokenPlace {
    fn name(self) -> &'static str {
        match self {
            TokenPlace::MacroRulesBody => "a macro_rules! body",
            TokenPlace::IncludeFragment => "an include! fragment",
            TokenPlace::MacroCall => "a macro call",
        }
    }
}

/// What follows a `mod` keyword in raw tokens.
#[derive(Debug, PartialEq, Eq)]
enum ModShape {
    /// `mod name;` or `mod $name;`.
    OutOfLine,
    /// `mod name { .. }` or `mod $name { .. }` whose body holds a
    /// metavariable other than `$crate`.
    InlineAroundInput,
}

fn module_shape(after_mod: &[TokenTree]) -> Option<ModShape> {
    let rest = match after_mod {
        [TokenTree::Ident(_), rest @ ..] => rest,
        [TokenTree::Punct(dollar), TokenTree::Ident(_), rest @ ..] if dollar.as_char() == '$' => {
            rest
        }
        _ => return None,
    };
    match rest.first() {
        Some(TokenTree::Punct(semi)) if semi.as_char() == ';' => Some(ModShape::OutOfLine),
        Some(TokenTree::Group(body))
            if body.delimiter() == Delimiter::Brace && holds_metavariable(body.stream()) =>
        {
            Some(ModShape::InlineAroundInput)
        }
        _ => None,
    }
}

/// Whether macro tokens hold a metavariable (`$name` other than `$crate`, or
/// a `$( .. )` repetition) at any depth.
fn holds_metavariable(tokens: TokenStream) -> bool {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    trees.iter().enumerate().any(|(i, tree)| match tree {
        TokenTree::Punct(dollar) if dollar.as_char() == '$' => match trees.get(i + 1) {
            Some(TokenTree::Ident(ident)) => ident != "crate",
            Some(TokenTree::Group(group)) => group.delimiter() == Delimiter::Parenthesis,
            _ => false,
        },
        TokenTree::Group(group) => holds_metavariable(group.stream()),
        _ => false,
    })
}

impl<'ast> Visit<'ast> for RefWalker<'_> {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        self.scoped(item_attrs(node), |this| syn::visit::visit_item(this, node));
    }
    fn visit_impl_item(&mut self, node: &'ast syn::ImplItem) {
        self.scoped(impl_item_attrs(node), |this| {
            syn::visit::visit_impl_item(this, node)
        });
    }
    fn visit_trait_item(&mut self, node: &'ast syn::TraitItem) {
        self.scoped(trait_item_attrs(node), |this| {
            syn::visit::visit_trait_item(this, node)
        });
    }
    fn visit_foreign_item(&mut self, node: &'ast syn::ForeignItem) {
        self.scoped(foreign_item_attrs(node), |this| {
            syn::visit::visit_foreign_item(this, node)
        });
    }
    fn visit_block(&mut self, node: &'ast syn::Block) {
        let outer = self.in_block;
        self.in_block = true;
        syn::visit::visit_block(self, node);
        self.in_block = outer;
    }
    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        let name = {
            use syn::ext::IdentExt;
            m.ident.unraw().to_string()
        };
        let path = match path_attr(&m.attrs) {
            Ok(path) => path,
            Err(what) => {
                self.unfollowable(format!("module {name}: {what}"));
                return;
            }
        };
        match &m.content {
            None => {
                let (candidates, owns_dir) = match &path {
                    Some(p) if !self.inline => (vec![self.file_dir.join(p)], true),
                    Some(p) => (vec![self.child_dir.join(p)], true),
                    None if self.in_block => {
                        self.unfollowable(format!(
                            "module {name} is declared out of line in a block without #[path]"
                        ));
                        return;
                    }
                    None => (
                        vec![
                            self.child_dir.join(format!("{name}.rs")),
                            self.child_dir.join(&name).join("mod.rs"),
                        ],
                        false,
                    ),
                };
                self.refs.mods.push(ModFile {
                    candidates,
                    owns_dir,
                    in_test: self.in_test,
                });
            }
            Some((_, items)) => {
                let outer_dir = std::mem::replace(&mut self.child_dir, PathBuf::new());
                self.child_dir = outer_dir.join(path.unwrap_or(name));
                let outer_inline = std::mem::replace(&mut self.inline, true);
                for item in items {
                    self.visit_item(item);
                }
                self.inline = outer_inline;
                self.child_dir = outer_dir;
            }
        }
    }
    /// A `use` that brings `include!` in (`use std::include as grab;`) would
    /// let a call under another name escape the walk, so it refuses.
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        fn names_include(tree: &syn::UseTree) -> bool {
            match tree {
                syn::UseTree::Path(p) => names_include(&p.tree),
                syn::UseTree::Name(n) => unraw(&n.ident) == "include",
                syn::UseTree::Rename(r) => unraw(&r.ident) == "include",
                syn::UseTree::Group(g) => g.items.iter().any(names_include),
                syn::UseTree::Glob(_) => false,
            }
        }
        if names_include(&node.tree) {
            self.unfollowable("a use that imports include!".to_string());
        }
    }
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let last = mac
            .path
            .segments
            .last()
            .map(|s| unraw(&s.ident))
            .unwrap_or_default();
        match last.as_str() {
            "include" => self.include(&mac.tokens),
            "macro_rules" => self.scan_tokens(mac.tokens.clone(), TokenPlace::MacroRulesBody),
            // Any other macro may place its input anywhere (a wrapper module,
            // or a module named by a fragment), whatever its name, so an
            // out-of-line `mod` in its call refuses rather than being
            // followed at the call site. No macro is trusted by name.
            _ => self.scan_tokens(mac.tokens.clone(), TokenPlace::MacroCall),
        }
    }
}

fn file_refs(path: &Path, file: &syn::File, owns_dir: bool, in_test: bool) -> FileRefs {
    let file_dir = path.parent().unwrap_or(Path::new(""));
    let child_dir = if owns_dir {
        file_dir.to_path_buf()
    } else {
        file_dir.join(path.file_stem().unwrap_or_default())
    };
    let mut walker = RefWalker {
        file: path,
        file_dir,
        child_dir,
        inline: false,
        in_test: in_test || is_test_scoped(&file.attrs),
        in_block: false,
        refs: FileRefs::default(),
    };
    walker.visit_file(file);
    walker.refs
}

/// The `include!`s in a fragment that is not a whole file.
fn token_refs(path: &Path, tokens: &TokenStream, in_test: bool) -> FileRefs {
    let file_dir = path.parent().unwrap_or(Path::new(""));
    let mut walker = RefWalker {
        file: path,
        file_dir,
        child_dir: file_dir.to_path_buf(),
        inline: false,
        in_test,
        in_block: true,
        refs: FileRefs::default(),
    };
    // A module declared inside a fragment would be placed relative to the
    // including file; the census does not follow it, so it refuses.
    walker.scan_tokens(tokens.clone(), TokenPlace::IncludeFragment);
    walker.refs
}

// --------------------------------------------------------------- manifests

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum TargetKind {
    Lib,
    Bin,
    BuildScript,
    Test,
    Bench,
    Example,
}

impl TargetKind {
    fn is_production(self) -> bool {
        matches!(self, Self::Lib | Self::Bin | Self::BuildScript)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Lib => "lib",
            Self::Bin => "bin",
            Self::BuildScript => "build-script",
            Self::Test => "test",
            Self::Bench => "bench",
            Self::Example => "example",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Target {
    kind: TargetKind,
    name: String,
    /// The root file, relative to the package directory.
    root: PathBuf,
}

#[derive(Debug)]
struct Package {
    name: String,
    /// The package directory, relative to the repository root.
    dir: PathBuf,
    targets: Vec<Target>,
    /// Normal and build dependencies, by package name, for every target
    /// platform; optional ones included. Dev-dependencies are not here.
    normal_deps: Vec<String>,
}

/// The package names of a manifest's `[dependencies]` and
/// `[build-dependencies]`, including the `[target.*]` forms.
fn normal_dependencies(manifest: &toml::Value) -> Vec<String> {
    let mut tables: Vec<&toml::Value> = Vec::new();
    for key in ["dependencies", "build-dependencies"] {
        tables.extend(manifest.get(key));
    }
    if let Some(targets) = manifest.get("target").and_then(|t| t.as_table()) {
        for spec in targets.values() {
            for key in ["dependencies", "build-dependencies"] {
                tables.extend(spec.get(key));
            }
        }
    }
    let mut names: Vec<String> = tables
        .into_iter()
        .filter_map(|table| table.as_table())
        .flat_map(|table| {
            table.iter().map(|(key, spec)| {
                spec.get("package")
                    .and_then(|v| v.as_str())
                    .unwrap_or(key)
                    .to_string()
            })
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Parses a TOML document. `toml::from_str` into a table reads a whole
/// document both in toml 0.8 and in toml 1.x, where `Value`'s `FromStr`
/// reads a single value instead.
fn parse_toml(text: &str) -> Result<toml::Value, toml::de::Error> {
    toml::from_str::<toml::Table>(text).map(toml::Value::Table)
}

fn toml_bool(table: Option<&toml::Value>, key: &str) -> Option<bool> {
    table?.get(key)?.as_bool()
}

/// The targets of one `[[bin]]`/`[[test]]`/`[[bench]]`/`[[example]]` array,
/// then the auto-discovered ones in `auto_dir` that the array does not name.
fn target_array(
    manifest: &toml::Value,
    package_dir: &Path,
    kind: TargetKind,
    key: &str,
    auto_dir: &str,
    auto: bool,
) -> Result<Vec<Target>, String> {
    let mut targets = Vec::new();
    if let Some(entries) = manifest.get(key).and_then(|v| v.as_array()) {
        for entry in entries {
            let name = entry
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("[[{key}]] without a name"))?
                .to_string();
            let root = match entry.get("path").and_then(|v| v.as_str()) {
                Some(path) => PathBuf::from(path),
                None => {
                    let single = PathBuf::from(auto_dir).join(format!("{name}.rs"));
                    let nested = PathBuf::from(auto_dir).join(&name).join("main.rs");
                    if package_dir.join(&nested).is_file() && !package_dir.join(&single).is_file() {
                        nested
                    } else {
                        single
                    }
                }
            };
            targets.push(Target { kind, name, root });
        }
    }
    if auto {
        let named: BTreeSet<PathBuf> = targets.iter().map(|t| t.root.clone()).collect();
        for (name, root) in discover_dir(package_dir, auto_dir)? {
            if !named.contains(&root) && !targets.iter().any(|t| t.name == name) {
                targets.push(Target { kind, name, root });
            }
        }
    }
    Ok(targets)
}

/// Cargo's auto-discovery in one directory: `dir/<name>.rs` and
/// `dir/<name>/main.rs`, sorted by name.
fn discover_dir(package_dir: &Path, dir: &str) -> Result<Vec<(String, PathBuf)>, String> {
    let full = package_dir.join(dir);
    if !full.is_dir() {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    for entry in read_dir_sorted(&full)? {
        let file_name = entry
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if entry.is_file() {
            if let Some(stem) = file_name.strip_suffix(".rs") {
                found.push((stem.to_string(), PathBuf::from(dir).join(&file_name)));
            }
        } else if entry.join("main.rs").is_file() {
            found.push((
                file_name.clone(),
                PathBuf::from(dir).join(&file_name).join("main.rs"),
            ));
        }
    }
    Ok(found)
}

fn parse_package(root: &Path, dir: &Path, text: &str) -> Result<Option<Package>, String> {
    let manifest: toml::Value =
        parse_toml(text).map_err(|err| format!("{}/Cargo.toml: {err}", dir.display()))?;
    let Some(package) = manifest.get("package") else {
        return Ok(None);
    };
    let name = package
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{}/Cargo.toml: package without a name", dir.display()))?
        .to_string();
    let package_dir = root.join(dir);
    let mut targets = Vec::new();

    let lib = manifest.get("lib");
    let lib_root = lib
        .and_then(|l| l.get("path"))
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("src/lib.rs"));
    if lib.is_some() || package_dir.join(&lib_root).is_file() {
        let lib_name = lib
            .and_then(|l| l.get("name"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| name.replace('-', "_"));
        targets.push(Target {
            kind: TargetKind::Lib,
            name: lib_name,
            root: lib_root,
        });
    }

    let auto = |key: &str| toml_bool(Some(package), key).unwrap_or(true);
    let mut bins = target_array(
        &manifest,
        &package_dir,
        TargetKind::Bin,
        "bin",
        "src/bin",
        auto("autobins"),
    )?;
    // A [[bin]] named like the package defaults to src/main.rs.
    for bin in &mut bins {
        let explicit = manifest
            .get("bin")
            .and_then(|v| v.as_array())
            .and_then(|a| {
                a.iter()
                    .find(|e| e.get("name").and_then(|n| n.as_str()) == Some(&bin.name))
            })
            .and_then(|e| e.get("path"))
            .is_some();
        if !explicit && bin.name == name && !package_dir.join(&bin.root).is_file() {
            bin.root = PathBuf::from("src/main.rs");
        }
    }
    if auto("autobins")
        && package_dir.join("src/main.rs").is_file()
        && !bins.iter().any(|b| b.root == Path::new("src/main.rs"))
    {
        bins.insert(
            0,
            Target {
                kind: TargetKind::Bin,
                name: name.clone(),
                root: PathBuf::from("src/main.rs"),
            },
        );
    }
    targets.extend(bins);

    match package.get("build") {
        Some(toml::Value::String(path)) => targets.push(Target {
            kind: TargetKind::BuildScript,
            name: "build-script-build".to_string(),
            root: PathBuf::from(path),
        }),
        Some(toml::Value::Boolean(false)) => {}
        _ if package_dir.join("build.rs").is_file() => targets.push(Target {
            kind: TargetKind::BuildScript,
            name: "build-script-build".to_string(),
            root: PathBuf::from("build.rs"),
        }),
        _ => {}
    }

    for (kind, key, auto_dir, auto_key) in [
        (TargetKind::Test, "test", "tests", "autotests"),
        (TargetKind::Bench, "bench", "benches", "autobenches"),
        (TargetKind::Example, "example", "examples", "autoexamples"),
    ] {
        targets.extend(target_array(
            &manifest,
            &package_dir,
            kind,
            key,
            auto_dir,
            auto(auto_key),
        )?);
    }

    for target in &targets {
        if !package_dir.join(&target.root).is_file() {
            return Err(format!(
                "{}: {} target {} has no root file {}",
                dir.display(),
                target.kind.name(),
                target.name,
                target.root.display()
            ));
        }
    }
    Ok(Some(Package {
        name,
        dir: dir.to_path_buf(),
        targets,
        normal_deps: normal_dependencies(&manifest),
    }))
}

// ------------------------------------------------------------------ walking

/// Directories the census never enters: build output and hidden directories.
fn skipped_dir(name: &str) -> bool {
    name == "target" || name.starts_with('.')
}

fn read_dir_sorted(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|err| format!("cannot read {}: {err}", dir.display()))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<_, _>>()
        .map_err(|err| format!("cannot list {}: {err}", dir.display()))?;
    paths.sort();
    Ok(paths)
}

/// Every `.rs` file and `Cargo.toml` under `root`, relative to it, outside the
/// directories `--exclude-dir` names. The walk never enters one of those, so a
/// manifest in generated output -- a Cargo registry a fetch left inside the
/// checkout, say -- is neither read nor parsed, and no exclude it declares can
/// reach back into the scanned tree. Workspace excludes still come from the
/// manifests the walk finds, and `run_census` filters those out afterwards,
/// because nothing knows them until a manifest says so.
fn walk(root: &Path, exclude_dirs: &[PathBuf]) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    let excluded: Vec<PathBuf> = exclude_dirs.iter().map(|d| normalize(d)).collect();
    let mut rust = Vec::new();
    let mut manifests = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        for path in read_dir_sorted(&root.join(&rel))? {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let child = rel.join(&name);
            if path.is_dir() {
                if !skipped_dir(&name) && !excluded.iter().any(|e| child.starts_with(e)) {
                    stack.push(child);
                }
            } else if name.ends_with(".rs") {
                rust.push(child);
            } else if name == "Cargo.toml" {
                manifests.push(child);
            }
        }
    }
    rust.sort();
    manifests.sort();
    Ok((rust, manifests))
}

/// Resolves `..` and `.` lexically, so that paths compare as keys. A path
/// that climbs above its start keeps its leading `..` components.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                let climbs = out
                    .components()
                    .next_back()
                    .is_none_or(|last| last == std::path::Component::ParentDir);
                if climbs {
                    out.push("..");
                } else {
                    out.pop();
                }
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

// ------------------------------------------------------------------ census

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Bucket {
    Production,
    TestGuest,
    Test,
    Unreached,
}

impl Bucket {
    fn name(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::TestGuest => "test-guest",
            Self::Test => "test",
            Self::Unreached => "unreached",
        }
    }
}

/// How the strongest target reaches a file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Reach {
    /// The strongest bucket a target gives the file's non-test items.
    bucket: Bucket,
}

/// One file's place in the census.
#[derive(Debug)]
struct FileRow {
    /// Owning package: the deepest package directory containing the file.
    package: Option<String>,
    /// That package's directory, relative to the repository root.
    package_dir: Option<PathBuf>,
    path: PathBuf,
    sites: FileSites,
    reach: Option<Reach>,
}

impl FileRow {
    /// Sites per bucket. Test-scoped items are always test, whatever reaches
    /// the file.
    fn buckets(&self) -> BTreeMap<Bucket, usize> {
        let mut out = BTreeMap::new();
        let outside = self.sites.outside_tests;
        let inside = self.sites.in_tests;
        match self.reach {
            None => {
                *out.entry(Bucket::Unreached).or_default() += outside + inside;
            }
            Some(reach) => {
                *out.entry(reach.bucket).or_default() += outside;
                *out.entry(Bucket::Test).or_default() += inside;
            }
        }
        out.retain(|_, count| *count > 0);
        out
    }
}

struct Census {
    packages: Vec<Package>,
    files: Vec<FileRow>,
    /// Files no target reaches that do not parse as Rust.
    unparsed: Vec<PathBuf>,
    /// Modules in another repository: (declaring file, module file).
    external: BTreeSet<(PathBuf, PathBuf)>,
    /// Directories the census doesn't scan (workspace excludes and
    /// `--exclude-dir`), relative to the root.
    excluded_dirs: Vec<PathBuf>,
    /// What the test-only declarations were verified to be.
    test_only_header: Vec<String>,
    /// One key per test-only declaration: `guest:<package>:<bin>` or
    /// `package:<name>`.
    test_only_keys: Vec<String>,
    /// Declared external roots: another repository's directories.
    external_roots: Vec<PathBuf>,
}

/// One file's source, parsed once.
enum Source {
    File(syn::File),
    /// Lexes but is not a whole file (with the parse error): the target of
    /// an expression `include!`, or a fixture.
    Tokens(TokenStream, String),
    /// Does not lex (with the error).
    Unlexed(String),
}

/// How the walk reached a file.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Reached {
    AsModule,
    AsInclude,
}

/// The repository's scope declarations, from `scripts/unsafe-scope.toml`.
/// Test-only declarations name code outside test targets that only tests
/// build; external roots name the directories that hold another repository:
///
/// ```toml
/// [[guest]]                 # a bin that only tests build and run
/// package = "p"
/// bin = "b"
/// evidence = "p/tests/runs_b.rs"   # must exist and name the bin
///
/// [[test-package]]          # a package only dev-dependencies reach
/// name = "q"
///
/// [[external-root]]         # another repository, with its own census
/// dir = "vendor"
/// reason = "the vendor submodule"
/// ```
///
/// Every declaration is re-checked on every run; code not declared test-only
/// here is production. An external root must lie in a directory the census
/// does not scan (a workspace exclude, an `--exclude-dir`, or above the
/// root), and it's the only such directory a production path dependency may
/// point into: a workspace exclude by itself doesn't make a directory
/// another repository's code, since Cargo happily builds a path dependency
/// that sits in one.
#[derive(Default, Debug)]
struct TestOnly {
    /// (package, bin) to the evidence file, relative to the root.
    guests: BTreeMap<(String, String), PathBuf>,
    packages: BTreeSet<String>,
    /// Another repository's directory, relative to the root, with its reason.
    external_roots: BTreeMap<PathBuf, String>,
}

fn parse_test_only(text: &str) -> Result<TestOnly, String> {
    let value: toml::Value = parse_toml(text).map_err(|err| format!("scope list: {err}"))?;
    let table = value.as_table().ok_or("scope list: not a table")?;
    let mut out = TestOnly::default();
    for (key, entries) in table {
        let entries = entries
            .as_array()
            .ok_or_else(|| format!("scope list: {key} is not an array of tables"))?;
        for entry in entries {
            let entry = entry
                .as_table()
                .ok_or_else(|| format!("scope list: a {key} entry is not a table"))?;
            let field = |name: &str| -> Result<String, String> {
                entry
                    .get(name)
                    .and_then(|v| v.as_str())
                    .filter(|v| !v.is_empty())
                    .map(str::to_string)
                    .ok_or_else(|| format!("scope list: a {key} entry needs {name}"))
            };
            let allowed: &[&str] = match key.as_str() {
                "guest" => &["package", "bin", "evidence"],
                "test-package" => &["name"],
                "external-root" => &["dir", "reason"],
                other => return Err(format!("scope list: unknown section {other}")),
            };
            if let Some(extra) = entry.keys().find(|k| !allowed.contains(&k.as_str())) {
                return Err(format!("scope list: unknown {key} field {extra}"));
            }
            if key == "guest" {
                let id = (field("package")?, field("bin")?);
                let evidence = PathBuf::from(field("evidence")?);
                if out.guests.insert(id.clone(), evidence).is_some() {
                    return Err(format!("scope list: duplicate guest {}:{}", id.0, id.1));
                }
            } else if key == "external-root" {
                let dir = normalize(Path::new(&field("dir")?));
                if dir.as_os_str().is_empty() || dir == Path::new(".") {
                    return Err("scope list: an external-root needs a directory".to_string());
                }
                if out
                    .external_roots
                    .insert(dir.clone(), field("reason")?)
                    .is_some()
                {
                    return Err(format!(
                        "scope list: duplicate external-root {}",
                        dir.display()
                    ));
                }
            } else if !out.packages.insert(field("name")?) {
                return Err(format!(
                    "scope list: duplicate test-package {}",
                    field("name")?
                ));
            }
        }
    }
    Ok(out)
}

/// Whether `text` contains `word` with no identifier or `-` character on
/// either side, so that a bin named `g` is not found inside `something`.
fn names_word(text: &str, word: &str) -> bool {
    let part_of_name = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(part_of_name) && !after.is_some_and(part_of_name)
    })
}

/// Re-checks every declaration against the tree, and returns the lines the
/// count file's header records.
fn verify_test_only(
    root: &Path,
    packages: &[Package],
    test_only: &TestOnly,
) -> Result<Vec<String>, String> {
    let mut header = Vec::new();
    for ((package, bin), evidence) in &test_only.guests {
        let is_bin = packages.iter().any(|p| {
            p.name == *package
                && p.targets
                    .iter()
                    .any(|t| t.kind == TargetKind::Bin && t.name == *bin)
        });
        if !is_bin {
            return Err(format!(
                "scope list: guest {package}:{bin} is not a bin target"
            ));
        }
        let text = std::fs::read_to_string(root.join(evidence)).map_err(|err| {
            format!(
                "scope list: guest {package}:{bin} evidence {}: {err}",
                evidence.display()
            )
        })?;
        if !names_word(&text, bin) {
            return Err(format!(
                "scope list: guest {package}:{bin} evidence {} does not name {bin}",
                evidence.display()
            ));
        }
        header.push(format!(
            "guest {package}:{bin}: a bin; {} names it",
            evidence.display()
        ));
    }
    // A test-only package must not be reachable from production code through
    // normal or build dependencies.
    let by_name: BTreeMap<&str, &Package> = packages.iter().map(|p| (p.name.as_str(), p)).collect();
    for name in &test_only.packages {
        if !by_name.contains_key(name.as_str()) {
            return Err(format!("scope list: test-package {name} is not a package"));
        }
    }
    for start in packages
        .iter()
        .filter(|p| !test_only.packages.contains(&p.name))
    {
        // Breadth-first over normal dependencies, remembering one parent.
        let mut parent: BTreeMap<&str, &str> = BTreeMap::new();
        let mut queue = VecDeque::from([start.name.as_str()]);
        while let Some(current) = queue.pop_front() {
            let Some(package) = by_name.get(current) else {
                continue;
            };
            for dep in &package.normal_deps {
                let dep = dep.as_str();
                if dep == start.name || parent.contains_key(dep) || !by_name.contains_key(dep) {
                    continue;
                }
                parent.insert(dep, current);
                if test_only.packages.contains(dep) {
                    let mut chain = vec![dep];
                    let mut at = dep;
                    while let Some(up) = parent.get(at) {
                        chain.push(up);
                        at = up;
                    }
                    chain.reverse();
                    return Err(format!(
                        "scope list: test-package {dep} is a normal dependency of production code: {}",
                        chain.join(" -> ")
                    ));
                }
                queue.push_back(dep);
            }
        }
    }
    for name in &test_only.packages {
        header.push(format!(
            "test-package {name}: no normal or build dependency chain from a production package reaches it"
        ));
    }
    Ok(header)
}

/// A module or `include!` that production code reaches, whose file lies in
/// a directory the census does not scan (a workspace exclude, an
/// `--exclude-dir`, or above the root), would compile code the census never
/// counts, so it refuses. Test code may still compile another repository's
/// files (a consumer's tests may compile this repository's), which that repository counts.
fn refuse_external_from_production(
    from: &Path,
    to: &Path,
    bucket: Bucket,
    in_test: bool,
) -> Result<(), String> {
    if bucket == Bucket::Production && !in_test {
        return Err(format!(
            "{} compiles {}, which lies in a directory the census does not scan (a \
             workspace exclude, an --exclude-dir, or above the root); production code \
             must keep its modules in the scanned tree",
            from.display(),
            to.display()
        ));
    }
    Ok(())
}

/// Every path a manifest gives Cargo for code it builds outside tests: normal
/// and build dependencies in their plain and `[target.*]` forms,
/// `[workspace.dependencies]` (which a member inherits with
/// `workspace = true`, so the path lives only here), `[patch.*]` and
/// `[replace]`. Dev-dependencies aren't here, since test code may compile
/// another repository's files. Each entry is the table it came from, the
/// dependency's name there, and the path as written.
fn production_dependency_paths(
    manifest: &toml::Value,
    dir: &Path,
) -> Result<Vec<(String, String, String)>, String> {
    let mut tables: Vec<(String, &toml::Value)> = Vec::new();
    for key in ["dependencies", "build-dependencies"] {
        tables.extend(manifest.get(key).map(|t| (key.to_string(), t)));
    }
    if let Some(targets) = manifest.get("target").and_then(|t| t.as_table()) {
        for (platform, spec) in targets {
            for key in ["dependencies", "build-dependencies"] {
                tables.extend(
                    spec.get(key)
                        .map(|t| (format!("target.{platform}.{key}"), t)),
                );
            }
        }
    }
    tables.extend(
        manifest
            .get("workspace")
            .and_then(|w| w.get("dependencies"))
            .map(|t| ("workspace.dependencies".to_string(), t)),
    );
    if let Some(patch) = manifest.get("patch").and_then(|t| t.as_table()) {
        for (registry, table) in patch {
            tables.push((format!("patch.{registry}"), table));
        }
    }
    tables.extend(manifest.get("replace").map(|t| ("replace".to_string(), t)));
    let mut out = Vec::new();
    for (table, entries) in tables {
        let Some(entries) = entries.as_table() else {
            return Err(format!(
                "{}/Cargo.toml: [{table}] is not a table",
                dir.display()
            ));
        };
        for (name, spec) in entries {
            // Cargo also takes an array of dependency tables, for one crate
            // at several versions.
            let specs: Vec<&toml::Value> = match spec.as_array() {
                Some(array) => array.iter().collect(),
                None => vec![spec],
            };
            for spec in specs {
                let Some(path) = spec.get("path") else {
                    continue;
                };
                let path = path.as_str().ok_or_else(|| {
                    format!(
                        "{}/Cargo.toml: [{table}] {name} has a non-string path",
                        dir.display()
                    )
                })?;
                out.push((table.clone(), name.clone(), path.to_string()));
            }
        }
    }
    Ok(out)
}

/// A production path dependency must land on a package the census counts, or
/// under a declared external root. Anything else is code Cargo builds that no
/// census holds: a package in a workspace-excluded directory (Cargo refuses
/// it as a member, then builds it as a dependency without complaint), one
/// above the root, one under an `--exclude-dir`, or one whose manifest isn't
/// in the scanned tree at all, which is how a file set built from a list can
/// drop a whole crate. The manifests decide this, so every invocation sees
/// it, including a test sandbox that holds no Cargo.
fn verify_dependency_paths(
    texts: &[(PathBuf, String)],
    scanned: &dyn Fn(&Path) -> bool,
    packages: &[Package],
    external_roots: &BTreeMap<PathBuf, String>,
) -> Result<(), String> {
    let package_dirs: BTreeSet<&Path> = packages.iter().map(|p| p.dir.as_path()).collect();
    let mut refusals = Vec::new();
    for (dir, text) in texts.iter().filter(|(dir, _)| scanned(dir)) {
        let manifest: toml::Value =
            parse_toml(text).map_err(|err| format!("{}/Cargo.toml: {err}", dir.display()))?;
        for (table, name, path) in production_dependency_paths(&manifest, dir)? {
            let resolved = normalize(&dir.join(&path));
            if package_dirs.contains(resolved.as_path())
                || external_roots.keys().any(|r| resolved.starts_with(r))
            {
                continue;
            }
            refusals.push(format!(
                "{}/Cargo.toml: [{table}] {name} is a path dependency on {}, which is                  neither a package the census counts nor under a declared external root;                  Cargo would build code no census holds. Bring it into the scanned tree,                  or declare the repository it belongs to with [[external-root]] in                  scripts/unsafe-scope.toml",
                dir.display(),
                resolved.display()
            ));
        }
    }
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(refusals.join("\n"))
    }
}

fn run_census(
    root: &Path,
    test_only: &TestOnly,
    exclude_dirs: &[PathBuf],
) -> Result<Census, String> {
    let (rust_files, manifests) = walk(root, exclude_dirs)?;
    let mut texts = Vec::new();
    for manifest in &manifests {
        let dir = manifest.parent().unwrap_or(Path::new("")).to_path_buf();
        let text = std::fs::read_to_string(root.join(manifest))
            .map_err(|err| format!("cannot read {}: {err}", manifest.display()))?;
        texts.push((dir, text));
    }
    // Directories a workspace excludes are not built by it; Cargo refuses to
    // treat a package there as a member, so the census skips it too. An
    // exclude must lie under the directory that declares it, though, and the
    // census refuses one that doesn't by name: the walk prunes only what
    // --exclude-dir names, so a manifest inside a workspace-excluded
    // directory is still read, and an `exclude = ["../p"]` there would
    // otherwise excuse scanned source nobody agreed to skip. Under this rule
    // such a manifest can only exclude its own subtree, which is external
    // already.
    let mut excluded: Vec<PathBuf> = exclude_dirs.iter().map(|d| normalize(d)).collect();
    for (dir, text) in &texts {
        let manifest: toml::Value =
            parse_toml(text).map_err(|err| format!("{}/Cargo.toml: {err}", dir.display()))?;
        let entries = manifest
            .get("workspace")
            .and_then(|w| w.get("exclude"))
            .and_then(|e| e.as_array());
        for entry in entries.into_iter().flatten() {
            let path = entry
                .as_str()
                .ok_or_else(|| format!("{}/Cargo.toml: non-string exclude", dir.display()))?;
            let target = normalize(&dir.join(path));
            if target.is_absolute()
                || target.starts_with("..")
                || target == *dir
                || !target.starts_with(dir)
            {
                return Err(format!(
                    "{}/Cargo.toml: workspace exclude {path:?} doesn't lie under its declaring directory",
                    dir.display()
                ));
            }
            excluded.push(target);
        }
    }
    // The census neither counts files in an excluded directory, or above the
    // root, nor follows modules into one. Whether such a directory really
    // holds another repository is the scope list's to declare, below.
    let is_external =
        |path: &Path| path.starts_with("..") || excluded.iter().any(|e| path.starts_with(e));
    // Every workspace member a manifest names must be in the tree: a member
    // whose Cargo.toml is missing would drop a whole package from the census
    // (a file set built from a list, such as a Buck filegroup, can miss one).
    // Glob members are Cargo's to expand, and a member under a workspace
    // exclude is another repository's; both are skipped. Every missing member
    // is named, one per line.
    let manifest_dirs: BTreeSet<&PathBuf> = texts.iter().map(|(dir, _)| dir).collect();
    let mut missing_members = Vec::new();
    for (dir, text) in &texts {
        let manifest =
            parse_toml(text).map_err(|err| format!("{}/Cargo.toml: {err}", dir.display()))?;
        let members = manifest
            .get("workspace")
            .and_then(|w| w.get("members"))
            .and_then(|m| m.as_array());
        for member in members.into_iter().flatten().filter_map(|m| m.as_str()) {
            if member.contains(['*', '?', '[']) {
                continue;
            }
            let path = normalize(&dir.join(member));
            if !is_external(&path) && !manifest_dirs.contains(&path) {
                missing_members.push(format!(
                    "workspace member {} (of {}) has no Cargo.toml in the scanned tree",
                    path.display(),
                    dir.join("Cargo.toml").display()
                ));
            }
        }
    }
    if !missing_members.is_empty() {
        return Err(missing_members.join("\n"));
    }
    let mut packages = Vec::new();
    for (dir, text) in &texts {
        if is_external(dir) {
            continue;
        }
        if let Some(package) = parse_package(root, dir, text)? {
            packages.push(package);
        }
    }
    let rust_files: Vec<PathBuf> = rust_files
        .into_iter()
        .filter(|rel| !is_external(rel))
        .collect();
    // An external root names a directory the census doesn't scan, so a root
    // inside the scanned tree would excuse code this census should count.
    let mut test_only_header = Vec::new();
    for (dir, reason) in &test_only.external_roots {
        if !is_external(dir) {
            return Err(format!(
                "scope list: external-root {} lies in the scanned tree, so this census \
                 counts it; an external root names a workspace exclude, an --exclude-dir, \
                 or a directory above the root",
                dir.display()
            ));
        }
        if test_only
            .external_roots
            .keys()
            .any(|other| other != dir && dir.starts_with(other))
        {
            return Err(format!(
                "scope list: external-root {} lies inside another external root",
                dir.display()
            ));
        }
        test_only_header.push(format!("external-root {}: {reason}", dir.display()));
    }
    verify_dependency_paths(
        &texts,
        &|dir| !is_external(dir),
        &packages,
        &test_only.external_roots,
    )?;
    test_only_header.extend(verify_test_only(root, &packages, test_only)?);

    // Parse every file once. A file that does not parse as a whole file is
    // kept as tokens when it lexes: it can be the target of an expression
    // `include!`. One that a target never reaches is only listed (a fixture
    // that is not Rust holds no compiled code).
    let mut sources: BTreeMap<PathBuf, Source> = BTreeMap::new();
    for rel in &rust_files {
        let text = std::fs::read_to_string(root.join(rel))
            .map_err(|err| format!("cannot read {}: {err}", rel.display()))?;
        let source = match syn::parse_file(&text) {
            Ok(file) => Source::File(file),
            Err(parse) => match text.parse::<TokenStream>() {
                Ok(tokens) => Source::Tokens(tokens, parse.to_string()),
                Err(lex) => Source::Unlexed(lex.to_string()),
            },
        };
        sources.insert(rel.clone(), source);
    }

    // Follow every target's module tree and its `include!`s. A file can be
    // reached in test scope by one path and outside it by another; outside
    // wins.
    let mut reach: BTreeMap<PathBuf, (Bucket, bool)> = BTreeMap::new();
    let mut scope_outside: BTreeMap<PathBuf, bool> = BTreeMap::new();
    // (declaring file, external file) for modules in another repository.
    let mut external: BTreeSet<(PathBuf, PathBuf)> = BTreeSet::new();
    for package in &packages {
        for target in &package.targets {
            let guest = (package.name.clone(), target.name.clone());
            let bucket = if target.kind == TargetKind::Bin && test_only.guests.contains_key(&guest)
            {
                Bucket::TestGuest
            } else if test_only.packages.contains(&package.name) {
                Bucket::Test
            } else if target.kind.is_production() {
                Bucket::Production
            } else {
                Bucket::Test
            };
            let start = normalize(&package.dir.join(&target.root));
            // A file reached twice with different directory ownership (a
            // `#[path]` module and a plain one) declares different children
            // each time, so ownership is part of what was seen.
            let mut seen: BTreeSet<(PathBuf, bool, bool, Reached)> = BTreeSet::new();
            let mut queue = VecDeque::from([(start, true, false, Reached::AsModule)]);
            while let Some((rel, owns_dir, in_test, how)) = queue.pop_front() {
                if !seen.insert((rel.clone(), owns_dir, in_test, how)) {
                    continue;
                }
                let refs = match (sources.get(&rel), how) {
                    (Some(Source::File(file)), _) => file_refs(&rel, file, owns_dir, in_test),
                    (Some(Source::Tokens(tokens, _)), Reached::AsInclude) => {
                        token_refs(&rel, tokens, in_test)
                    }
                    (Some(Source::Tokens(_, err) | Source::Unlexed(err)), _) => {
                        return Err(format!("cannot parse {}: {err}", rel.display()));
                    }
                    (None, _) => {
                        return Err(format!(
                            "{} target {} of {} reaches {}, which is not a Rust file under the root",
                            target.kind.name(),
                            target.name,
                            package.name,
                            rel.display()
                        ));
                    }
                };
                if let Some(what) = refs.unfollowable.first() {
                    return Err(format!(
                        "{what}; the census cannot tell which file that compiles. Declare the \
                         module with a literal path the census can follow."
                    ));
                }
                let file_bucket = if in_test { Bucket::Test } else { bucket };
                let entry = reach.entry(rel.clone()).or_insert((file_bucket, in_test));
                entry.0 = entry.0.min(file_bucket);
                if !in_test {
                    scope_outside.insert(rel.clone(), true);
                }
                for decl in refs.mods {
                    let candidates: Vec<PathBuf> =
                        decl.candidates.iter().map(|c| normalize(c)).collect();
                    if candidates.iter().any(|c| is_external(c)) {
                        refuse_external_from_production(
                            &rel,
                            &candidates[0],
                            bucket,
                            decl.in_test,
                        )?;
                        external.insert((rel.clone(), candidates[0].clone()));
                        continue;
                    }
                    let found = candidates.into_iter().find(|c| sources.contains_key(c));
                    let Some(found) = found else {
                        return Err(format!(
                            "{} declares a module with no file; tried {}",
                            rel.display(),
                            decl.candidates
                                .iter()
                                .map(|c| c.display().to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                    };
                    let owns_dir =
                        decl.owns_dir || found.file_name().is_some_and(|n| n == "mod.rs");
                    queue.push_back((found, owns_dir, decl.in_test, Reached::AsModule));
                }
                for include in refs.includes {
                    let path = normalize(&include.path);
                    if is_external(&path) {
                        refuse_external_from_production(&rel, &path, bucket, include.in_test)?;
                        external.insert((rel.clone(), path));
                        continue;
                    }
                    if !sources.contains_key(&path) {
                        return Err(format!(
                            "{} includes {}, which is not a Rust file under the root",
                            rel.display(),
                            include.path.display()
                        ));
                    }
                    // rustc's include! gives the included file its own
                    // directory, as a mod.rs has: its `mod x;` is beside it.
                    queue.push_back((path, true, include.in_test, Reached::AsInclude));
                }
            }
        }
    }

    let mut package_dirs: Vec<(&Path, &str)> = packages
        .iter()
        .map(|p| (p.dir.as_path(), p.name.as_str()))
        .collect();
    package_dirs.sort_by_key(|(dir, _)| std::cmp::Reverse(dir.components().count()));

    let mut files = Vec::new();
    let mut unparsed = Vec::new();
    for (rel, source) in &sources {
        let reached = reach.get(rel).copied();
        // A file reached only in test scope counts wholly as test.
        let in_test_only = reached.is_some() && !scope_outside.contains_key(rel);
        let sites = match source {
            Source::File(file) => count_file(file, in_test_only),
            // Reached only as an `include!` fragment; unreached, its tokens
            // still count for the unreached file's line.
            Source::Tokens(tokens, _) => count_tokens(tokens.clone(), in_test_only),
            Source::Unlexed(_) => {
                unparsed.push(rel.clone());
                continue;
            }
        };
        let owner = package_dirs.iter().find(|(dir, _)| rel.starts_with(dir));
        files.push(FileRow {
            package: owner.map(|(_, name)| name.to_string()),
            package_dir: owner.map(|(dir, _)| dir.to_path_buf()),
            path: rel.clone(),
            sites,
            reach: reached.map(|(bucket, _)| Reach { bucket }),
        });
    }
    Ok(Census {
        packages,
        files,
        unparsed,
        external,
        excluded_dirs: excluded.clone(),
        test_only_header,
        test_only_keys: test_only
            .guests
            .keys()
            .map(|(package, bin)| format!("guest:{package}:{bin}"))
            .chain(
                test_only
                    .packages
                    .iter()
                    .map(|name| format!("package:{name}")),
            )
            .collect(),
        external_roots: test_only.external_roots.keys().cloned().collect(),
    })
}

fn render_report(census: &Census) -> String {
    let mut totals: BTreeMap<Bucket, usize> = BTreeMap::new();
    let mut out = String::new();
    let _ = writeln!(out, "package\tpath\tbucket\tsites");
    for row in &census.files {
        for (bucket, count) in row.buckets() {
            *totals.entry(bucket).or_default() += count;
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{count}",
                row.package.as_deref().unwrap_or("-"),
                row.path.display(),
                bucket.name()
            );
        }
    }
    let allowances: usize = census
        .files
        .iter()
        .filter(|row| row.reach.is_some())
        .map(|row| row.sites.unsafe_code_allowances)
        .sum();
    let _ = writeln!(out, "# packages {}", census.packages.len());
    for (bucket, count) in totals {
        let _ = writeln!(out, "# total {} {count}", bucket.name());
    }
    let _ = writeln!(out, "# allow(unsafe_code) outside tests {allowances}");
    for path in &census.unparsed {
        let _ = writeln!(out, "# unparsed, unreached {}", path.display());
    }
    for (from, to) in &census.external {
        let _ = writeln!(
            out,
            "# external module {} from {}",
            to.display(),
            from.display()
        );
    }
    out
}

// --------------------------------------------------------- negative controls

/// Checks the counter on known inputs before any result is trusted.
fn negative_controls() -> Result<(), String> {
    let site = |outside: usize, inside: usize| (outside, inside);
    let cases: &[(&str, &str, (usize, usize))] = &[
        ("plain block", "fn f() { unsafe {} }", site(1, 0)),
        (
            "nested blocks count twice",
            "fn f() { unsafe { unsafe {} } }",
            site(2, 0),
        ),
        (
            "unsafe fn and impl",
            "unsafe fn f() {} struct S; unsafe impl Send for S {}",
            site(2, 0),
        ),
        (
            "cfg(test) module is test",
            "#[cfg(test)] mod tests { fn f() { unsafe {} } }",
            site(0, 1),
        ),
        (
            "test fn is test",
            "#[test] fn t() { unsafe {} }",
            site(0, 1),
        ),
        (
            "cfg(all(test, ...)) is test",
            "#[cfg(all(test, feature = \"x\"))] fn t() { unsafe {} }",
            site(0, 1),
        ),
        (
            "cfg(not(test)) counted",
            "#[cfg(not(test))] fn t() { unsafe {} }",
            site(1, 0),
        ),
        (
            "cfg(any(test, ...)) counted",
            "#[cfg(any(test, feature = \"test-support\"))] fn t() { unsafe {} }",
            site(1, 0),
        ),
        (
            "cfg(test) impl-item fn is test",
            "struct S; impl S { #[cfg(test)] fn t(&self) { unsafe {} } }",
            site(0, 1),
        ),
        (
            "cfg(test) impl is test",
            "struct S; #[cfg(test)] unsafe impl Send for S {}",
            site(0, 1),
        ),
        (
            "file-level cfg(test) is test",
            "#![cfg(test)]\nfn f() { unsafe {} }",
            site(0, 1),
        ),
        (
            "macro token counted",
            "macro_rules! m { () => { unsafe {} } } fn f() { m!() }",
            site(1, 0),
        ),
        (
            "comment, doc comment and string not counted",
            "// unsafe\n/// unsafe\nfn f() { let _ = \"unsafe\"; }\n/* unsafe */",
            site(0, 0),
        ),
        (
            "fn pointer type and unsafe attribute counted",
            "type F = unsafe fn(); #[unsafe(no_mangle)] extern \"C\" fn g() {}",
            site(2, 0),
        ),
        (
            "unsafe extern block and its items counted",
            "unsafe extern \"C\" { unsafe fn h(); safe fn k(); }",
            site(2, 0),
        ),
        (
            "raw identifier r#unsafe not counted",
            "mod r#unsafe {} fn f() { r#unsafe::g() }",
            site(0, 0),
        ),
        (
            "cfg(test) trait item and foreign item are test",
            "trait T { #[cfg(test)] unsafe fn t(); } unsafe extern \"C\" { #[cfg(test)] fn u(); }",
            site(1, 1),
        ),
    ];
    for (name, source, (outside, inside)) in cases {
        let got = count_source(source)?;
        if got.outside_tests != *outside || got.in_tests != *inside {
            return Err(format!(
                "negative control {name}: got {} outside tests and {} in tests, want {outside} and {inside}",
                got.outside_tests, got.in_tests
            ));
        }
    }
    let allowances = count_source(
        "#![allow(unsafe_code)]\n#[expect(unsafe_code, reason = \"x\")] mod a {}\n\
         #[cfg_attr(feature = \"f\", allow(unsafe_code))] mod b {}\n\
         #[cfg(test)] #[allow(unsafe_code)] mod t {}\n#[allow(dead_code)] fn f() {}\n\
         fn g() { #[allow(unsafe_code)] let _x = 1; match 0 { #[allow(unsafe_code)] _ => {} } }\n\
         #[test] fn t() { #[allow(unsafe_code)] let _z = 3; }",
    )?;
    if allowances.unsafe_code_allowances != 5 {
        return Err(format!(
            "negative control allow(unsafe_code): got {}, want 5",
            allowances.unsafe_code_allowances
        ));
    }
    Ok(())
}

// ----------------------------------------------------------------- baseline

/// What the count file records per file: production sites, and
/// `allow(unsafe_code)`/`expect(unsafe_code)` attributes outside tests. Per
/// package, it records the production sites outside the package's unsafe
/// module: that sum is a ceiling no justification raises.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Kind {
    Sites,
    Allow,
    TestOnly,
    Unreached,
    Outside,
    ExternalRoot,
}

impl Kind {
    const ALL: [Kind; 6] = [
        Kind::Sites,
        Kind::Allow,
        Kind::TestOnly,
        Kind::Unreached,
        Kind::Outside,
        Kind::ExternalRoot,
    ];

    /// The line prefix of a count, and of its justification. An `Outside`
    /// count has no justification; its prefix exists only so that such a
    /// line is recognized and refused.
    fn prefixes(self) -> (&'static str, &'static str) {
        match self {
            Self::Sites => ("", "justify "),
            Self::Allow => ("allow ", "justify-allow "),
            Self::TestOnly => ("test-only ", "justify-test-only "),
            Self::Unreached => ("unreached ", "justify-unreached "),
            Self::Outside => ("outside ", "justify-outside "),
            Self::ExternalRoot => ("external-root ", "justify-external-root "),
        }
    }

    /// The name of the kind's total line.
    fn total_key(self) -> &'static str {
        match self {
            Self::Sites => "total",
            Self::Allow => "total-allow",
            Self::TestOnly => "total-test-only",
            Self::Unreached => "total-unreached",
            Self::Outside => "total-outside",
            Self::ExternalRoot => "total-external-root",
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::Sites => "production unsafe tokens",
            Self::Allow => "allow(unsafe_code) attributes outside tests",
            Self::TestOnly => "test-only declarations",
            Self::Unreached => "unsafe tokens in a file no target reaches",
            Self::Outside => "production unsafe tokens outside src/unsafe/",
            Self::ExternalRoot => "external roots",
        }
    }

    /// The write option that justifies a raise of this kind. `Outside` has
    /// none: new unsafe goes into the package's unsafe module.
    fn justify_option(self) -> Option<&'static str> {
        match self {
            Self::Sites => Some("--justify"),
            Self::Allow => Some("--justify-allow"),
            Self::TestOnly => Some("--justify-test-only"),
            Self::Unreached => Some("--justify-unreached"),
            Self::Outside => None,
            Self::ExternalRoot => Some("--justify-external-root"),
        }
    }
}

/// What a package's `Outside` ceiling tells a diff that raises it.
const OUTSIDE_RISE_FIX: &str = "no justification raises this ceiling; move a real fall with write --moved FROM=TO:N (check validates moved lines against the base), or put the new unsafe in the package's unsafe module (src/unsafe.rs or src/unsafe/) behind a safe API";

/// Whether `path` is in the unsafe module of the package at `package_dir`:
/// the file `src/unsafe.rs`, or any file under `src/unsafe/`. Both are what
/// `mod r#unsafe;` in the crate root resolves to. Paths are relative to the
/// repository root; the comparison is by whole components, so
/// `src/unsafe_ops.rs` and `src/bin/unsafe.rs` are outside.
fn in_unsafe_module(package_dir: &Path, path: &Path) -> bool {
    path.strip_prefix(package_dir)
        .is_ok_and(|rel| rel == Path::new("src/unsafe.rs") || rel.starts_with("src/unsafe"))
}

/// The key of a package's `Outside` line: its directory, or `.` for files
/// no package directory contains (the root, when it is not a package).
fn outside_key(package_dir: Option<&Path>) -> String {
    match package_dir {
        Some(dir) if !dir.as_os_str().is_empty() => dir.display().to_string(),
        _ => ".".to_string(),
    }
}

/// The production files outside their package's unsafe module. Their
/// per-file `Sites` lines are information: the package's `Outside` line is
/// the ceiling, so a site may move between them with no justify line.
fn outside_files(census: &Census) -> BTreeSet<String> {
    census
        .files
        .iter()
        .filter(|row| row.buckets().contains_key(&Bucket::Production))
        .filter(|row| {
            !row.package_dir
                .as_deref()
                .is_some_and(|dir| in_unsafe_module(dir, &row.path))
        })
        .map(|row| row.path.display().to_string())
        .collect()
}

type Counts = BTreeMap<(Kind, String), usize>;

#[derive(Debug, Default, PartialEq, Eq)]
struct Baseline {
    counts: Counts,
    /// (kind, path) to (justified count, reason). A justification must equal
    /// the count it justifies, or it is stale and refuses.
    justifies: BTreeMap<(Kind, String), (usize, String)>,
    /// Whether the file stores totals. Nothing needs them, but the script at
    /// a Reverie pin from before this rule does, so a file that has them
    /// keeps them, and they stay right, until someone deletes the lines.
    totals: bool,
    moved: Vec<(String, String, usize)>,
}

/// The counts the census measures: production sites per file, and
/// allowances in files production code reaches.
fn measured_counts(census: &Census) -> Counts {
    let mut counts = Counts::new();
    for row in &census.files {
        let path = row.path.display().to_string();
        if let Some(sites) = row.buckets().get(&Bucket::Production) {
            counts.insert((Kind::Sites, path.clone()), *sites);
            let dir = row.package_dir.as_deref();
            if !dir.is_some_and(|dir| in_unsafe_module(dir, &row.path)) {
                *counts.entry((Kind::Outside, outside_key(dir))).or_default() += *sites;
            }
        }
        let production = row.reach.is_some_and(|r| r.bucket == Bucket::Production);
        if production && row.sites.unsafe_code_allowances > 0 {
            counts.insert((Kind::Allow, path), row.sites.unsafe_code_allowances);
        }
    }
    // The backstop: every file no target reaches is held per file, present
    // even with no unsafe tokens. Whatever construct hides a file from the
    // census, the file appears here, so a new one refuses until justified,
    // and unsafe added to one is a rise.
    for row in census.files.iter().filter(|row| row.reach.is_none()) {
        let tokens = row.sites.outside_tests + row.sites.in_tests;
        counts.insert((Kind::Unreached, row.path.display().to_string()), tokens);
    }
    for path in &census.unparsed {
        counts.insert((Kind::Unreached, path.display().to_string()), 0);
    }
    // Each test-only declaration moves code out of production, so a new
    // one is a raise of this kind and needs a justify line.
    for key in &census.test_only_keys {
        counts.insert((Kind::TestOnly, key.clone()), 1);
    }
    // Each external root excuses a directory from this census, so a new one
    // is a raise of this kind and needs a justify line.
    for dir in &census.external_roots {
        counts.insert((Kind::ExternalRoot, dir.display().to_string()), 1);
    }
    counts
}

const BASELINE_PREAMBLE: &str = "\
# Unsafe census baseline: production unsafe tokens per file, and
# allow(unsafe_code)/expect(unsafe_code) outside tests per file. Generated by
# scripts/unsafe-census.rs write in the same diff that moves unsafe; see that
# file for the counting method. The census must match it exactly in both
# directions, and a fall is locked in with write.
# Each `outside` line is a package's production unsafe tokens outside its
# unsafe module (src/unsafe.rs or src/unsafe/); `.` holds files no package
# directory contains. It is a ceiling: no justification raises it; a real fall may move with --moved, and check validates moved lines against the base, and a new
# package with unsafe outside its unsafe module is a raise. New unsafe goes
# into the package's unsafe module. The per-file lines of files outside it are
# information, so a site may move between them.
# Any other raise needs a justify line, written with --justify and judged by
# the diff's review seat. Each test-only declaration is a `test-only` line; a
# new one needs a justify-test-only line, since it moves code out of
# production. Every .rs file no target reaches is an `unreached` line with its
# unsafe tokens, present even at 0; a new one needs a justify-unreached line.
# Each declared external root -- a directory holding another repository -- is
# an `external-root` line; a new one needs a justify-external-root line, since
# it excuses code from this census. A production path dependency must land on
# a counted package or under one of those roots.
";

fn render_baseline(census: &Census, counts: &Counts, baseline: &Baseline) -> String {
    let mut out = String::from(BASELINE_PREAMBLE);
    for line in &census.test_only_header {
        let _ = writeln!(out, "# scope, verified: {line}");
    }
    if baseline.totals {
        for kind in Kind::ALL {
            let sum: usize = counts
                .iter()
                .filter(|((k, _), _)| *k == kind)
                .map(|(_, n)| n)
                .sum();
            let _ = writeln!(out, "{} {sum}\n", kind.total_key());
        }
    }
    // A blank line separates entries, so diffs that change neighbouring
    // counts don't share merge context.
    for ((kind, path), count) in counts {
        let _ = writeln!(out, "{}{path} {count}\n", kind.prefixes().0);
    }
    for (from, to, n) in &baseline.moved {
        let _ = writeln!(out, "moved {from} {to} {n}\n");
    }
    for ((kind, path), (count, reason)) in &baseline.justifies {
        let _ = writeln!(out, "{}{path} {count} {reason}\n", kind.prefixes().1);
    }
    while out.ends_with("\n\n") {
        out.pop();
    }
    out
}

fn parse_baseline(text: &str) -> Result<Baseline, String> {
    let mut baseline = Baseline::default();
    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("moved ") {
            let f: Vec<_> = rest.split_whitespace().collect();
            let [a, b, n] = f[..] else {
                return Err(format!("baseline line {line_no}: moved needs FROM TO N"));
            };
            let n: usize = n
                .parse()
                .map_err(|_| format!("baseline line {line_no}: bad moved count"))?;
            if a == b || n == 0 {
                return Err(format!(
                    "baseline line {line_no}: moved needs distinct packages and N > 0"
                ));
            }
            baseline.moved.push((a.into(), b.into(), n));
            continue;
        }
        let justify = [
            Kind::Allow,
            Kind::TestOnly,
            Kind::Unreached,
            Kind::Outside,
            Kind::ExternalRoot,
            Kind::Sites,
        ]
        .into_iter()
        .find_map(|kind| {
            line.strip_prefix(kind.prefixes().1)
                .map(|rest| (kind, rest))
        });
        if let Some((Kind::Outside, _)) = justify {
            return Err(format!(
                "baseline line {line_no}: a package's {} has no justification: {OUTSIDE_RISE_FIX}",
                Kind::Outside.describe()
            ));
        }
        if let Some((kind, rest)) = justify {
            let mut fields = rest.splitn(3, ' ');
            let path = fields.next().filter(|p| !p.is_empty());
            let count = fields.next().and_then(|n| n.parse::<usize>().ok());
            let reason = fields.next().map(str::trim).filter(|r| !r.is_empty());
            let (Some(path), Some(count), Some(reason)) = (path, count, reason) else {
                return Err(format!(
                    "baseline line {line_no}: a justification needs <path> <count> <reason>"
                ));
            };
            let key = (kind, path.to_string());
            if baseline
                .justifies
                .insert(key, (count, reason.to_string()))
                .is_some()
            {
                return Err(format!(
                    "baseline line {line_no}: duplicate justification for {path}"
                ));
            }
            continue;
        }
        let (key, count) = line
            .rsplit_once(' ')
            .ok_or_else(|| format!("baseline line {line_no}: expected <path> <count>"))?;
        let count: usize = count
            .parse()
            .map_err(|_| format!("baseline line {line_no}: bad count {count:?}"))?;
        if Kind::ALL.into_iter().any(|kind| kind.total_key() == key) {
            baseline.totals = true;
            continue;
        }
        let (kind, path) = [
            Kind::Allow,
            Kind::TestOnly,
            Kind::Unreached,
            Kind::Outside,
            Kind::ExternalRoot,
        ]
        .into_iter()
        .find_map(|kind| key.strip_prefix(kind.prefixes().0).map(|p| (kind, p)))
        .unwrap_or((Kind::Sites, key));
        if path.is_empty() || path.contains(' ') {
            return Err(format!("baseline line {line_no}: bad path {path:?}"));
        }
        if matches!(kind, Kind::TestOnly | Kind::ExternalRoot) && count != 1 {
            return Err(format!(
                "baseline line {line_no}: a {}line counts 1",
                kind.prefixes().0
            ));
        }
        if baseline
            .counts
            .insert((kind, path.to_string()), count)
            .is_some()
        {
            return Err(format!("baseline line {line_no}: duplicate {key}"));
        }
    }
    for ((kind, path), (count, _)) in &baseline.justifies {
        let current = baseline.counts.get(&(*kind, path.clone())).copied();
        if current != Some(*count) {
            return Err(format!(
                "stale justification for {path} ({}): it justifies {count}, the baseline has {}",
                kind.describe(),
                shown(*kind, current)
            ));
        }
    }
    Ok(baseline)
}

/// A count, or its absence (a file not in the baseline). An unreached file
/// is present even at zero, so absence is lower than any count.
type Present = Option<usize>;

fn shown(kind: Kind, count: Present) -> String {
    match (kind, count) {
        (_, Some(n)) => n.to_string(),
        (Kind::Unreached, None) => "absent".to_string(),
        (_, None) => "0".to_string(),
    }
}

/// Differences between two count maps, as (key, from, to) with from != to.
fn count_changes(from: &Counts, to: &Counts) -> Vec<((Kind, String), Present, Present)> {
    let keys: BTreeSet<&(Kind, String)> = from.keys().chain(to.keys()).collect();
    keys.into_iter()
        .filter_map(|key| {
            let a = from.get(key).copied();
            let b = to.get(key).copied();
            (a != b).then(|| (key.clone(), a, b))
        })
        .collect()
}

/// The head baseline's raises over the base baseline that refuse. A package's
/// `Outside` raise always refuses. A file in `outside` (outside its
/// package's unsafe module) is information, so its own raise is not judged
/// here. Every other raise must carry a justification for exactly the head
/// count.
fn unjustified_raises(base: &Baseline, head: &Baseline, outside: &BTreeSet<String>) -> Vec<String> {
    let outside_sum = |b: &Baseline| {
        b.counts
            .iter()
            .filter(|((k, _), _)| *k == Kind::Outside)
            .map(|(_, n)| n)
            .sum::<usize>()
    };
    let declared: BTreeMap<String, usize> =
        head.moved
            .iter()
            .fold(BTreeMap::new(), |mut m, (_, to, n)| {
                let e = m.entry(to.clone()).or_default();
                *e = e.checked_add(*n).unwrap_or(usize::MAX);
                m
            });
    let spent: BTreeMap<String, usize> =
        head.moved
            .iter()
            .fold(BTreeMap::new(), |mut m, (from, _, n)| {
                let e = m.entry(from.clone()).or_default();
                *e = e.checked_add(*n).unwrap_or(usize::MAX);
                m
            });
    let valid = outside_sum(head) <= outside_sum(base)
        && spent.iter().all(|(p, n)| {
            base.counts
                .get(&(Kind::Outside, p.clone()))
                .copied()
                .unwrap_or(0)
                .saturating_sub(
                    head.counts
                        .get(&(Kind::Outside, p.clone()))
                        .copied()
                        .unwrap_or(0),
                )
                >= *n
        });
    count_changes(&base.counts, &head.counts)
        .into_iter()
        .filter(|(_, from, to)| to > from)
        .filter(|((kind, path), _, _)| !(*kind == Kind::Sites && outside.contains(path)))
        .filter(|(key, from, to)| {
            (key.0 == Kind::Outside && !(valid && to.unwrap_or(0).saturating_sub(from.unwrap_or(0)) <= declared.get(&key.1).copied().unwrap_or(0))) || (key.0 != Kind::Outside && head.justifies.get(key).map(|(n, _)| *n) != *to)
        })
        .map(|((kind, path), from, to)| {
            let (from, to) = (shown(kind, from), shown(kind, to));
            if kind == Kind::Outside {
                format!(
                    "{path}: the package's {} raised from {from} to {to} over the base baseline; {OUTSIDE_RISE_FIX}",
                    kind.describe()
                )
            } else {
                format!(
                    "{path}: {} raised from {from} to {to} over the base baseline without a justify line",
                    kind.describe()
                )
            }
        })
        .collect()
}

// ----------------------------------------------------------------------- git

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|err| format!("git {}: {err}", args.join(" ")))?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|_| format!("git {}: output is not UTF-8", args.join(" ")))
}

/// The landing branch: the environment variable `var` when it is set, else
/// its line in the tracked ci/landing-branches.env. As every reader of that
/// file does, this refuses a missing, empty, repeated or malformed setting
/// (an empty variable included) rather than falling back to anything.
fn landing_branch(root: &Path, var: &str) -> Result<String, String> {
    resolve_branch(
        var,
        std::env::var_os(var),
        &root.join("ci/landing-branches.env"),
    )
}

/// [`landing_branch`] with the variable's value (`env`) given.
fn resolve_branch(var: &str, env: Option<OsString>, file: &Path) -> Result<String, String> {
    let (source, value) = match env {
        Some(value) => (
            format!("environment variable {var}"),
            value
                .into_string()
                .map_err(|_| format!("environment variable {var} is not UTF-8"))?,
        ),
        None => {
            let text = std::fs::read_to_string(file).map_err(|err| {
                format!(
                    "cannot read {}, and {var} is not set: {err}",
                    file.display()
                )
            })?;
            let value = setting_in(&text, var)
                .map_err(|err| format!("{}{err}", file.display()))?
                .ok_or_else(|| format!("{} does not set {var}", file.display()))?;
            (file.display().to_string(), value)
        }
    };
    if !is_branch_name(&value) {
        return Err(format!(
            "{source} gives {var} the value {value:?}, which is not a branch name"
        ));
    }
    Ok(value)
}

/// `key`'s value in a KEY=value settings file with `#` comments; every other
/// line must be a KEY=value line, and the key may appear once. Errors start
/// with the line's place, to follow the file's name.
fn setting_in(text: &str, key: &str) -> Result<Option<String>, String> {
    let mut found = None;
    for (index, raw) in text.split('\n').enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_key = |name: &str| {
            name.starts_with(|c: char| c.is_ascii_uppercase())
                && name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        };
        let Some((name, value)) = line.split_once('=').filter(|(name, _)| is_key(name)) else {
            return Err(format!(":{} is not a KEY=value line", index + 1));
        };
        if name == key && found.replace(value.to_string()).is_some() {
            return Err(format!(" sets {key} more than once"));
        }
    }
    Ok(found)
}

/// A git branch name the settings readers accept: components that start
/// alphanumeric, hold only alphanumerics, `.`, `_` and `-`, and do not end in
/// `.` or `.lock`, with no `..`.
fn is_branch_name(name: &str) -> bool {
    !name.contains("..")
        && name.split('/').all(|component| {
            component.starts_with(|c: char| c.is_ascii_alphanumeric())
                && !component.ends_with('.')
                && !component.ends_with(".lock")
                && component
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        })
}

// --------------------------------------------------------------------- main

const HELP: &str = "\
usage: unsafe-census.rs [OPTIONS] <report|check|write|compare-cargo-metadata>

  report                  print every file's sites by bucket
  check                   require the baseline to match the census exactly,
                          and with --base, every raise over the base baseline
                          to carry a justify line
  write                   rewrite the baseline from the census; a raise needs
                          --justify; a missing baseline needs --init
  compare-cargo-metadata  require the manifest-derived targets to equal
                          `cargo metadata`'s, for every workspace in the root
  compare-dep-info        run `cargo check` for every workspace and require
                          every source file rustc's dependency output lists
                          for a production target to be counted as production

options:
  --root PATH             repository root (default .)
  --baseline PATH         count file (default <root>/scripts/unsafe-baseline.txt)
  --scope PATH            scope list (default <root>/scripts/unsafe-scope.toml)
  --base REV|auto         check: compare against the baseline at REV; auto is the
                          merge-base of HEAD and origin/<landing branch>
  --base-file PATH        check: compare against this base baseline file
  --landing-var NAME      landing-branch variable for --base auto
                          (default REVERIE_LANDING_BRANCH)
  --justify PATH=REASON   write: justify raising PATH's site count
  --justify-allow PATH=REASON
                          write: justify raising PATH's allow(unsafe_code) count
  --justify-test-only KEY=REASON
                          write: justify a new test-only declaration, KEY being
                          guest:<package>:<bin> or package:<name>
  --justify-unreached PATH=REASON
                          write: justify a new file that no target reaches, or
                          more unsafe in one
  --justify-external-root DIR=REASON
                          write: justify a new external root, a directory that
                          holds another repository and so leaves this census
  --moved FROM=TO:N       write: move N outside sites between packages; check validates moved lines against the base
  --init                  write: create a missing baseline
  --exclude-dir DIR       leave DIR (relative to the root) out, as a workspace
                          exclude does; for a tree that holds directories its
                          export drops (repeatable)
  --cargo PATH            compare-cargo-metadata: the cargo to run (default cargo)
  --metadata-json PATH    compare-cargo-metadata: read this metadata instead
  --target-dir DIR        compare-dep-info: Cargo's target directory for its
                          check (default <root>/target/unsafe-census-dep-info)
  --check-target DIR=TRIPLE
                          compare-dep-info: check the workspace at DIR for
                          TRIPLE, for a workspace that builds only there
                          (repeatable)
  --dep-info FILE         compare-dep-info: read this rustc .d file instead of
                          running cargo (repeatable)
  --skip-workspace DIR=REASON
                          compare-dep-info: leave the workspace at DIR out,
                          printing REASON; the walk alone counts it
  --extra-pass DIR=CARGO_ARGS
                          compare-dep-info: also check the workspace at DIR
                          with these selection arguments in place of
                          --workspace (features, packages, --target)

notes:
  Every .rs file in the scanned tree that no target reaches is held per file,
  present even with no unsafe tokens: a new one refuses until
  --justify-unreached records it. This covers neither files outside the
  scanned tree (target and dot directories, workspace excludes,
  --exclude-dir) nor files that do not end in .rs; production code may not
  compile those, and the walk refuses the hiding shapes it knows. Untracked
  .rs files in a working tree count too, since the census reads the disk.
  A construct the census recognizes but cannot place (a non-literal include!;
  an out-of-line mod in a macro_rules! body, an include! fragment or any
  macro call; an include! or an inline module around the input
  in a macro_rules! body; include named without being called) refuses
  wherever it is reached, even from test code only; rewrite it with a
  literal path.
  --base auto needs a git checkout with origin/<landing branch> fetched; in a
  Sapling checkout give --base-file. The landing branch is the variable when
  it is set, else its line in ci/landing-branches.env; an empty, repeated or
  malformed setting refuses. Renaming a file that holds unsafe is a raise for
  the new path, so it needs a justify line.

exit status: 0 PASS, 1 REFUSE, 2 CHECKER ERROR
";

const PASS: u8 = 0;
const REFUSE: u8 = 1;

#[derive(Debug)]
enum BaseSpec {
    Rev(String),
    Auto,
    File(PathBuf),
}

#[derive(Debug)]
struct Args {
    command: String,
    root: PathBuf,
    baseline: Option<PathBuf>,
    test_only: Option<PathBuf>,
    base: Option<BaseSpec>,
    landing_var: String,
    justifies: Vec<(Kind, String, String)>,
    moved: Vec<(String, String, usize)>,
    init: bool,
    cargo: String,
    metadata_json: Option<PathBuf>,
    exclude_dirs: Vec<PathBuf>,
    /// compare-dep-info: read these rustc `.d` files instead of running
    /// `cargo check` (tests).
    dep_info: Vec<PathBuf>,
    /// compare-dep-info: the Cargo target directory for its `cargo check`.
    target_dir: Option<PathBuf>,
    /// compare-dep-info: workspace directories checked for another target
    /// triple than the host's (a workspace that only builds there).
    check_targets: BTreeMap<PathBuf, String>,
    /// compare-dep-info: workspace directories left out, each with its
    /// reason, which the output names.
    skip_workspaces: BTreeMap<PathBuf, String>,
    /// compare-dep-info: further `cargo check` passes of a workspace, each
    /// with its own selection arguments in place of `--workspace`.
    extra_passes: Vec<(PathBuf, Vec<String>)>,
}

fn parse_args(argv: &[String]) -> Result<Option<Args>, String> {
    let mut args = Args {
        command: String::new(),
        root: PathBuf::from("."),
        baseline: None,
        test_only: None,
        base: None,
        landing_var: "REVERIE_LANDING_BRANCH".to_string(),
        justifies: Vec::new(),
        moved: Vec::new(),
        init: false,
        cargo: "cargo".to_string(),
        metadata_json: None,
        exclude_dirs: Vec::new(),
        dep_info: Vec::new(),
        target_dir: None,
        check_targets: BTreeMap::new(),
        skip_workspaces: BTreeMap::new(),
        extra_passes: Vec::new(),
    };
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(None);
            }
            "--root" => args.root = PathBuf::from(value("--root")?),
            "--baseline" => args.baseline = Some(PathBuf::from(value("--baseline")?)),
            "--scope" => args.test_only = Some(PathBuf::from(value("--scope")?)),
            "--base" | "--base-file" if args.base.is_some() => {
                return Err("give one of --base and --base-file".to_string());
            }
            "--base" => {
                let rev = value("--base")?;
                args.base = Some(if rev == "auto" {
                    BaseSpec::Auto
                } else {
                    BaseSpec::Rev(rev)
                });
            }
            "--base-file" => args.base = Some(BaseSpec::File(PathBuf::from(value("--base-file")?))),
            "--landing-var" => args.landing_var = value("--landing-var")?,
            "--justify"
            | "--justify-allow"
            | "--justify-test-only"
            | "--justify-unreached"
            | "--justify-external-root" => {
                let kind = Kind::ALL
                    .into_iter()
                    .find(|kind| kind.justify_option() == Some(arg))
                    .expect("matched one of the kinds' options");
                let spec = value(arg)?;
                let (path, reason) = spec
                    .split_once('=')
                    .filter(|(p, r)| !p.is_empty() && !r.trim().is_empty())
                    .ok_or_else(|| format!("{arg} needs KEY=REASON, got {spec:?}"))?;
                args.justifies
                    .push((kind, path.to_string(), reason.trim().to_string()));
            }
            "--moved" => {
                let spec = value("--moved")?;
                let parsed = spec.split_once('=').and_then(|(from, rest)| {
                    rest.rsplit_once(':').and_then(|(to, n)| {
                        n.parse::<usize>()
                            .ok()
                            .map(|n| (from.to_string(), to.to_string(), n))
                    })
                });
                args.moved.push(
                    parsed
                        .filter(|(a, b, n)| !a.is_empty() && !b.is_empty() && *n > 0)
                        .ok_or_else(|| format!("--moved needs FROM=TO:N, got {spec:?}"))?,
                );
            }
            "--init" => args.init = true,
            "--exclude-dir" => args
                .exclude_dirs
                .push(PathBuf::from(value("--exclude-dir")?)),
            "--cargo" => args.cargo = value("--cargo")?,
            "--metadata-json" => {
                args.metadata_json = Some(PathBuf::from(value("--metadata-json")?))
            }
            "--dep-info" => args.dep_info.push(PathBuf::from(value("--dep-info")?)),
            "--target-dir" => args.target_dir = Some(PathBuf::from(value("--target-dir")?)),
            "--extra-pass" => {
                let spec = value("--extra-pass")?;
                let (dir, selection) = spec
                    .split_once('=')
                    .filter(|(d, s)| !d.is_empty() && !s.trim().is_empty())
                    .ok_or_else(|| format!("--extra-pass needs DIR=CARGO_ARGS, got {spec:?}"))?;
                args.extra_passes.push((
                    normalize(Path::new(dir)),
                    selection.split_whitespace().map(str::to_string).collect(),
                ));
            }
            "--skip-workspace" => {
                let spec = value("--skip-workspace")?;
                let (dir, reason) = spec
                    .split_once('=')
                    .filter(|(d, r)| !d.is_empty() && !r.trim().is_empty())
                    .ok_or_else(|| format!("--skip-workspace needs DIR=REASON, got {spec:?}"))?;
                args.skip_workspaces
                    .insert(normalize(Path::new(dir)), reason.trim().to_string());
            }
            "--check-target" => {
                let spec = value("--check-target")?;
                let (dir, triple) = spec
                    .split_once('=')
                    .filter(|(d, t)| !d.is_empty() && !t.is_empty())
                    .ok_or_else(|| format!("--check-target needs DIR=TRIPLE, got {spec:?}"))?;
                args.check_targets
                    .insert(normalize(Path::new(dir)), triple.to_string());
            }
            command @ ("report"
            | "check"
            | "write"
            | "compare-cargo-metadata"
            | "compare-dep-info")
                if args.command.is_empty() =>
            {
                args.command = command.to_string();
            }
            other => return Err(format!("unknown argument {other:?}\n{HELP}")),
        }
    }
    if args.command.is_empty() {
        return Err(format!("no command given\n{HELP}"));
    }
    let only = |ok: bool, what: &str| -> Result<(), String> {
        if ok {
            Ok(())
        } else {
            Err(format!("{what} does not apply to {}", args.command))
        }
    };
    only(
        args.base.is_none() || ["check", "write"].contains(&args.command.as_str()),
        "--base/--base-file",
    )?;
    only(
        (args.justifies.is_empty() && args.moved.is_empty() && !args.init)
            || args.command == "write",
        "--justify/--init",
    )?;
    only(
        args.metadata_json.is_none() || args.command == "compare-cargo-metadata",
        "--metadata-json",
    )?;
    only(
        (args.dep_info.is_empty()
            && args.target_dir.is_none()
            && args.check_targets.is_empty()
            && args.skip_workspaces.is_empty()
            && args.extra_passes.is_empty())
            || args.command == "compare-dep-info",
        "--dep-info/--target-dir/--check-target/--skip-workspace/--extra-pass",
    )?;
    Ok(Some(args))
}

/// The outcome of a command: PASS or REFUSE with its lines.
#[derive(Debug)]
struct Outcome {
    code: u8,
    lines: Vec<String>,
}

fn load_census(args: &Args) -> Result<Census, String> {
    let test_only_path = args
        .test_only
        .clone()
        .unwrap_or_else(|| args.root.join("scripts/unsafe-scope.toml"));
    let text = std::fs::read_to_string(&test_only_path)
        .map_err(|err| format!("scope list {}: {err}", test_only_path.display()))?;
    let test_only = parse_test_only(&text)?;
    let census = run_census(&args.root, &test_only, &args.exclude_dirs)?;
    if census.files.is_empty() {
        return Err(format!("no Rust files under {}", args.root.display()));
    }
    Ok(census)
}

fn census_summary(census: &Census, counts: &Counts) -> String {
    let reached = census
        .files
        .iter()
        .filter(|row| row.reach.is_some())
        .count();
    let production_files = counts.keys().filter(|(k, _)| *k == Kind::Sites).count();
    let sites: usize = counts
        .iter()
        .filter(|((k, _), _)| *k == Kind::Sites)
        .map(|(_, n)| n)
        .sum();
    format!(
        "census: {} packages, {} Rust files counted ({reached} reached by a target), \
         {sites} production unsafe tokens in {production_files} files",
        census.packages.len(),
        census.files.len()
    )
}

fn baseline_path(args: &Args) -> PathBuf {
    args.baseline
        .clone()
        .unwrap_or_else(|| args.root.join("scripts/unsafe-baseline.txt"))
}

fn run_check(args: &Args) -> Result<Outcome, String> {
    let census = load_census(args)?;
    let counts = measured_counts(&census);
    let path = baseline_path(args);
    let text = std::fs::read_to_string(&path)
        .map_err(|err| format!("baseline {}: {err}", path.display()))?;
    let baseline = parse_baseline(&text)?;
    let outside = outside_files(&census);
    let mut lines = vec![census_summary(&census, &counts)];
    let mut refusals = Vec::new();
    for ((kind, file), from, to) in count_changes(&baseline.counts, &counts) {
        let (from_shown, to_shown) = (shown(kind, from), shown(kind, to));
        refusals.push(if kind == Kind::Outside && to > from {
            format!(
                "REFUSE: {file}: the package's {} rose from {from_shown} to {to_shown}; {OUTSIDE_RISE_FIX}",
                kind.describe()
            )
        } else if kind == Kind::Sites && to > from && outside.contains(&file) {
            format!(
                "REFUSE: {file}: {} rose from {from_shown} to {to_shown} outside src/unsafe/, not yet recorded; run write (its package's outside line is the ceiling)",
                kind.describe()
            )
        } else if kind == Kind::Unreached && from.is_none() {
            format!(
                "REFUSE: {file}: a new file that no target reaches ({to_shown} unsafe tokens). If it is compiled, the census does not see how; declare its module with a literal path. Otherwise record it with write --justify-unreached {file}=<reason> for the seat to judge"
            )
        } else if kind == Kind::Unreached && to.is_none() {
            format!("REFUSE: {file}: a file the baseline holds as unreached is gone or now reached, not yet locked in; run write")
        } else if kind == Kind::TestOnly && to > from {
            format!(
                "REFUSE: {file}: a new test-only declaration, which moves code out of production; record it with write --justify-test-only {file}=<reason> for the seat to judge"
            )
        } else if kind == Kind::TestOnly {
            format!("REFUSE: {file}: a test-only declaration was removed, not yet locked in; run write")
        } else if let (true, Some(option)) = (to > from, kind.justify_option()) {
            format!(
                "REFUSE: {file}: {} rose from {from_shown} to {to_shown}; reduce it, or raise the baseline with write {option} for the seat to judge",
                kind.describe()
            )
        } else {
            format!(
                "REFUSE: {file}: {} fell from {from_shown} to {to_shown}, not yet locked in; run write",
                kind.describe()
            )
        });
    }
    for (kind, file) in baseline.justifies.keys() {
        if *kind == Kind::Sites && outside.contains(file) {
            refusals.push(format!(
                "REFUSE: {file}: a justify line on a file outside src/unsafe/, where its package's outside line is the ceiling; run write to drop it"
            ));
        }
    }
    if refusals.is_empty() && render_baseline(&census, &counts, &baseline) != text {
        refusals.push(
            "REFUSE: the baseline's text differs from what write produces (its header, order, spacing or totals); run write"
                .to_string(),
        );
    }
    match &args.base {
        None => lines.push("BASE: skipped: no --base or --base-file given".to_string()),
        Some(spec) => {
            let (base_text, name) = match spec {
                BaseSpec::File(file) => (
                    Some(
                        std::fs::read_to_string(file)
                            .map_err(|err| format!("base baseline {}: {err}", file.display()))?,
                    ),
                    file.display().to_string(),
                ),
                BaseSpec::Rev(rev) => (show_baseline(args, rev)?, rev.clone()),
                BaseSpec::Auto => {
                    let landing =
                        format!("origin/{}", landing_branch(&args.root, &args.landing_var)?);
                    let merge_base =
                        git(&args.root, &["merge-base", "HEAD", &landing]).map_err(|err| {
                            format!(
                                "no base: cannot find the merge-base of HEAD and {landing} ({err})"
                            )
                        })?;
                    let rev = merge_base.trim().to_string();
                    (
                        show_baseline(args, &rev)?,
                        format!("{rev} (merge-base with {landing})"),
                    )
                }
            };
            // Only a base from before the baseline existed lacks it; every
            // later base has one, and a head without one is an error above.
            let Some(base_text) = base_text else {
                lines.push(format!(
                    "BASE: {name} has no baseline yet (it predates the ratchet); nothing to compare"
                ));
                return Ok(finish(lines, refusals, &path));
            };
            let base =
                parse_baseline(&base_text).map_err(|err| format!("base baseline {name}: {err}"))?;
            let raises = unjustified_raises(&base, &baseline, &outside);
            lines.push(format!("BASE: compared against {name}"));
            refusals.extend(raises.into_iter().map(|r| format!("REFUSE: {r}")));
        }
    }
    Ok(finish(lines, refusals, &path))
}

fn finish(mut lines: Vec<String>, refusals: Vec<String>, path: &Path) -> Outcome {
    let code = if refusals.is_empty() {
        lines.push(format!("PASS: the census matches {}", path.display()));
        PASS
    } else {
        lines.extend(refusals);
        REFUSE
    };
    Outcome { code, lines }
}

/// The baseline file at a git revision, at the same path relative to the
/// repository's top level; `None` if the revision exists but has no such
/// file.
fn show_baseline(args: &Args, rev: &str) -> Result<Option<String>, String> {
    git(
        &args.root,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ],
    )
    .map_err(|err| format!("base revision {rev}: {err}"))?;
    let top = PathBuf::from(git(&args.root, &["rev-parse", "--show-toplevel"])?.trim());
    let path = baseline_path(args);
    let absolute = std::fs::canonicalize(&path)
        .or_else(|_| {
            std::fs::canonicalize(&args.root)
                .map(|r| r.join(path.strip_prefix(&args.root).unwrap_or(&path)))
        })
        .map_err(|err| format!("baseline {}: {err}", path.display()))?;
    let relative = absolute.strip_prefix(&top).map_err(|_| {
        format!(
            "{} is outside the git tree {}",
            path.display(),
            top.display()
        )
    })?;
    let object = format!("{rev}:{}", relative.display());
    if git(&args.root, &["cat-file", "-e", &object]).is_err() {
        return Ok(None);
    }
    git(&args.root, &["show", &object]).map(Some)
}

fn run_write(args: &Args) -> Result<Outcome, String> {
    let census = load_census(args)?;
    let counts = measured_counts(&census);
    let path = baseline_path(args);
    if args.init {
        let exists = match &args.base {
            Some(BaseSpec::File(file)) => file.exists(),
            Some(BaseSpec::Rev(rev)) => show_baseline(args, rev)?.is_some(),
            Some(BaseSpec::Auto) => {
                let landing = format!("origin/{}", landing_branch(&args.root, &args.landing_var)?);
                let rev = git(&args.root, &["merge-base", "HEAD", &landing])?;
                show_baseline(args, rev.trim())?.is_some()
            }
            None => false,
        };
        if exists {
            return Err("--init: a baseline exists at the base".into());
        }
    }
    let old = match std::fs::read_to_string(&path) {
        Ok(_) if args.init => {
            return Err(format!("--init: {} already exists", path.display()));
        }
        Ok(text) => parse_baseline(&text)?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && args.init => Baseline::default(),
        Err(err) => {
            return Err(format!(
                "baseline {}: {err} (creating one needs --init)",
                path.display()
            ));
        }
    };
    let mut given: BTreeMap<(Kind, String), String> = BTreeMap::new();
    for (kind, file, reason) in &args.justifies {
        given.insert((*kind, file.clone()), reason.clone());
    }
    // The writer records moved lines, and check validates them against the base.
    let mut spent: BTreeMap<String, usize> = BTreeMap::new();
    let mut received: BTreeMap<String, usize> = BTreeMap::new();
    for (from, to, n) in &args.moved {
        if from == to {
            return Err(format!("--moved {from}={to}:{n}: packages are the same"));
        }
        if !counts.contains_key(&(Kind::Outside, to.clone())) {
            return Err(format!(
                "--moved {from}={to}:{n}: no destination package {to}"
            ));
        }
        let e = spent.entry(from.clone()).or_default();
        *e = e.checked_add(*n).ok_or("--moved overflow")?;
        let e = received.entry(to.clone()).or_default();
        *e = e.checked_add(*n).ok_or("--moved overflow")?;
    }
    for (from, n) in &spent {
        let old_n = old
            .counts
            .get(&(Kind::Outside, from.clone()))
            .copied()
            .unwrap_or(0);
        let new_n = counts
            .get(&(Kind::Outside, from.clone()))
            .copied()
            .unwrap_or(0);
        if old_n.saturating_sub(new_n) < *n {
            return Err(format!(
                "--moved {from}: {from} fell by {}, not {n}",
                old_n.saturating_sub(new_n)
            ));
        }
    }
    for (to, n) in &received {
        let old_n = old
            .counts
            .get(&(Kind::Outside, to.clone()))
            .copied()
            .unwrap_or(0);
        let new_n = counts
            .get(&(Kind::Outside, to.clone()))
            .copied()
            .unwrap_or(0);
        if new_n.saturating_sub(old_n) > *n {
            return Err(format!(
                "--moved {to}: {to} rose by {}, more than {n}",
                new_n.saturating_sub(old_n)
            ));
        }
    }
    let outside = outside_files(&census);
    let mut justifies = BTreeMap::new();
    let mut lines = vec![census_summary(&census, &counts)];
    for (key, &count) in &counts {
        let before = old.counts.get(key).copied();
        if key.0 == Kind::Outside {
            if Some(count) > before
                && !args.init
                && !args.moved.iter().any(|(_, to, _)| to == &key.1)
            {
                return Err(format!(
                    "{}: the package's {} rose from {} to {count}; {OUTSIDE_RISE_FIX}",
                    key.1,
                    key.0.describe(),
                    shown(key.0, before)
                ));
            }
            continue;
        }
        if key.0 == Kind::Sites && outside.contains(&key.1) {
            // Information: written as measured, with no justify line.
            if given.remove(key).is_some() {
                return Err(format!(
                    "{}: --justify given for a file outside src/unsafe/; its package's outside line is the ceiling, and no justify line applies",
                    key.1
                ));
            }
            continue;
        }
        let kept = old.justifies.get(key).filter(|(n, _)| *n == count);
        if let Some(reason) = given.remove(key) {
            if Some(count) <= before && !args.init {
                return Err(format!(
                    "{}: --justify given, but its {} did not rise ({} to {count})",
                    key.1,
                    key.0.describe(),
                    shown(key.0, before)
                ));
            }
            justifies.insert(key.clone(), (count, reason));
        } else if let Some(kept) = kept {
            justifies.insert(key.clone(), kept.clone());
        } else if Some(count) > before && !args.init {
            return Err(format!(
                "{}: {} rose from {} to {count}; refusing to write without {} {}=<reason>",
                key.1,
                key.0.describe(),
                shown(key.0, before),
                key.0.justify_option().unwrap_or_default(),
                key.1
            ));
        }
    }
    if let Some(((_, file), _)) = given.into_iter().next() {
        return Err(format!("--justify {file}: no such counted file"));
    }
    let baseline = Baseline {
        counts: counts.clone(),
        justifies,
        totals: old.totals,
        moved: args.moved.clone(),
    };
    let text = render_baseline(&census, &counts, &baseline);
    std::fs::write(&path, &text).map_err(|err| format!("{}: {err}", path.display()))?;
    for ((kind, file), from, to) in count_changes(&old.counts, &counts) {
        lines.push(format!(
            "{file}: {} {} -> {}",
            kind.describe(),
            shown(kind, from),
            shown(kind, to)
        ));
    }
    lines.push(format!("wrote {}", path.display()));
    Ok(Outcome { code: PASS, lines })
}

// ------------------------------------------------- cargo metadata comparison

/// One target as (package, kind, name, root file relative to the root).
type TargetKey = (String, &'static str, String, String);

fn census_targets(census: &Census) -> BTreeSet<TargetKey> {
    census
        .packages
        .iter()
        .flat_map(|p| {
            p.targets.iter().map(move |t| {
                (
                    p.name.clone(),
                    t.kind.name(),
                    t.name.clone(),
                    normalize(&p.dir.join(&t.root)).display().to_string(),
                )
            })
        })
        .collect()
}

fn metadata_kind(kinds: &[serde_json::Value]) -> Result<&'static str, String> {
    let kind = kinds
        .first()
        .and_then(|k| k.as_str())
        .ok_or("cargo metadata: a target without a kind")?;
    Ok(match kind {
        "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro" => "lib",
        "bin" => "bin",
        "custom-build" => "build-script",
        "test" => "test",
        "bench" => "bench",
        "example" => "example",
        other => return Err(format!("cargo metadata: unknown target kind {other}")),
    })
}

/// The targets in one `cargo metadata --no-deps` document, for packages
/// under the root.
fn metadata_targets(root: &Path, json: &str) -> Result<BTreeSet<TargetKey>, String> {
    let root = std::fs::canonicalize(root).map_err(|err| format!("{}: {err}", root.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|err| format!("cargo metadata: {err}"))?;
    let packages = value["packages"]
        .as_array()
        .ok_or("cargo metadata: no packages array")?;
    let mut out = BTreeSet::new();
    for package in packages {
        let name = package["name"]
            .as_str()
            .ok_or("cargo metadata: a package without a name")?;
        for target in package["targets"].as_array().into_iter().flatten() {
            let kind = metadata_kind(target["kind"].as_array().map_or(&[][..], |v| v))?;
            let target_name = target["name"]
                .as_str()
                .ok_or("cargo metadata: a target without a name")?;
            let src = target["src_path"]
                .as_str()
                .ok_or("cargo metadata: a target without a src_path")?;
            let src = Path::new(src);
            let src = std::fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());
            let relative = src.strip_prefix(&root).map_err(|_| {
                format!(
                    "cargo metadata: {} is outside {}",
                    src.display(),
                    root.display()
                )
            })?;
            out.insert((
                name.to_string(),
                kind,
                target_name.to_string(),
                relative.display().to_string(),
            ));
        }
    }
    Ok(out)
}

fn run_compare_metadata(args: &Args) -> Result<Outcome, String> {
    let census = load_census(args)?;
    let mine = census_targets(&census);
    let mut theirs = BTreeSet::new();
    let documents = match &args.metadata_json {
        Some(path) => vec![
            std::fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))?,
        ],
        None => {
            // Every workspace root and every package outside a workspace runs
            // its own `cargo metadata`.
            let mut roots: Vec<PathBuf> = workspace_roots(&args.root, &census)?;
            roots.sort();
            roots
                .iter()
                .map(|dir| cargo_metadata(&args.cargo, &args.root.join(dir).join("Cargo.toml")))
                .collect::<Result<_, _>>()?
        }
    };
    for document in &documents {
        theirs.extend(metadata_targets(&args.root, document)?);
    }
    let mut lines = vec![format!(
        "compare-cargo-metadata: {} targets from the manifests, {} from cargo metadata",
        mine.len(),
        theirs.len()
    )];
    let missing: Vec<&TargetKey> = theirs.difference(&mine).collect();
    let extra: Vec<&TargetKey> = mine.difference(&theirs).collect();
    for (package, kind, name, root) in &missing {
        lines.push(format!(
            "REFUSE: cargo has {kind} {name} of {package} ({root}); the census does not"
        ));
    }
    for (package, kind, name, root) in &extra {
        lines.push(format!(
            "REFUSE: the census has {kind} {name} of {package} ({root}); cargo does not"
        ));
    }
    if mine.is_empty() {
        lines.push("REFUSE: no targets compared".to_string());
    }
    let code = if lines.len() == 1 {
        lines.push("PASS: every target agrees".to_string());
        PASS
    } else {
        REFUSE
    };
    Ok(Outcome { code, lines })
}

/// Directories whose manifest `cargo metadata` must run on: workspace roots,
/// and packages that are in no workspace.
fn workspace_roots(root: &Path, census: &Census) -> Result<Vec<PathBuf>, String> {
    let mut roots = BTreeSet::new();
    let mut members: BTreeSet<PathBuf> = BTreeSet::new();
    for package in &census.packages {
        let text = std::fs::read_to_string(root.join(&package.dir).join("Cargo.toml"))
            .map_err(|err| format!("{}: {err}", package.dir.display()))?;
        let manifest: toml::Value = parse_toml(&text)
            .map_err(|err| format!("{}/Cargo.toml: {err}", package.dir.display()))?;
        if manifest.get("workspace").is_some() {
            roots.insert(package.dir.clone());
        }
    }
    // Virtual workspace roots have no [package], so look for them directly.
    let (_, manifests) = walk(root, &census.excluded_dirs)?;
    for manifest in manifests {
        let dir = manifest.parent().unwrap_or(Path::new("")).to_path_buf();
        let text = std::fs::read_to_string(root.join(&manifest))
            .map_err(|err| format!("{}: {err}", manifest.display()))?;
        let value: toml::Value =
            parse_toml(&text).map_err(|err| format!("{}: {err}", manifest.display()))?;
        if let Some(list) = value
            .get("workspace")
            .and_then(|w| w.get("members"))
            .and_then(|m| m.as_array())
        {
            if census.packages.iter().any(|p| p.dir.starts_with(&dir)) {
                roots.insert(dir.clone());
            }
            for member in list.iter().filter_map(|m| m.as_str()) {
                members.insert(normalize(&dir.join(member)));
            }
        }
    }
    for package in &census.packages {
        let in_workspace = roots
            .iter()
            .any(|r| package.dir.starts_with(r) && r != &package.dir)
            || roots.contains(&package.dir)
            || members.contains(&package.dir);
        if !in_workspace {
            roots.insert(package.dir.clone());
        }
    }
    Ok(roots.into_iter().collect())
}

fn cargo_metadata(cargo: &str, manifest: &Path) -> Result<String, String> {
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
            "--manifest-path",
        ])
        .arg(manifest)
        .output()
        .map_err(|err| format!("{cargo} metadata: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "{cargo} metadata --manifest-path {}: {}",
            manifest.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| "cargo metadata: output is not UTF-8".to_string())
}

/// The paths a rustc dependency-info (`.d`) file lists as prerequisites, as
/// written (relative paths are relative to the directory Cargo ran rustc
/// in). The format is Make's: `target: dep dep ...`, with spaces inside a path
/// escaped as `\ `, `$` doubled, and `#` comment lines.
fn parse_dep_info(text: &str) -> Vec<PathBuf> {
    let mut deps = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        let mut chars = line.chars().peekable();
        let mut current = String::new();
        let mut words = Vec::new();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next() {
                    Some(next) => current.push(next),
                    None => current.push('\\'),
                },
                '$' if chars.peek() == Some(&'$') => {
                    chars.next();
                    current.push('$');
                }
                ' ' | '\t' => {
                    if !current.is_empty() {
                        words.push(std::mem::take(&mut current));
                    }
                }
                _ => current.push(c),
            }
        }
        if !current.is_empty() {
            words.push(current);
        }
        // The first word is the target, ending in ':'; the rest are its
        // prerequisites. A rule with no prerequisites lists nothing.
        let Some(first) = words.first() else {
            continue;
        };
        if !first.ends_with(':') {
            continue;
        }
        deps.extend(words.into_iter().skip(1).map(PathBuf::from));
    }
    deps
}

/// One production target's rustc dependency-info file, with a label for
/// refusals.
struct DepInfo {
    label: String,
    kind: String,
    file: PathBuf,
    /// The directory Cargo ran rustc in, for relative paths.
    cwd: PathBuf,
}

/// The production target kinds: libraries, bins and build scripts.
const PRODUCTION_KINDS: [&str; 8] = [
    "lib",
    "rlib",
    "dylib",
    "cdylib",
    "staticlib",
    "proc-macro",
    "bin",
    "custom-build",
];

/// The dependency-info file rustc wrote for one artifact: beside an output,
/// named by its stem with or without a `lib` prefix; for a build script, whose
/// output Cargo renames, the one `build_script_build-<hash>.d` in its build
/// directory.
fn artifact_dep_info(outputs: &[&Path], build_script: bool) -> Option<PathBuf> {
    for output in outputs {
        let stem = output
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let parent = output.parent().unwrap_or(Path::new(""));
        for candidate in [stem, stem.strip_prefix("lib").unwrap_or(stem)] {
            let file = parent.join(format!("{candidate}.d"));
            if file.is_file() {
                return Some(file);
            }
        }
    }
    if build_script {
        for output in outputs {
            let Some(Ok(entries)) = output.parent().map(std::fs::read_dir) else {
                continue;
            };
            let mut matches: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("build_script_build-") && n.ends_with(".d"))
                })
                .collect();
            if matches.len() == 1 {
                return matches.pop();
            }
        }
    }
    None
}

/// Runs `cargo check --locked` for one workspace (or lone package) and
/// returns the dependency-info files of its production targets (libraries,
/// bins and build scripts of the census's packages, not built for tests,
/// leaving out test-only packages and test-guest bins), and the label of
/// every production target whose file it could not find.
/// A crate rustc built whose manifest belongs to no counted package, when
/// it sits under the root and outside every declared external root. A
/// registry or git dependency sits outside the root, so it isn't here.
fn uncounted_artifact(manifest: Option<&Path>, root: &Path, census: &Census) -> Option<String> {
    manifest
        .and_then(|m| m.strip_prefix(root).ok())
        .map(normalize)
        .filter(|r| !census.external_roots.iter().any(|e| r.starts_with(e)))
        .map(|relative| {
            format!(
                "rustc builds the crate at {} for a production build, and the census \
                 counts no package there",
                relative.display()
            )
        })
}

fn cargo_check_dep_info(
    cargo: &str,
    root: &Path,
    dir: &Path,
    target_dir: &Path,
    triple: Option<&str>,
    selection: &[String],
    census: &Census,
) -> Result<(Vec<DepInfo>, Vec<String>), String> {
    let pass = if selection == ["--workspace"] {
        String::new()
    } else {
        format!(" (pass: {})", selection.join(" "))
    };
    let manifest = root.join(dir).join("Cargo.toml");
    let mut command = Command::new(cargo);
    // In the workspace, so its own .cargo/config applies, as for a build. The
    // caller's rustflags are dropped: Cargo would use them in place of the
    // config's, and validation's `-D warnings` would fail this check on lints,
    // which don't change the files rustc compiles.
    command.current_dir(root.join(dir));
    command.env_remove("RUSTFLAGS");
    command.env_remove("CARGO_ENCODED_RUSTFLAGS");
    command.args(["check", "--locked", "--offline", "--message-format", "json"]);
    command.args(selection);
    if let Some(triple) = triple {
        command.args(["--target", triple]);
    }
    let output = command
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--target-dir")
        .arg(target_dir)
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|err| format!("{cargo} check: {err}"))?;
    let stdout = String::from_utf8(output.stdout)
        .map_err(|_| "cargo check: output is not UTF-8".to_string())?;
    if !output.status.success() {
        // The compiler's own errors are JSON on stdout; show them rendered.
        let errors: Vec<String> = stdout
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|m| m["reason"] == "compiler-message" && m["message"]["level"] == "error")
            .filter_map(|m| m["message"]["rendered"].as_str().map(str::to_string))
            .take(5)
            .collect();
        return Err(format!(
            "{cargo} check --locked {}{} --manifest-path {} failed; a workspace that builds only \
             for another target needs --check-target DIR=TRIPLE:\n{}",
            selection.join(" "),
            triple.map(|t| format!(" --target {t}")).unwrap_or_default(),
            manifest.display(),
            errors.join("")
        ));
    }
    let packages: BTreeMap<PathBuf, &str> = census
        .packages
        .iter()
        .map(|p| (root.join(&p.dir).join("Cargo.toml"), p.name.as_str()))
        .collect();
    // Cargo runs rustc in the workspace root, so a relative path in a
    // dependency-info file is relative to it (other paths are absolute).
    let cwd = root.join(dir);
    let mut found: Vec<DepInfo> = Vec::new();
    let mut missing = Vec::new();
    let mut uncounted: BTreeSet<String> = BTreeSet::new();
    for line in stdout.lines().filter(|l| l.starts_with('{')) {
        let message: serde_json::Value =
            serde_json::from_str(line).map_err(|err| format!("cargo check JSON: {err}"))?;
        if message["reason"] != "compiler-artifact" || message["profile"]["test"] != false {
            continue;
        }
        let manifest_path = message["manifest_path"].as_str().map(Path::new);
        let Some(package) = manifest_path.and_then(|m| packages.get(m)) else {
            // The compiler decides the file set, so it also decides which
            // crates it built. A dependency from a registry or a git checkout
            // sits outside the root, and a declared external root belongs to
            // another repository's census; anything else under the root is a
            // crate this census doesn't count, whatever the walk thought of
            // its directory. The manifest check refuses a path dependency
            // like that before Cargo runs, and this is the backstop for a
            // route the manifests don't spell out.
            uncounted.extend(uncounted_artifact(manifest_path, root, census));
            continue;
        };
        let name = message["target"]["name"].as_str().unwrap_or_default();
        let kinds: Vec<&str> = message["target"]["kind"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|k| k.as_str())
            .collect();
        let Some(kind) = kinds.iter().find(|k| PRODUCTION_KINDS.contains(k)) else {
            continue;
        };
        let guest = *kind == "bin"
            && census
                .test_only_keys
                .contains(&format!("guest:{package}:{name}"));
        let test_package = census
            .test_only_keys
            .contains(&format!("package:{package}"));
        if guest || test_package {
            continue;
        }
        let label = format!("{kind} {name} of {package}{pass}");
        let outputs: Vec<&Path> = message["filenames"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| f.as_str().map(Path::new))
            .collect();
        match artifact_dep_info(&outputs, *kind == "custom-build") {
            Some(file) if found.iter().any(|d| d.file == file) => {}
            Some(file) => found.push(DepInfo {
                label,
                kind: kind.to_string(),
                file,
                cwd: cwd.clone(),
            }),
            None => missing.push(label),
        }
    }
    missing.extend(uncounted);
    Ok((found, missing))
}

/// Rust code in a file that is not `.rs`, counted as rustc would compile it:
/// as a whole file, else as block statements (which take in an expression,
/// as a block's tail). Prose that merely mentions the word parses as neither.
fn non_rust_file_unsafe_tokens(source: &str) -> usize {
    if let Ok(file) = syn::parse_file(source) {
        return count_unsafe_tokens(file.to_token_stream());
    }
    if let Ok(block) = syn::parse_str::<syn::Block>(&format!("{{\n{source}\n}}")) {
        return count_unsafe_tokens(block.to_token_stream());
    }
    0
}

/// The compiler as the authority on which files a production build compiles.
/// For every workspace (one left out only by `--skip-workspace`, with its
/// reason printed), `cargo check --locked` runs with default features and no
/// tests, for the host or the `--check-target` triple. Then:
/// - a production target whose dependency-info file is not found refuses;
/// - every source file rustc lists for a production target must be one the
///   census counts as production, except files under the check's own target
///   directory (generated code);
/// - a listed file outside the root, or in a directory the census treats as
///   doesn't scan, refuses;
/// - a listed file that is not `.rs` must hold no Rust code with an `unsafe`
///   token, since the census cannot count it.
/// Path attributes, `cfg_attr`, macros and raw identifiers need no modelling
/// here: rustc has already resolved them.
fn run_compare_dep_info(args: &Args) -> Result<Outcome, String> {
    let census = load_census(args)?;
    let root = std::fs::canonicalize(&args.root)
        .map_err(|err| format!("{}: {err}", args.root.display()))?;
    let target_dir = match &args.target_dir {
        Some(dir) => dir.clone(),
        None => root.join("target").join("unsafe-census-dep-info"),
    };
    let mut lines = Vec::new();
    let mut missing = Vec::new();
    let dep_infos: Vec<DepInfo> = if args.dep_info.is_empty() {
        let mut roots = workspace_roots(&args.root, &census)?;
        roots.sort();
        for (option, dirs) in [
            (
                "--check-target",
                args.check_targets.keys().collect::<Vec<_>>(),
            ),
            ("--skip-workspace", args.skip_workspaces.keys().collect()),
            (
                "--extra-pass",
                args.extra_passes.iter().map(|(d, _)| d).collect(),
            ),
        ] {
            if let Some(stray) = dirs.into_iter().find(|d| !roots.contains(d)) {
                return Err(format!(
                    "{option} names {}, which is not a workspace or lone package root",
                    stray.display()
                ));
            }
        }
        let mut all = Vec::new();
        for dir in &roots {
            if let Some(reason) = args.skip_workspaces.get(dir) {
                lines.push(format!(
                    "skipped workspace {}: {reason} (the walk alone counts it)",
                    dir.display()
                ));
                continue;
            }
            let workspace = vec!["--workspace".to_string()];
            let mut passes = vec![(&workspace, args.check_targets.get(dir).map(String::as_str))];
            passes.extend(
                args.extra_passes
                    .iter()
                    .filter(|(d, _)| d == dir)
                    .map(|(_, selection)| (selection, None)),
            );
            for (selection, triple) in passes {
                let (found, not_found) = cargo_check_dep_info(
                    &args.cargo,
                    &root,
                    dir,
                    &target_dir,
                    triple,
                    selection,
                    &census,
                )?;
                all.extend(found);
                missing.extend(not_found);
            }
        }
        all
    } else {
        args.dep_info
            .iter()
            .map(|file| DepInfo {
                label: file.display().to_string(),
                kind: "given".to_string(),
                file: file.clone(),
                cwd: root.clone(),
            })
            .collect()
    };
    let target_dir = std::fs::canonicalize(&target_dir).unwrap_or(target_dir);
    let bucket_of: BTreeMap<&Path, Option<Bucket>> = census
        .files
        .iter()
        .map(|row| (row.path.as_path(), row.reach.map(|r| r.bucket)))
        .collect();
    let mut refusals = Vec::new();
    let mut compiled: BTreeMap<PathBuf, String> = BTreeMap::new();
    for dep_info in &dep_infos {
        let text = std::fs::read_to_string(&dep_info.file)
            .map_err(|err| format!("{}: {err}", dep_info.file.display()))?;
        for dep in parse_dep_info(&text) {
            let absolute = dep_info.cwd.join(&dep);
            let absolute = std::fs::canonicalize(&absolute).unwrap_or(absolute);
            if absolute.starts_with(&target_dir) {
                continue;
            }
            let label = &dep_info.label;
            let Ok(relative) = absolute.strip_prefix(&root) else {
                refusals.push(format!(
                    "REFUSE: rustc compiles {} for {label} (a production build), outside the scanned root",
                    absolute.display()
                ));
                continue;
            };
            let relative = normalize(relative);
            if census.excluded_dirs.iter().any(|e| relative.starts_with(e)) {
                refusals.push(format!(
                    "REFUSE: rustc compiles {} for {label} (a production build), in a directory the census does not scan",
                    relative.display()
                ));
                continue;
            }
            compiled.entry(relative).or_insert_with(|| label.clone());
        }
    }
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for dep_info in &dep_infos {
        *kinds.entry(dep_info.kind.as_str()).or_default() += 1;
    }
    let kinds: Vec<String> = kinds.iter().map(|(k, n)| format!("{k} {n}")).collect();
    lines.insert(
        0,
        format!(
            "compare-dep-info: {} production targets ({}), {} source files under the root",
            dep_infos.len(),
            kinds.join(", "),
            compiled.len()
        ),
    );
    for label in &missing {
        refusals.push(if label.starts_with("rustc builds") {
            format!("REFUSE: {label}")
        } else {
            format!("REFUSE: no rustc dependency-info file found for {label}, a production target")
        });
    }
    for (file, label) in &compiled {
        if file.extension().is_some_and(|e| e == "rs") {
            match bucket_of.get(file.as_path()) {
                Some(Some(Bucket::Production)) => {}
                Some(bucket) => refusals.push(format!(
                    "REFUSE: rustc compiles {} for {label} (a production build), but the census counts it as {}",
                    file.display(),
                    bucket.map_or("unreached", Bucket::name)
                )),
                None => refusals.push(format!(
                    "REFUSE: rustc compiles {} for {label} (a production build), a file the census does not scan",
                    file.display()
                )),
            }
        } else if let Ok(source) = std::fs::read_to_string(root.join(file)) {
            let unsafe_tokens = non_rust_file_unsafe_tokens(&source);
            if unsafe_tokens > 0 {
                refusals.push(format!(
                    "REFUSE: rustc compiles {} for {label} (a production build): Rust code with {unsafe_tokens} unsafe tokens in a file that is not .rs, which the census cannot count",
                    file.display()
                ));
            }
        }
    }
    if dep_infos.is_empty() {
        refusals.push("REFUSE: no production dependency-info to compare".to_string());
    }
    let code = if refusals.is_empty() {
        lines.push(
            "PASS: every production file rustc compiles is counted as production".to_string(),
        );
        PASS
    } else {
        lines.extend(refusals);
        REFUSE
    };
    Ok(Outcome { code, lines })
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&argv) {
        Ok(Some(args)) => args,
        Ok(None) => return ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("CHECKER ERROR: {err}");
            return ExitCode::from(CHECKER_ERROR);
        }
    };
    if let Err(err) = negative_controls() {
        eprintln!("CHECKER ERROR: {err}");
        return ExitCode::from(CHECKER_ERROR);
    }
    let outcome = match args.command.as_str() {
        "report" => load_census(&args).map(|census| {
            print!("{}", render_report(&census));
            Outcome {
                code: PASS,
                lines: vec![census_summary(&census, &measured_counts(&census))],
            }
        }),
        "check" => run_check(&args),
        "write" => run_write(&args),
        "compare-dep-info" => run_compare_dep_info(&args),
        _ => run_compare_metadata(&args),
    };
    match outcome {
        Ok(outcome) => {
            for line in &outcome.lines {
                if args.command == "report" {
                    eprintln!("{line}");
                } else {
                    println!("{line}");
                }
            }
            ExitCode::from(outcome.code)
        }
        Err(err) => {
            eprintln!("CHECKER ERROR: {err}");
            ExitCode::from(CHECKER_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    use super::*;

    /// A throwaway repository tree under the system temporary directory.
    struct Tree(PathBuf);

    impl Tree {
        fn new(files: &[(&str, &str)]) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "unsafe-census-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            for (path, text) in files {
                let path = dir.join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            Tree(dir)
        }

        /// The census with no test-only declarations.
        fn census(&self) -> Result<BTreeMap<String, usize>, String> {
            self.census_with("")
        }

        /// The census with a test-only list given as TOML text.
        fn census_with(&self, test_only: &str) -> Result<BTreeMap<String, usize>, String> {
            let test_only = parse_test_only(test_only)?;
            let census = run_census(&self.0, &test_only, &[])?;
            let mut out = BTreeMap::new();
            for row in &census.files {
                for (bucket, count) in row.buckets() {
                    out.insert(format!("{} {}", row.path.display(), bucket.name()), count);
                }
            }
            for (from, to) in &census.external {
                out.insert(
                    format!("{} external from {}", to.display(), from.display()),
                    0,
                );
            }
            Ok(out)
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const PACKAGE: &str = "[package]\nname = \"p\"\nversion = \"0.1.0\"\n";
    const BLOCK: &str = "fn f() { unsafe {} }\n";

    fn expect(rows: &[(&str, usize)]) -> BTreeMap<String, usize> {
        rows.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    #[test]
    fn negative_controls_pass() {
        negative_controls().unwrap();
    }

    #[test]
    fn modules_resolve_by_cargo_rules_and_test_scope_follows_declarations() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            (
                "p/src/lib.rs",
                "mod a;\nmod d;\n#[path = \"elsewhere/e.rs\"] mod e;\n#[cfg(test)] mod t;\nmod inline { mod g; }\n",
            ),
            ("p/src/a.rs", "mod b;\nfn f() { unsafe {} }\n"),
            ("p/src/a/b.rs", BLOCK),
            ("p/src/d/mod.rs", "mod c;\n"),
            ("p/src/d/c.rs", BLOCK),
            ("p/src/elsewhere/e.rs", BLOCK),
            ("p/src/t.rs", BLOCK),
            ("p/src/inline/g.rs", BLOCK),
            ("p/src/stray.rs", BLOCK),
        ]);
        assert_eq!(
            tree.census().unwrap(),
            expect(&[
                ("p/src/a.rs production", 1),
                ("p/src/a/b.rs production", 1),
                ("p/src/d/c.rs production", 1),
                ("p/src/elsewhere/e.rs production", 1),
                ("p/src/inline/g.rs production", 1),
                ("p/src/stray.rs unreached", 1),
                ("p/src/t.rs test", 1),
            ])
        );
    }

    #[test]
    fn targets_come_from_the_manifest_and_auto_discovery() {
        let manifest = format!(
            "{PACKAGE}build = \"gen.rs\"\n[[bin]]\nname = \"tool\"\npath = \"tools/tool.rs\"\n[[test]]\nname = \"named\"\npath = \"checks/named.rs\"\n"
        );
        let tree = Tree::new(&[
            ("p/Cargo.toml", &manifest),
            ("p/src/main.rs", BLOCK),
            ("p/src/bin/extra.rs", BLOCK),
            ("p/src/bin/nested/main.rs", BLOCK),
            ("p/tools/tool.rs", BLOCK),
            ("p/gen.rs", BLOCK),
            (
                "p/tests/auto.rs",
                "// runs the extra bin\nfn f() { unsafe {} }\n",
            ),
            ("p/checks/named.rs", BLOCK),
            ("p/benches/bench.rs", BLOCK),
            ("p/examples/demo.rs", BLOCK),
        ]);
        let guest = "[[guest]]\npackage = \"p\"\nbin = \"extra\"\nevidence = \"p/tests/auto.rs\"\n";
        assert_eq!(
            tree.census_with(guest).unwrap(),
            expect(&[
                ("p/benches/bench.rs test", 1),
                ("p/checks/named.rs test", 1),
                ("p/examples/demo.rs test", 1),
                ("p/gen.rs production", 1),
                ("p/src/bin/extra.rs test-guest", 1),
                ("p/src/bin/nested/main.rs production", 1),
                ("p/src/main.rs production", 1),
                ("p/tests/auto.rs test", 1),
                ("p/tools/tool.rs production", 1),
            ])
        );
    }

    #[test]
    fn auto_discovery_can_be_turned_off() {
        let manifest = format!("{PACKAGE}autobins = false\nautotests = false\n");
        let tree = Tree::new(&[
            ("p/Cargo.toml", &manifest),
            ("p/src/lib.rs", ""),
            ("p/src/main.rs", BLOCK),
            ("p/tests/auto.rs", BLOCK),
        ]);
        assert_eq!(
            tree.census().unwrap(),
            expect(&[
                ("p/src/main.rs unreached", 1),
                ("p/tests/auto.rs unreached", 1)
            ])
        );
    }

    #[test]
    fn production_reach_wins_over_test_reach() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", "#[path = \"../shared.rs\"] mod shared;\n"),
            ("p/tests/t.rs", "#[path = \"../shared.rs\"] mod shared;\n"),
            (
                "p/shared.rs",
                "fn f() { unsafe {} }\n#[test] fn t() { unsafe {} }\n",
            ),
        ]);
        assert_eq!(
            tree.census().unwrap(),
            expect(&[("p/shared.rs production", 1), ("p/shared.rs test", 1)])
        );
    }

    #[test]
    fn an_unresolved_module_is_an_error() {
        let tree = Tree::new(&[("p/Cargo.toml", PACKAGE), ("p/src/lib.rs", "mod gone;\n")]);
        let err = tree.census().unwrap_err();
        assert!(err.contains("declares a module with no file"), "{err}");
    }

    #[test]
    fn an_unparsed_file_is_an_error_only_when_reached() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", ""),
            ("p/tests/fixtures/not_rust.rs", "this is not rust {"),
        ]);
        assert_eq!(tree.census().unwrap(), expect(&[]));
        let tree = Tree::new(&[("p/Cargo.toml", PACKAGE), ("p/src/lib.rs", "fn {")]);
        assert!(tree.census().unwrap_err().contains("cannot parse"));
    }

    #[test]
    fn excluded_directories_are_another_repositorys_code() {
        // Test code may compile another repository's file; that
        // repository counts it.
        let tree = Tree::new(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"p\"]\nexclude = [\"sub\"]\n",
            ),
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", ""),
            (
                "p/tests/t.rs",
                "#[path = \"../../sub/q/src/x.rs\"] mod x;\n",
            ),
            (
                "sub/q/Cargo.toml",
                "[package]\nname = \"q\"\nversion = \"0.1.0\"\n",
            ),
            ("sub/q/src/lib.rs", BLOCK),
            ("sub/q/src/x.rs", BLOCK),
        ]);
        assert_eq!(
            tree.census().unwrap(),
            expect(&[("sub/q/src/x.rs external from p/tests/t.rs", 0)])
        );
        // Production code may not: the third review's P9, an exclude entry
        // plus a plain `pub mod`, refuses.
        let tree = Tree::new(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"p\"]\nexclude = [\"p/src/seat_hidden\"]\n",
            ),
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", "pub mod seat_hidden;\n"),
            ("p/src/seat_hidden.rs", BLOCK),
            ("p/src/seat_hidden/inner.rs", BLOCK),
        ]);
        let err = tree.census().unwrap_err();
        assert!(
            err.contains("lies in a directory the census does not scan"),
            "{err}"
        );
        let tree = Tree::new(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"p\"]\nexclude = [\"sub\"]\n",
            ),
            ("p/Cargo.toml", PACKAGE),
            (
                "p/src/lib.rs",
                "pub fn f() -> u8 { include!(\"../../sub/x.rs\") }\n",
            ),
            ("sub/x.rs", "unsafe { 1 }\n"),
        ]);
        let err = tree.census().unwrap_err();
        assert!(err.contains("p/src/lib.rs compiles sub/x.rs"), "{err}");
    }

    /// Cargo refuses an excluded package as a workspace member, then builds
    /// it as a path dependency without complaint, `cargo metadata --no-deps`
    /// lists members only, and rustc's artifact for it belongs to no counted
    /// package. The manifests refuse it, in every table that can name a path
    /// for production code, so no invocation needs Cargo to see it.
    #[test]
    fn a_production_path_dependency_no_census_counts_refuses() {
        let q = [
            (
                "sub/q/Cargo.toml",
                "[package]\nname = \"q\"\nversion = \"0.1.0\"\n[workspace]\n",
            ),
            (
                "sub/q/src/lib.rs",
                "fn f() { unsafe {} }\nfn g() { unsafe {} }\n",
            ),
        ];
        let workspace = "[workspace]\nmembers = [\"p\"]\nexclude = [\"sub\"]\n";
        for (label, root_manifest, package_manifest) in [
            (
                "dependencies",
                workspace.to_string(),
                format!("{PACKAGE}[dependencies]\nq = {{ path = \"../sub/q\" }}\n"),
            ),
            (
                "build-dependencies",
                workspace.to_string(),
                format!("{PACKAGE}[build-dependencies]\nq = {{ path = \"../sub/q\" }}\n"),
            ),
            (
                "target dependencies",
                workspace.to_string(),
                format!(
                    "{PACKAGE}[target.'cfg(unix)'.dependencies]\nq = {{ path = \"../sub/q\" }}\n"
                ),
            ),
            (
                "workspace dependencies",
                format!("{workspace}[workspace.dependencies]\nq = {{ path = \"sub/q\" }}\n"),
                format!("{PACKAGE}[dependencies]\nq = {{ workspace = true }}\n"),
            ),
            (
                "patch",
                format!("{workspace}[patch.crates-io]\nq = {{ path = \"sub/q\" }}\n"),
                PACKAGE.to_string(),
            ),
            (
                "replace",
                format!("{workspace}[replace]\n\"q:0.1.0\" = {{ path = \"sub/q\" }}\n"),
                PACKAGE.to_string(),
            ),
            (
                "array of versions",
                workspace.to_string(),
                format!("{PACKAGE}[dependencies]\nq = [{{ path = \"../sub/q\" }}]\n"),
            ),
            (
                "above the root",
                workspace.to_string(),
                format!("{PACKAGE}[dependencies]\nq = {{ path = \"../../elsewhere/q\" }}\n"),
            ),
            (
                "manifest not in the tree",
                "[workspace]\nmembers = [\"p\"]\n".to_string(),
                format!("{PACKAGE}[dependencies]\nq = {{ path = \"../gone\" }}\n"),
            ),
        ] {
            let mut files = vec![
                ("Cargo.toml", root_manifest.as_str()),
                ("p/Cargo.toml", package_manifest.as_str()),
                ("p/src/lib.rs", BLOCK),
            ];
            files.extend(q);
            let err = Tree::new(&files).census().unwrap_err();
            assert!(
                err.contains(
                    "neither a package the census counts nor under a declared external root"
                ),
                "{label}: {err}"
            );
        }
        // A declared external root is the legitimate case, and a
        // dev-dependency needs no declaration at all.
        let manifest = format!("{PACKAGE}[dependencies]\nq = {{ path = \"../sub/q\" }}\n");
        let mut files = vec![
            ("Cargo.toml", workspace),
            ("p/Cargo.toml", manifest.as_str()),
            ("p/src/lib.rs", BLOCK),
        ];
        files.extend(q);
        let tree = Tree::new(&files);
        let root =
            "[[external-root]]\ndir = \"sub\"\nreason = \"a submodule, with its own census\"\n";
        assert_eq!(
            tree.census_with(root).unwrap(),
            expect(&[("p/src/lib.rs production", 1)])
        );
        // A root inside the scanned tree would excuse this census's own code.
        let err = tree
            .census_with("[[external-root]]\ndir = \"p\"\nreason = \"mine\"\n")
            .unwrap_err();
        assert!(err.contains("lies in the scanned tree"), "{err}");
        let manifest = format!("{PACKAGE}[dev-dependencies]\nq = {{ path = \"../sub/q\" }}\n");
        let mut files = vec![
            ("Cargo.toml", workspace),
            ("p/Cargo.toml", manifest.as_str()),
            ("p/src/lib.rs", BLOCK),
        ];
        files.extend(q);
        assert_eq!(
            Tree::new(&files).census().unwrap(),
            expect(&[("p/src/lib.rs production", 1)])
        );
        // A counted package needs no declaration, member or not.
        let manifest = format!("{PACKAGE}[dependencies]\nq = {{ path = \"../q\" }}\n");
        let tree = Tree::new(&[
            ("Cargo.toml", "[workspace]\nmembers = [\"p\"]\n"),
            ("p/Cargo.toml", &manifest),
            ("p/src/lib.rs", BLOCK),
            (
                "q/Cargo.toml",
                "[package]\nname = \"q\"\nversion = \"0.1.0\"\n[workspace]\n",
            ),
            ("q/src/lib.rs", BLOCK),
        ]);
        assert_eq!(
            tree.census().unwrap(),
            expect(&[
                ("p/src/lib.rs production", 1),
                ("q/src/lib.rs production", 1)
            ])
        );
    }

    /// A file set built from a list (a Buck filegroup per package) can miss a
    /// package; every workspace member without its Cargo.toml refuses, by
    /// path, including one named by a nested workspace's manifest.
    #[test]
    fn a_workspace_member_without_its_manifest_refuses() {
        let tree = Tree::new(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"p\", \"q\", \"r\"]\n",
            ),
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", ""),
            ("q/src/lib.rs", BLOCK),
            ("nested/Cargo.toml", "[workspace]\nmembers = [\"inner\"]\n"),
        ]);
        let err = tree.census().unwrap_err();
        for wanted in [
            "workspace member q (of Cargo.toml) has no Cargo.toml in the scanned tree",
            "workspace member r (of Cargo.toml) has no Cargo.toml in the scanned tree",
            "workspace member nested/inner (of nested/Cargo.toml) has no Cargo.toml in the scanned tree",
        ] {
            assert!(err.contains(wanted), "{wanted}: {err}");
        }
    }

    /// Glob members are Cargo's to expand, wherever they sit in the list, and a
    /// member under a workspace exclude is another repository's: neither
    /// refuses when its directory is absent.
    #[test]
    fn glob_and_excluded_workspace_members_are_not_required() {
        let tree = Tree::new(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/*\", \"ext/q\", \"p\"]\nexclude = [\"ext\"]\n",
            ),
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", BLOCK),
        ]);
        assert_eq!(
            tree.census().unwrap(),
            expect(&[("p/src/lib.rs production", 1)])
        );
    }

    #[test]
    fn a_guest_entry_must_name_a_bin_and_its_evidence_must_name_the_bin() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", ""),
            ("p/src/bin/g.rs", BLOCK),
            ("p/tests/runs_g.rs", "// runs g\n"),
            ("p/tests/other.rs", "// runs something else\n"),
        ]);
        let guest = |bin: &str, evidence: &str| {
            format!("[[guest]]\npackage = \"p\"\nbin = \"{bin}\"\nevidence = \"{evidence}\"\n")
        };
        let err = tree
            .census_with(&guest("nope", "p/tests/runs_g.rs"))
            .unwrap_err();
        assert!(err.contains("not a bin target"), "{err}");
        let err = tree
            .census_with(&guest("g", "p/tests/other.rs"))
            .unwrap_err();
        assert!(err.contains("does not name g"), "{err}");
        let err = tree
            .census_with(&guest("g", "p/tests/gone.rs"))
            .unwrap_err();
        assert!(err.contains("evidence p/tests/gone.rs"), "{err}");
        let ok = tree.census_with(&guest("g", "p/tests/runs_g.rs")).unwrap();
        assert_eq!(ok.get("p/src/bin/g.rs test-guest"), Some(&1));
        // Undeclared, the same bin is production.
        assert_eq!(
            tree.census().unwrap().get("p/src/bin/g.rs production"),
            Some(&1)
        );
    }

    #[test]
    fn a_test_package_must_not_be_a_normal_dependency_of_production() {
        let package = |name: &str, deps: &str| {
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n{deps}")
        };
        let app = package("app", "[dependencies]\nmid = { path = \"../mid\" }\n");
        let mid = package(
            "mid",
            "[dev-dependencies]\nhelper = { path = \"../helper\" }\n",
        );
        let helper = package("helper", "");
        let tree = Tree::new(&[
            ("app/Cargo.toml", &app),
            ("app/src/lib.rs", ""),
            ("mid/Cargo.toml", &mid),
            ("mid/src/lib.rs", ""),
            ("helper/Cargo.toml", &helper),
            ("helper/src/lib.rs", BLOCK),
        ]);
        let declared = "[[test-package]]\nname = \"helper\"\n";
        assert_eq!(
            tree.census_with(declared).unwrap(),
            expect(&[("helper/src/lib.rs test", 1)])
        );
        // A normal dependency, even through another package, refuses.
        let mid = package(
            "mid",
            "[target.'cfg(unix)'.dependencies]\nhelper = { path = \"../helper\" }\n",
        );
        let tree = Tree::new(&[
            ("app/Cargo.toml", &app),
            ("app/src/lib.rs", ""),
            ("mid/Cargo.toml", &mid),
            ("mid/src/lib.rs", ""),
            ("helper/Cargo.toml", &helper),
            ("helper/src/lib.rs", BLOCK),
        ]);
        let err = tree.census_with(declared).unwrap_err();
        assert!(err.contains("app -> mid -> helper"), "{err}");
    }

    #[test]
    fn the_test_only_list_is_strict() {
        for (text, wanted) in [
            (
                "[[guest]]\npackage = \"p\"\nbin = \"b\"\n",
                "needs evidence",
            ),
            (
                "[[test-package]]\nname = \"q\"\nreason = \"x\"\n",
                "unknown test-package field",
            ),
            ("[[tests]]\nname = \"q\"\n", "unknown section"),
            (
                "[[test-package]]\nname = \"q\"\n[[test-package]]\nname = \"q\"\n",
                "duplicate",
            ),
        ] {
            let err = parse_test_only(text).unwrap_err();
            assert!(err.contains(wanted), "{text:?}: {err}");
        }
    }

    /// A census of a one-package tree whose lib holds `blocks` unsafe blocks
    /// and `allows` allow(unsafe_code) attributes.
    fn small_census(blocks: usize, allows: usize) -> (Tree, Census) {
        let mut lib = String::new();
        for _ in 0..allows {
            lib.push_str("#[allow(unsafe_code)] mod m {}\n");
        }
        for _ in 0..blocks {
            lib.push_str(BLOCK);
        }
        let tree = Tree::new(&[("p/Cargo.toml", PACKAGE), ("p/src/lib.rs", &lib)]);
        let census = run_census(&tree.0, &TestOnly::default(), &[]).unwrap();
        (tree, census)
    }

    /// Like `small_census`, with the blocks in the package's unsafe module
    /// (`mod r#unsafe;`, so `p/src/unsafe.rs`) and the allowances in lib.rs.
    fn unsafe_module_census(blocks: usize, allows: usize) -> (Tree, Census) {
        let mut lib = String::new();
        for _ in 0..allows {
            lib.push_str("#[allow(unsafe_code)] mod m {}\n");
        }
        lib.push_str("mod r#unsafe;\n");
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", &lib),
            ("p/src/unsafe.rs", &BLOCK.repeat(blocks)),
        ]);
        let census = run_census(&tree.0, &TestOnly::default(), &[]).unwrap();
        (tree, census)
    }

    fn baseline_text(census: &Census, justifies: &[(Kind, &str, usize, &str)]) -> String {
        let baseline = Baseline {
            counts: measured_counts(census),
            justifies: justifies
                .iter()
                .map(|(k, p, n, r)| ((*k, p.to_string()), (*n, r.to_string())))
                .collect(),
            totals: false,
            moved: Vec::new(),
        };
        render_baseline(census, &baseline.counts, &baseline)
    }

    #[test]
    fn the_baseline_round_trips_and_rejects_bad_text() {
        let (_tree, census) = small_census(2, 1);
        let text = baseline_text(&census, &[(Kind::Sites, "p/src/lib.rs", 2, "a reason")]);
        let parsed = parse_baseline(&text).unwrap();
        assert_eq!(
            parsed
                .counts
                .get(&(Kind::Sites, "p/src/lib.rs".to_string())),
            Some(&2)
        );
        assert_eq!(
            parsed
                .counts
                .get(&(Kind::Allow, "p/src/lib.rs".to_string())),
            Some(&1)
        );
        // lib.rs is outside the unsafe module, so the package's outside line
        // holds its 2 tokens.
        assert_eq!(
            parsed.counts.get(&(Kind::Outside, "p".to_string())),
            Some(&2)
        );
        assert!(!text.contains("total"), "{text}");
        assert_eq!(render_baseline(&census, &parsed.counts, &parsed), text);
        // A file that stores totals keeps them, with the right sums.
        let stored = parse_baseline(&format!("{text}total 7\n")).unwrap();
        let kept = render_baseline(&census, &stored.counts, &stored);
        assert!(
            kept.contains("\ntotal 2\n") && kept.contains("\ntotal-outside 2\n"),
            "{kept}"
        );
        let again = parse_baseline(&kept).unwrap();
        assert_eq!(render_baseline(&census, &again.counts, &again), kept);

        for (bad, wanted) in [
            (
                text.replace("justify p/src/lib.rs 2", "justify p/src/lib.rs 1"),
                "stale justification",
            ),
            (format!("{text}p/src/lib.rs 0\n"), "duplicate"),
            (
                text.replace("a reason", ""),
                "needs <path> <count> <reason>",
            ),
            (
                format!("{text}justify-outside p 2 a reason\n"),
                "has no justification",
            ),
        ] {
            let err = parse_baseline(&bad).unwrap_err();
            assert!(err.contains(wanted), "{wanted}: {err}");
        }
    }

    #[test]
    fn a_raise_over_the_base_needs_a_justification_for_the_new_count() {
        // In the unsafe module, a raise needs a justify line for the new count.
        let (_t1, before) = unsafe_module_census(1, 0);
        let (_t2, after) = unsafe_module_census(3, 1);
        let outside = outside_files(&after);
        assert!(!outside.contains("p/src/unsafe.rs"), "{outside:?}");
        let base = parse_baseline(&baseline_text(&before, &[])).unwrap();
        let bare = parse_baseline(&baseline_text(&after, &[])).unwrap();
        let refusals = unjustified_raises(&base, &bare, &outside);
        assert_eq!(refusals.len(), 2, "{refusals:?}");
        assert!(
            refusals
                .iter()
                .any(|r| r.contains("p/src/unsafe.rs: production unsafe tokens raised from 1 to 3")),
            "{refusals:?}"
        );
        let justified = parse_baseline(&baseline_text(
            &after,
            &[
                (Kind::Sites, "p/src/unsafe.rs", 3, "needs a raw syscall"),
                (Kind::Allow, "p/src/lib.rs", 1, "the unsafe module"),
            ],
        ))
        .unwrap();
        assert!(unjustified_raises(&base, &justified, &outside).is_empty());
        // A decrease needs nothing.
        assert!(unjustified_raises(&bare, &base, &outside).is_empty());
    }

    #[test]
    fn a_package_outside_raise_over_the_base_refuses_whatever_the_justify_line() {
        let (_t1, before) = small_census(1, 0);
        let (_t2, after) = small_census(2, 0);
        let outside = outside_files(&after);
        assert!(outside.contains("p/src/lib.rs"), "{outside:?}");
        let base = parse_baseline(&baseline_text(&before, &[])).unwrap();
        // A justify line for the file does not lift the package's ceiling.
        let head = parse_baseline(&baseline_text(
            &after,
            &[(Kind::Sites, "p/src/lib.rs", 2, "a reason")],
        ))
        .unwrap();
        let refusals = unjustified_raises(&base, &head, &outside);
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        assert!(
            refusals[0].contains(
                "p: the package's production unsafe tokens outside src/unsafe/ raised from 1 to 2"
            ) && refusals[0].contains("no justification raises this ceiling"),
            "{refusals:?}"
        );
        // A fall passes.
        assert!(unjustified_raises(&head, &base, &outside).is_empty());
    }

    #[test]
    fn the_unsafe_module_is_src_unsafe_rs_or_under_src_unsafe() {
        let p = Path::new("p");
        for (path, inside) in [
            ("p/src/unsafe.rs", true),
            ("p/src/unsafe/mod.rs", true),
            ("p/src/unsafe/raw/ioctl.rs", true),
            ("p/src/lib.rs", false),
            ("p/src/unsafe_ops.rs", false),
            ("p/src/bin/unsafe.rs", false),
            ("p/src/bin/unsafe/x.rs", false),
            ("p/unsafe.rs", false),
            ("q/src/unsafe.rs", false),
            ("pq/src/unsafe.rs", false),
        ] {
            assert_eq!(in_unsafe_module(p, Path::new(path)), inside, "{path}");
        }
        // A root package's unsafe module is at the root's src/.
        assert!(in_unsafe_module(Path::new(""), Path::new("src/unsafe.rs")));
        assert_eq!(outside_key(Some(Path::new(""))), ".");
        assert_eq!(outside_key(None), ".");
        assert_eq!(outside_key(Some(Path::new("a/b"))), "a/b");
    }

    #[test]
    fn a_moved_ceiling_needs_the_exact_fall_and_no_extra_rise() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", BLOCK),
            ("q/Cargo.toml", PACKAGE),
            ("q/src/lib.rs", ""),
            ("scripts/unsafe-scope.toml", ""),
        ]);
        run_write(&args(&tree.0, &["write", "--init"])).unwrap();
        std::fs::write(tree.0.join("q/src/lib.rs"), BLOCK).unwrap();
        assert!(
            run_write(&args(&tree.0, &["write", "--moved", "p=q:1"]))
                .unwrap_err()
                .contains("p fell by 0")
        );
        std::fs::write(tree.0.join("p/src/lib.rs"), "").unwrap();
        std::fs::write(tree.0.join("q/src/lib.rs"), BLOCK.repeat(2)).unwrap();
        assert!(
            run_write(&args(&tree.0, &["write", "--moved", "p=q:1"]))
                .unwrap_err()
                .contains("q rose by 2")
        );
        std::fs::write(tree.0.join("q/src/lib.rs"), BLOCK).unwrap();
        run_write(&args(&tree.0, &["write", "--moved", "p=q:1"])).unwrap();
        assert_eq!(run_check(&args(&tree.0, &["check"])).unwrap().code, PASS);
        // Two sources may feed one destination.
        std::fs::create_dir_all(tree.0.join("r/src")).unwrap();
        std::fs::write(tree.0.join("r/Cargo.toml"), PACKAGE).unwrap();
        std::fs::write(tree.0.join("r/src/lib.rs"), BLOCK).unwrap();
        std::fs::write(tree.0.join("p/src/lib.rs"), BLOCK).unwrap();
        run_write(&args(&tree.0, &["write", "--moved", "q=p:1"])).unwrap_err();
        // Seed both sources through init in a fresh tree for the valid case.
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", BLOCK),
            ("r/Cargo.toml", PACKAGE),
            ("r/src/lib.rs", BLOCK),
            ("q/Cargo.toml", PACKAGE),
            ("q/src/lib.rs", ""),
            ("scripts/unsafe-scope.toml", ""),
        ]);
        run_write(&args(&tree.0, &["write", "--init"])).unwrap();
        let saved = tree.0.join("saved-base.txt");
        std::fs::copy(tree.0.join("scripts/unsafe-baseline.txt"), &saved).unwrap();
        std::fs::write(tree.0.join("p/src/lib.rs"), "").unwrap();
        std::fs::write(tree.0.join("r/src/lib.rs"), "").unwrap();
        std::fs::write(tree.0.join("q/src/lib.rs"), BLOCK.repeat(2)).unwrap();
        run_write(&args(
            &tree.0,
            &["write", "--moved", "p=q:1", "--moved", "r=q:1"],
        ))
        .unwrap();
        assert_eq!(
            run_check(&args(
                &tree.0,
                &["check", "--base-file", saved.to_str().unwrap()]
            ))
            .unwrap()
            .code,
            PASS
        );
        std::fs::write(tree.0.join("q/src/lib.rs"), BLOCK.repeat(3)).unwrap();
        assert_ne!(
            run_check(&args(
                &tree.0,
                &["check", "--base-file", saved.to_str().unwrap()]
            ))
            .unwrap()
            .code,
            PASS
        );
        std::fs::write(tree.0.join("q/src/lib.rs"), BLOCK.repeat(2)).unwrap();
        assert!(
            run_write(&args(&tree.0, &["write", "--moved", "p=missing:1"]))
                .unwrap_err()
                .contains("missing")
        );
        let mut base = Baseline::default();
        base.counts.insert((Kind::Outside, "p".into()), 2);
        let mut head = Baseline::default();
        head.counts.insert((Kind::Outside, "q".into()), 3);
        assert!(unjustified_raises(&base, &head, &BTreeSet::new())[0].contains("q:"));
        // A rise with no fall fails too.
        assert!(
            unjustified_raises(&Baseline::default(), &head, &BTreeSet::new())[0].contains("q:")
        );
        head.counts.insert((Kind::Outside, "q".into()), 2);
        head.moved.push(("p".into(), "q".into(), 2));
        assert!(unjustified_raises(&base, &head, &BTreeSet::new()).is_empty());
        let base_file = tree.0.join("base.txt");
        std::fs::write(&base_file, "x").unwrap();
        std::fs::remove_file(tree.0.join("scripts/unsafe-baseline.txt")).unwrap();
        assert!(
            run_write(&args(
                &tree.0,
                &[
                    "write",
                    "--init",
                    "--base-file",
                    base_file.to_str().unwrap()
                ]
            ))
            .unwrap_err()
            .contains("exists at the base")
        );
    }

    fn args(root: &Path, words: &[&str]) -> Args {
        let mut argv: Vec<String> = vec!["--root".into(), root.display().to_string()];
        argv.extend(words.iter().map(|w| w.to_string()));
        parse_args(&argv).unwrap().unwrap()
    }

    #[test]
    fn check_and_write_hold_the_baseline_exact_in_both_directions() {
        // The counted file is the package's unsafe module, where a raise may
        // be justified; outside it, a_package_outside_ceiling_holds_with_no_override.
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", "mod r#unsafe;\n"),
            (
                "p/src/unsafe.rs",
                "fn f() { unsafe {} }\nfn g() { unsafe {} }\n",
            ),
            ("scripts/unsafe-scope.toml", ""),
        ]);
        let root = tree.0.clone();
        // No baseline: check is a checker error, write needs --init.
        assert!(run_check(&args(&root, &["check"])).is_err());
        assert!(
            run_write(&args(&root, &["write"]))
                .unwrap_err()
                .contains("--init")
        );
        assert_eq!(
            run_write(&args(&root, &["write", "--init"])).unwrap().code,
            PASS
        );
        assert!(
            run_write(&args(&root, &["write", "--init"]))
                .unwrap_err()
                .contains("already exists")
        );
        let check = run_check(&args(&root, &["check"])).unwrap();
        assert_eq!(check.code, PASS, "{:?}", check.lines);
        assert!(
            check.lines[0].contains("2 production unsafe tokens in 1 files"),
            "{:?}",
            check.lines
        );

        // A rise refuses, and write refuses it without --justify.
        std::fs::write(
            root.join("p/src/unsafe.rs"),
            "fn f() { unsafe { unsafe {} } }\nfn g() { unsafe {} }\n",
        )
        .unwrap();
        let check = run_check(&args(&root, &["check"])).unwrap();
        assert_eq!(check.code, REFUSE);
        assert!(
            check.lines.iter().any(|l| l.contains("rose from 2 to 3")),
            "{:?}",
            check.lines
        );
        assert!(
            run_write(&args(&root, &["write"]))
                .unwrap_err()
                .contains("without --justify")
        );
        let base = root.join("base.txt");
        std::fs::copy(root.join("scripts/unsafe-baseline.txt"), &base).unwrap();
        run_write(&args(
            &root,
            &["write", "--justify", "p/src/unsafe.rs=needs a nested block"],
        ))
        .unwrap();
        assert_eq!(run_check(&args(&root, &["check"])).unwrap().code, PASS);
        let text = std::fs::read_to_string(root.join("scripts/unsafe-baseline.txt")).unwrap();
        assert!(
            text.contains("justify p/src/unsafe.rs 3 needs a nested block"),
            "{text}"
        );
        // Against the base baseline, the justified raise passes; a hand edit
        // that raises without one refuses.
        let base_arg = base.display().to_string();
        assert_eq!(
            run_check(&args(&root, &["check", "--base-file", &base_arg]))
                .unwrap()
                .code,
            PASS
        );
        std::fs::write(
            root.join("p/src/unsafe.rs"),
            "fn f() { unsafe { unsafe { unsafe {} } } }\nfn g() { unsafe {} }\n",
        )
        .unwrap();
        let hand = text
            .replace("p/src/unsafe.rs 3\n", "p/src/unsafe.rs 4\n")
            .replace("\njustify p/src/unsafe.rs 3 needs a nested block\n", "");
        assert!(!hand.contains("justify p/src"));
        std::fs::write(root.join("scripts/unsafe-baseline.txt"), hand).unwrap();
        assert_eq!(run_check(&args(&root, &["check"])).unwrap().code, PASS);
        let check = run_check(&args(&root, &["check", "--base-file", &base_arg])).unwrap();
        assert_eq!(check.code, REFUSE, "{:?}", check.lines);
        assert!(
            check
                .lines
                .iter()
                .any(|l| l.contains("without a justify line")),
            "{:?}",
            check.lines
        );

        // A fall refuses until write locks it in; the stale justification goes.
        std::fs::write(root.join("p/src/unsafe.rs"), "fn g() { unsafe {} }\n").unwrap();
        let check = run_check(&args(&root, &["check"])).unwrap();
        assert!(
            check.lines.iter().any(|l| l.contains("fell from 4 to 1")),
            "{:?}",
            check.lines
        );
        run_write(&args(&root, &["write"])).unwrap();
        assert_eq!(run_check(&args(&root, &["check"])).unwrap().code, PASS);
        let text = std::fs::read_to_string(root.join("scripts/unsafe-baseline.txt")).unwrap();
        assert!(!text.lines().any(|l| l.starts_with("justify")), "{text}");
    }

    #[test]
    fn a_new_allow_unsafe_code_refuses_like_a_rise() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", BLOCK),
            ("scripts/unsafe-scope.toml", ""),
        ]);
        let root = tree.0.clone();
        run_write(&args(&root, &["write", "--init"])).unwrap();
        std::fs::write(
            root.join("p/src/lib.rs"),
            format!("#[allow(unsafe_code)] mod u {{}}\n{BLOCK}"),
        )
        .unwrap();
        let check = run_check(&args(&root, &["check"])).unwrap();
        assert_eq!(check.code, REFUSE);
        assert!(check.lines.iter().any(|l| l.contains("allow(unsafe_code) attributes outside tests rose from 0 to 1")), "{:?}", check.lines);
        assert!(
            run_write(&args(&root, &["write"]))
                .unwrap_err()
                .contains("without --justify")
        );
        run_write(&args(
            &root,
            &["write", "--justify-allow", "p/src/lib.rs=the unsafe module"],
        ))
        .unwrap();
        assert_eq!(run_check(&args(&root, &["check"])).unwrap().code, PASS);
    }

    /// The owner's rule: a package's production unsafe outside its unsafe
    /// module only goes down. No justify line raises it; a site may move
    /// between the package's files, and into the unsafe module.
    #[test]
    fn a_package_outside_ceiling_holds_with_no_override() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", "mod a;\nmod b;\nmod r#unsafe;\n"),
            ("p/src/a.rs", BLOCK),
            ("p/src/b.rs", ""),
            ("p/src/unsafe.rs", ""),
            ("scripts/unsafe-scope.toml", ""),
        ]);
        let root = tree.0.clone();
        let baseline = root.join("scripts/unsafe-baseline.txt");
        let read = || std::fs::read_to_string(&baseline).unwrap();
        let refused = |words: &[&str], wanted: &str| {
            let check = run_check(&args(&root, words)).unwrap();
            assert_eq!(check.code, REFUSE, "{wanted}: {:?}", check.lines);
            assert!(
                check.lines.iter().any(|l| l.contains(wanted)),
                "{wanted}: {:?}",
                check.lines
            );
        };
        run_write(&args(&root, &["write", "--init"])).unwrap();
        assert!(read().contains("\noutside p 1\n"), "{}", read());
        let base = root.join("base.txt");
        std::fs::copy(&baseline, &base).unwrap();
        let base_arg = base.display().to_string();

        // A site that moves between the package's files: net 0, so write
        // records it with no justify line, and it passes against the base.
        std::fs::write(root.join("p/src/a.rs"), "").unwrap();
        std::fs::write(root.join("p/src/b.rs"), BLOCK).unwrap();
        refused(
            &["check"],
            "p/src/b.rs: production unsafe tokens rose from 0 to 1 outside src/unsafe/, not yet recorded; run write",
        );
        run_write(&args(&root, &["write"])).unwrap();
        assert_eq!(
            run_check(&args(&root, &["check", "--base-file", &base_arg]))
                .unwrap()
                .code,
            PASS
        );
        assert!(
            !read().lines().any(|l| l.starts_with("justify")),
            "{}",
            read()
        );

        // A rise outside the unsafe module refuses, and nothing lifts it.
        std::fs::write(root.join("p/src/b.rs"), BLOCK.repeat(2)).unwrap();
        refused(
            &["check"],
            "p: the package's production unsafe tokens outside src/unsafe/ rose from 1 to 2; no justification raises this ceiling",
        );
        let err = run_write(&args(&root, &["write"])).unwrap_err();
        assert!(
            err.contains("no justification raises this ceiling"),
            "{err}"
        );
        let err =
            run_write(&args(&root, &["write", "--justify", "p/src/b.rs=a reason"])).unwrap_err();
        assert!(err.contains("no justify line applies"), "{err}");

        // A hand edit that raises the ceiling passes the exact check (no
        // history), and refuses against the base.
        let hand = read()
            .replace("\np/src/b.rs 1\n", "\np/src/b.rs 2\n")
            .replace("\noutside p 1\n", "\noutside p 2\n");
        std::fs::write(&baseline, &hand).unwrap();
        assert_eq!(run_check(&args(&root, &["check"])).unwrap().code, PASS);
        refused(
            &["check", "--base-file", &base_arg],
            "p: the package's production unsafe tokens outside src/unsafe/ raised from 1 to 2 over the base baseline; no justification raises this ceiling",
        );

        // The same new site in the unsafe module is a justified raise there.
        std::fs::write(&baseline, std::fs::read_to_string(&base).unwrap()).unwrap();
        std::fs::write(root.join("p/src/a.rs"), "").unwrap();
        std::fs::write(root.join("p/src/b.rs"), BLOCK).unwrap();
        run_write(&args(&root, &["write"])).unwrap();
        std::fs::write(root.join("p/src/unsafe.rs"), BLOCK).unwrap();
        assert!(
            run_write(&args(&root, &["write"]))
                .unwrap_err()
                .contains("--justify p/src/unsafe.rs=<reason>")
        );
        run_write(&args(
            &root,
            &["write", "--justify", "p/src/unsafe.rs=a raw syscall"],
        ))
        .unwrap();
        assert!(read().contains("\noutside p 1\n"), "{}", read());

        // Moving the outside site into the unsafe module is a fall outside:
        // the package's outside line goes, and the module's raise is justified.
        std::fs::write(root.join("p/src/b.rs"), "").unwrap();
        std::fs::write(root.join("p/src/unsafe.rs"), BLOCK.repeat(2)).unwrap();
        run_write(&args(
            &root,
            &["write", "--justify", "p/src/unsafe.rs=moved from b.rs"],
        ))
        .unwrap();
        assert!(!read().contains("\noutside p "), "{}", read());
        assert!(!read().contains("total"), "{}", read());
        assert_eq!(
            run_check(&args(&root, &["check", "--base-file", &base_arg]))
                .unwrap()
                .code,
            PASS
        );

        // A new package with unsafe outside its unsafe module is a raise.
        std::fs::create_dir_all(root.join("q/src")).unwrap();
        std::fs::write(
            root.join("q/Cargo.toml"),
            "[package]\nname = \"q\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(root.join("q/src/lib.rs"), BLOCK).unwrap();
        refused(
            &["check"],
            "q: the package's production unsafe tokens outside src/unsafe/ rose from 0 to 1",
        );
        assert!(
            run_write(&args(&root, &["write"]))
                .unwrap_err()
                .contains("no justification raises this ceiling")
        );
        std::fs::write(root.join("q/src/lib.rs"), "").unwrap();

        // A justify line on a file outside the unsafe module refuses. (Back
        // to the base's tree and baseline: a.rs holds the outside site.)
        std::fs::write(root.join("p/src/a.rs"), BLOCK).unwrap();
        std::fs::write(root.join("p/src/b.rs"), "").unwrap();
        std::fs::write(root.join("p/src/unsafe.rs"), "").unwrap();
        let text = std::fs::read_to_string(&base).unwrap();
        std::fs::write(&baseline, &text).unwrap();
        assert_eq!(run_check(&args(&root, &["check"])).unwrap().code, PASS);
        std::fs::write(&baseline, format!("{text}justify p/src/a.rs 1 a reason\n")).unwrap();
        refused(
            &["check"],
            "p/src/a.rs: a justify line on a file outside src/unsafe/",
        );
    }

    /// The seat's probe for the first version: an expression `include!` of a
    /// fragment holding an unsafe block, inside a function, is production. So
    /// is an `include!` in a macro call's arguments, whose tokens are the
    /// calling file's. (An `include!` in a `macro_rules!` body refuses; see
    /// `what_the_census_cannot_follow_in_reached_code_is_an_error`.)
    #[test]
    fn include_is_followed_in_every_position() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            (
                "p/src/lib.rs",
                "pub fn probe() -> u8 { include!(\"probe_expr.rs\") }\n\
                 fn items() { include!(\"block_items.rs\"); }\n\
                 fn args() -> u8 { id!(include!(\"arg_expr.rs\")) }\n\
                 #[cfg(test)] mod t { fn f() -> u8 { include!(\"test_expr.rs\") } }\n",
            ),
            ("p/src/probe_expr.rs", "unsafe { *(&7u8 as *const u8) }\n"),
            ("p/src/block_items.rs", "fn g() { unsafe {} }\n"),
            ("p/src/arg_expr.rs", "unsafe { 2 }\n"),
            ("p/src/test_expr.rs", "unsafe { 1 }\n"),
        ]);
        assert_eq!(
            tree.census().unwrap(),
            expect(&[
                ("p/src/arg_expr.rs production", 1),
                ("p/src/block_items.rs production", 1),
                ("p/src/probe_expr.rs production", 1),
                ("p/src/test_expr.rs test", 1),
            ])
        );
    }

    /// rustc's `include!` gives the included file its own directory, as a
    /// `mod.rs` has, so its `mod helper;` is `inc/helper.rs`, not
    /// `inc/items/helper.rs` (the third review's N3).
    #[test]
    fn included_files_own_their_directory() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", "include!(\"inc/items.rs\");\n"),
            (
                "p/src/inc/items.rs",
                "pub mod helper;\nmod nested { pub mod deep; }\n",
            ),
            ("p/src/inc/helper.rs", BLOCK),
            ("p/src/inc/nested/deep.rs", BLOCK),
            ("p/src/inc/items/helper.rs", BLOCK),
        ]);
        assert_eq!(
            tree.census().unwrap(),
            expect(&[
                ("p/src/inc/helper.rs production", 1),
                ("p/src/inc/items/helper.rs unreached", 1),
                ("p/src/inc/nested/deep.rs production", 1),
            ])
        );
    }

    /// A file compiled twice, once as a plain module and once through
    /// `#[path]` (which owns its directory), declares a different child each
    /// time; both are followed.
    #[test]
    fn a_file_reached_with_two_ownerships_declares_both_children() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", "mod a;\n#[path = \"a.rs\"] mod a2;\n"),
            ("p/src/a.rs", "mod c;\n"),
            ("p/src/a/c.rs", BLOCK),
            ("p/src/c.rs", BLOCK),
        ]);
        assert_eq!(
            tree.census().unwrap(),
            expect(&[("p/src/a/c.rs production", 1), ("p/src/c.rs production", 1)])
        );
    }

    /// No macro call places modules for the census, whatever the macro's
    /// name: an out-of-line module in any call refuses (`cfg_if!` included,
    /// since a local or renamed macro can carry that name), while an
    /// `include!` in a call's arguments is followed. A raw identifier names
    /// what its bare form names, as it does for rustc.
    #[test]
    fn macro_calls_never_place_modules_and_raw_identifiers_are_unraw() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            (
                "p/src/lib.rs",
                "fn f() -> u8 { id!(include!(\"arg.rs\")) }\n\
                 fn g() -> u8 { r#include!(\"raw.rs\") }\n",
            ),
            ("p/src/arg.rs", "unsafe { 1 }\n"),
            ("p/src/raw.rs", "unsafe { 2 }\n"),
        ]);
        assert_eq!(
            tree.census().unwrap(),
            expect(&[
                ("p/src/arg.rs production", 1),
                ("p/src/raw.rs production", 1),
            ])
        );
        for (lib, wanted) in [
            (
                "cfg_if::cfg_if! { if #[cfg(unix)] { mod x; } }\n",
                "a macro call declares an out-of-line module",
            ),
            (
                "macro_rules! cfg_if { ($k:tt $n:ident; $($t:tt)*) => { $k $n { $($t)* } } }\n\
                 cfg_if! { mod gen; pub mod x; }\n",
                "a macro call declares an out-of-line module",
            ),
            (
                "some_crate::wrap! { mod x; }\n",
                "a macro call declares an out-of-line module",
            ),
            (
                "items! { pub mod x; }\n",
                "a macro call declares an out-of-line module",
            ),
            (
                "nested!(1, { #[path = \"x.rs\"] mod x; });\n",
                "a macro call declares an out-of-line module",
            ),
            ("use std::r#include as g;\n", "a use that imports include!"),
            (
                "macro_rules! m { () => { use std::r#include as g; } }\n",
                "a macro_rules! body names include without calling it",
            ),
            (
                "macro_rules! m { () => { r#include!(\"x.rs\"); } }\n",
                "a macro_rules! body calls include!",
            ),
        ] {
            let tree = Tree::new(&[
                ("p/Cargo.toml", PACKAGE),
                ("p/src/lib.rs", lib),
                ("p/src/x.rs", BLOCK),
            ]);
            let err = tree.census().unwrap_err();
            assert!(err.contains(wanted), "{lib}: {err}");
        }
    }

    /// A `macro_rules!` body is scanned as one wherever it sits: in a macro
    /// call that is not items, and in an `include!` fragment. Bodies that use
    /// only `$crate`, or an inline module that holds no input, still pass.
    #[test]
    fn macro_rules_bodies_are_scanned_wherever_they_sit() {
        for (lib, extra, wanted) in [
            (
                "outer!(1, macro_rules! m { () => { include!(\"x.rs\") } });\n",
                None,
                "a macro_rules! body calls include!",
            ),
            (
                "pub fn f() -> u8 { include!(\"frag.rs\") }\n",
                Some((
                    "p/src/frag.rs",
                    "{ macro_rules! w { ($($t:tt)*) => { mod g { $($t)* } } } 1 }\n",
                )),
                "a macro_rules! body wraps its input in an inline module",
            ),
        ] {
            let mut files = vec![
                ("p/Cargo.toml", PACKAGE),
                ("p/src/lib.rs", lib),
                ("p/src/x.rs", "1\n"),
            ];
            files.extend(extra);
            let err = Tree::new(&files).census().unwrap_err();
            assert!(err.contains(wanted), "{lib}: {err}");
        }
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            (
                "p/src/lib.rs",
                "pub fn x() {}\n\
                 macro_rules! k { () => { mod reexport { pub use $crate::x; } } }\n\
                 macro_rules! j { ($e:expr) => { mod fixed { pub fn f() {} } fn g() -> u8 { $e } } }\n\
                 macro_rules! p { ($($t:tt)*) => { $($t)* } }\n",
            ),
        ]);
        assert_eq!(tree.census().unwrap(), expect(&[]));
    }

    #[test]
    fn path_modules_in_blocks_are_followed() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            (
                "p/src/lib.rs",
                "fn f() { #[path = \"blockmod.rs\"] mod bm; }\n",
            ),
            ("p/src/blockmod.rs", BLOCK),
        ]);
        assert_eq!(
            tree.census().unwrap(),
            expect(&[("p/src/blockmod.rs production", 1)])
        );
    }

    #[test]
    fn what_the_census_cannot_follow_in_reached_code_is_an_error() {
        for (lib, wanted) in [
            (
                "macro_rules! m { () => { mod hidden; } }\n",
                "a macro_rules! body declares an out-of-line module",
            ),
            (
                "macro_rules! m { ($n:ident) => { mod $n; } }\n",
                "a macro_rules! body declares an out-of-line module",
            ),
            // rustc resolves it against each caller's file (N1).
            (
                "macro_rules! m { () => { include!(\"m.rs\"); } }\n",
                "a macro_rules! body calls include!",
            ),
            // rustc places the input's `mod x;` under the wrapper (N4).
            (
                "macro_rules! w { ($($t:tt)*) => { pub mod g { $($t)* } } }\n",
                "a macro_rules! body wraps its input in an inline module",
            ),
            (
                "macro_rules! w { ($n:ident, $i:item) => { mod $n { $i } } }\n",
                "a macro_rules! body wraps its input in an inline module",
            ),
            (
                "fn f() -> u8 { include!(concat!(\"a\", \".rs\")) }\n",
                "of a path that is not a literal",
            ),
            (
                "#[cfg_attr(feature = \"x\", path = \"other.rs\")] mod m;\n",
                "the census cannot evaluate",
            ),
            (
                "fn f() { mod nopath; }\n",
                "declared out of line in a block without #[path]",
            ),
        ] {
            let tree = Tree::new(&[
                ("p/Cargo.toml", PACKAGE),
                ("p/src/lib.rs", lib),
                ("p/src/m.rs", ""),
                ("p/src/other.rs", ""),
            ]);
            let err = tree.census().unwrap_err();
            assert!(err.contains(wanted), "{lib}: {err}");
        }
        // The same constructs in a file nothing reaches are only unreached.
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", ""),
            (
                "p/src/stray.rs",
                "macro_rules! m { () => { mod hidden; } }\n",
            ),
        ]);
        assert_eq!(tree.census().unwrap(), expect(&[]));
    }

    #[test]
    fn a_new_test_only_declaration_needs_a_justification() {
        let manifest = format!("{PACKAGE}[[bin]]\nname = \"g\"\npath = \"src/g.rs\"\n");
        let tree = Tree::new(&[
            ("p/Cargo.toml", &manifest),
            ("p/src/lib.rs", ""),
            ("p/src/g.rs", BLOCK),
            ("p/tests/runs_g.rs", "// builds and runs g\n"),
            ("scripts/unsafe-scope.toml", ""),
        ]);
        let root = tree.0.clone();
        run_write(&args(&root, &["write", "--init"])).unwrap();
        let base = root.join("base.txt");
        std::fs::copy(root.join("scripts/unsafe-baseline.txt"), &base).unwrap();
        std::fs::write(
            root.join("scripts/unsafe-scope.toml"),
            "[[guest]]\npackage = \"p\"\nbin = \"g\"\nevidence = \"p/tests/runs_g.rs\"\n",
        )
        .unwrap();
        let check = run_check(&args(&root, &["check"])).unwrap();
        assert_eq!(check.code, REFUSE);
        assert!(
            check
                .lines
                .iter()
                .any(|l| l.contains("guest:p:g: a new test-only declaration")),
            "{:?}",
            check.lines
        );
        let err = run_write(&args(&root, &["write"])).unwrap_err();
        assert!(
            err.contains("--justify-test-only guest:p:g=<reason>"),
            "{err}"
        );
        run_write(&args(
            &root,
            &[
                "write",
                "--justify-test-only",
                "guest:p:g=only the g test runs it",
            ],
        ))
        .unwrap();
        let base_arg = base.display().to_string();
        let check = run_check(&args(&root, &["check", "--base-file", &base_arg])).unwrap();
        assert_eq!(check.code, PASS, "{:?}", check.lines);
        // A hand edit that drops the justification refuses against the base.
        let path = root.join("scripts/unsafe-baseline.txt");
        let text = std::fs::read_to_string(&path).unwrap();
        let hand: String = text
            .lines()
            .filter(|l| !l.starts_with("justify-test-only "))
            .map(|l| format!("{l}\n"))
            .collect();
        std::fs::write(&path, hand).unwrap();
        let check = run_check(&args(&root, &["check", "--base-file", &base_arg])).unwrap();
        assert_eq!(check.code, REFUSE, "{:?}", check.lines);
        assert!(
            check
                .lines
                .iter()
                .any(|l| l.contains("guest:p:g: test-only declarations raised from 0 to 1")),
            "{:?}",
            check.lines
        );
    }

    /// The compiler half doesn't let the walk decide which crates it may
    /// speak about: an artifact under the root that no counted package owns
    /// refuses, while a registry crate and a declared external root don't.
    #[test]
    fn an_uncounted_crate_rustc_builds_refuses() {
        let tree = Tree::new(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"p\"]\nexclude = [\"sub\", \"vendor\"]\n",
            ),
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", BLOCK),
        ]);
        let scope =
            parse_test_only("[[external-root]]\ndir = \"vendor\"\nreason = \"a submodule\"\n")
                .unwrap();
        let census = run_census(&tree.0, &scope, &[]).unwrap();
        let at = |rel: &str| uncounted_artifact(Some(&tree.0.join(rel)), &tree.0, &census);
        assert!(
            at("sub/q/Cargo.toml")
                .is_some_and(|l| l.contains("rustc builds the crate at sub/q/Cargo.toml")),
            "an excluded crate rustc builds must refuse"
        );
        assert_eq!(at("vendor/q/Cargo.toml"), None);
        assert_eq!(
            uncounted_artifact(
                Some(Path::new("/home/x/.cargo/registry/src/q/Cargo.toml")),
                &tree.0,
                &census
            ),
            None
        );
    }

    /// rustc's dependency-info format: Make rules with escaped spaces,
    /// doubled `$`, comments and prerequisite-free rules.
    #[test]
    fn dep_info_files_parse_as_make_rules() {
        let text = "/t/libp-1.rmeta: src/lib.rs src/a\\ b.rs src/c$$d.rs\n\
                    \n\
                    # env-dep:CARGO_PKG_NAME=p\n\
                    src/lib.rs:\n";
        assert_eq!(
            parse_dep_info(text),
            vec![
                PathBuf::from("src/lib.rs"),
                PathBuf::from("src/a b.rs"),
                PathBuf::from("src/c$d.rs"),
            ]
        );
    }

    /// The compiler decides which files a production build compiles. These
    /// run real `cargo check --locked`, offline: a module whose path rustc
    /// resolves differently from the census refuses by construction, a build
    /// script's dependency-info is found, and an extra pass is covered too.
    /// Buck test hosts have no cargo, so the Buck build (which sets
    /// `--cfg buck_build`) declares this test ignored with its reason; the
    /// Cargo build of this script runs it.
    #[test]
    #[cfg_attr(
        buck_build,
        ignore = "runs a real cargo, which Buck test hosts lack; the Cargo build of this script (rust-script --test) runs it"
    )]
    fn rustc_dependency_output_decides_the_production_file_set() {
        let lock = "version = 4\n\n[[package]]\nname = \"p\"\nversion = \"0.1.0\"\n";
        let run = |files: &[(&str, &str)], extra: &[&str]| {
            let mut files = files.to_vec();
            files.push(("scripts/unsafe-scope.toml", ""));
            let tree = Tree::new(&files);
            let root = tree.0.clone();
            let mut argv = vec![
                "--root".to_string(),
                root.display().to_string(),
                "compare-dep-info".to_string(),
            ];
            argv.extend(extra.iter().map(|s| s.to_string()));
            let args = parse_args(&argv).unwrap().unwrap();
            (run_compare_dep_info(&args), tree)
        };
        let lib = "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
                   [features]\nextra = []\n";
        // Clean, in a workspace (rustc runs in the workspace root, so relative
        // paths are relative to it): the lib and the build script are found,
        // and an extra pass with a feature reaches its module too.
        let (outcome, _tree) = run(
            &[
                (
                    "Cargo.toml",
                    "[workspace]\nmembers = [\"p\"]\nresolver = \"2\"\n",
                ),
                ("Cargo.lock", lock),
                ("p/Cargo.toml", lib),
                ("p/build.rs", "fn main() {}\n"),
                (
                    "p/src/lib.rs",
                    "pub mod a;\n#[cfg(feature = \"extra\")]\npub mod b;\n",
                ),
                ("p/src/a.rs", "pub fn f() {}\n"),
                ("p/src/b.rs", "pub fn g() {}\n"),
            ],
            &["--extra-pass", ".=--workspace --features p/extra"],
        );
        let outcome = outcome.unwrap();
        assert_eq!(outcome.code, PASS, "{:?}", outcome.lines);
        assert!(
            outcome.lines[0].contains(
                "4 production targets (custom-build 2, lib 2), 4 source files under the root"
            ),
            "{:?}",
            outcome.lines
        );
        // The census follows Cargo's side of cfg_attr(not(buck_build)); a
        // build with --cfg buck_build compiles the other file, which the
        // census counts as unreached: rustc's output refuses it.
        let (outcome, _tree) = run(
            &[
                ("p/Cargo.toml", lib),
                ("p/Cargo.lock", lock),
                (
                    "p/src/lib.rs",
                    "#[cfg_attr(not(buck_build), path = \"other.rs\")]\npub mod m;\n",
                ),
                ("p/src/m.rs", "pub fn f() { unsafe {} }\n"),
                ("p/src/other.rs", "pub fn f() {}\n"),
                (
                    "p/.cargo/config.toml",
                    "[build]\nrustflags = [\"--cfg\", \"buck_build\"]\n",
                ),
            ],
            &[],
        );
        let outcome = outcome.unwrap();
        assert_eq!(outcome.code, REFUSE, "{:?}", outcome.lines);
        assert!(
            outcome.lines.iter().any(|l| l.contains(
                "rustc compiles p/src/m.rs for lib p of p (a production build), but the census counts it as unreached"
            )),
            "{:?}",
            outcome.lines
        );
        // Without a lockfile, --locked refuses rather than resolving.
        let (outcome, _tree) = run(&[("p/Cargo.toml", lib), ("p/src/lib.rs", "")], &[]);
        assert!(
            outcome
                .unwrap_err()
                .contains("cargo check --locked --workspace")
        );
        // Options naming no workspace are refused by name.
        for option in ["--check-target", "--skip-workspace", "--extra-pass"] {
            let (outcome, _tree) = run(
                &[
                    ("p/Cargo.toml", lib),
                    ("p/Cargo.lock", lock),
                    ("p/src/lib.rs", ""),
                ],
                &[option, "nowhere=x"],
            );
            let err = outcome.unwrap_err();
            assert!(err.contains(&format!("{option} names nowhere")), "{err}");
        }
        // A skipped workspace is named with its reason.
        let (outcome, _tree) = run(
            &[
                ("p/Cargo.toml", lib),
                ("p/Cargo.lock", lock),
                ("p/src/lib.rs", ""),
                ("q/Cargo.toml", lib),
                ("q/src/lib.rs", ""),
            ],
            &["--skip-workspace", "q=no lockfile"],
        );
        let outcome = outcome.unwrap();
        assert!(
            outcome
                .lines
                .iter()
                .any(|l| l == "skipped workspace q: no lockfile (the walk alone counts it)"),
            "{:?}",
            outcome.lines
        );
    }

    /// What rustc lists that the census cannot count refuses, read here from
    /// a given dependency-info file: unsafe Rust code in a file that is not
    /// `.rs` (a whole file, an expression or block statements), and a file
    /// outside the root or in a directory the census treats as another
    /// repository's. Prose that mentions the word is not code.
    #[test]
    fn dependency_info_the_census_cannot_count_refuses() {
        let tree = Tree::new(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"p\"]\nexclude = [\"ext\"]\n",
            ),
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", ""),
            ("p/src/items.inc", "pub fn g() { unsafe {} }\n"),
            ("p/src/expr.inc", "unsafe { *(&7u8 as *const u8) }\n"),
            ("p/src/stmts.inc", "let x = 1;\nunsafe { x };\n"),
            ("p/notes.txt", "unsafe is a word here, not code\n"),
            ("ext/x.rs", BLOCK),
            ("scripts/unsafe-scope.toml", ""),
        ]);
        let outside =
            std::env::temp_dir().join(format!("census-outside-{}.rs", std::process::id()));
        std::fs::write(&outside, BLOCK).unwrap();
        let dep_info = tree.0.join("lib.d");
        std::fs::write(
            &dep_info,
            format!(
                "/t/libp.rmeta: p/src/lib.rs p/src/items.inc p/src/expr.inc p/src/stmts.inc \
                 p/notes.txt ext/x.rs {}\n",
                outside.display()
            ),
        )
        .unwrap();
        let args = parse_args(&[
            "--root".to_string(),
            tree.0.display().to_string(),
            "compare-dep-info".to_string(),
            "--dep-info".to_string(),
            dep_info.display().to_string(),
        ])
        .unwrap()
        .unwrap();
        let outcome = run_compare_dep_info(&args).unwrap();
        let _ = std::fs::remove_file(&outside);
        assert_eq!(outcome.code, REFUSE, "{:?}", outcome.lines);
        for (file, wanted) in [
            ("p/src/items.inc", "Rust code with 1 unsafe tokens"),
            ("p/src/expr.inc", "Rust code with 1 unsafe tokens"),
            ("p/src/stmts.inc", "Rust code with 1 unsafe tokens"),
            ("ext/x.rs", "in a directory the census does not scan"),
            ("census-outside-", "outside the scanned root"),
        ] {
            assert!(
                outcome
                    .lines
                    .iter()
                    .any(|l| l.contains(file) && l.contains(wanted)),
                "{file}: {:?}",
                outcome.lines
            );
        }
        assert!(!outcome.lines.iter().any(|l| l.contains("notes.txt")));
    }

    /// A production target whose dependency-info file cannot be found
    /// refuses by name, rather than being skipped: driven through a stand-in
    /// cargo that reports one library artifact with no `.d` beside it.
    #[test]
    fn a_production_target_without_dependency_info_refuses() {
        use std::os::unix::fs::PermissionsExt;
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", ""),
            ("out/libp-1.rmeta", ""),
            ("scripts/unsafe-scope.toml", ""),
        ]);
        let root = std::fs::canonicalize(&tree.0).unwrap();
        let message = serde_json::json!({
            "reason": "compiler-artifact",
            "manifest_path": root.join("p/Cargo.toml"),
            "target": {"kind": ["lib"], "name": "p"},
            "profile": {"test": false},
            "filenames": [root.join("out/libp-1.rmeta")],
        });
        let cargo = root.join("fake-cargo");
        std::fs::write(&cargo, format!("#!/bin/sh\necho '{message}'\n")).unwrap();
        std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).unwrap();
        let args = parse_args(&[
            "--root".to_string(),
            root.display().to_string(),
            "--cargo".to_string(),
            cargo.display().to_string(),
            "compare-dep-info".to_string(),
        ])
        .unwrap()
        .unwrap();
        let outcome = run_compare_dep_info(&args).unwrap();
        assert_eq!(outcome.code, REFUSE, "{:?}", outcome.lines);
        assert!(
            outcome.lines.iter().any(|l| l
                == "REFUSE: no rustc dependency-info file found for lib p of p, a production target"),
            "{:?}",
            outcome.lines
        );
    }

    /// A production target's dependency-info file: beside its output, named
    /// with or without the `lib` prefix; for a build script, the one
    /// `build_script_build-<hash>.d` in its directory. None found is None,
    /// which compare-dep-info refuses by name.
    #[test]
    fn a_target_without_dependency_info_is_found_or_named() {
        let tree = Tree::new(&[
            ("deps/libp-1.rmeta", ""),
            ("deps/p-1.d", ""),
            ("deps/libq-2.rmeta", ""),
            ("build/p-3/build-script-build", ""),
            ("build/p-3/build_script_build-3.d", ""),
            ("build/r-4/build-script-build", ""),
        ]);
        let at = |p: &str| tree.0.join(p);
        assert_eq!(
            artifact_dep_info(&[&at("deps/libp-1.rmeta")], false),
            Some(at("deps/p-1.d"))
        );
        assert_eq!(artifact_dep_info(&[&at("deps/libq-2.rmeta")], false), None);
        assert_eq!(
            artifact_dep_info(&[&at("build/p-3/build-script-build")], true),
            Some(at("build/p-3/build_script_build-3.d"))
        );
        assert_eq!(
            artifact_dep_info(&[&at("build/r-4/build-script-build")], true),
            None
        );
    }

    /// The fourth review's B1 forms, each a way to set a module's path that
    /// the walk does not evaluate: refused by the walk as a pre-check (and,
    /// had it followed a decoy, by rustc's dependency output).
    #[test]
    fn path_attribute_forms_the_walk_cannot_evaluate_refuse() {
        for (lib, wanted) in [
            (
                "#[cfg_attr(all(), cfg_attr(all(), path = \"payload.inc\"))] mod hidden;\n",
                "that sets path, which the census cannot evaluate",
            ),
            (
                "#[cfg_attr(not(buck_build), cfg_attr(all(), path = \"other.rs\"))] mod m;\n",
                "sets path other than as `path = \"...\"`",
            ),
            (
                "#[r#cfg_attr(feature = \"x\", path = \"other.rs\")] mod m;\n",
                "that sets path, which the census cannot evaluate",
            ),
            (
                "#[path = \"m.rs\"]\n#[cfg_attr(not(buck_build), path = \"other.rs\")]\nmod m;\n",
                "more than one path attribute on one module",
            ),
            (
                "#[path = \"m.rs\"]\n#[r#path = \"other.rs\"]\nmod m;\n",
                "more than one path attribute on one module",
            ),
            (
                "#[cfg_attr(buck_build, cfg_attr(all(), path = \"other.rs\"))] mod m;\n",
                "a cfg_attr(buck_build, ...) that sets path other than as `path = \"...\"`",
            ),
        ] {
            let tree = Tree::new(&[
                ("p/Cargo.toml", PACKAGE),
                ("p/src/lib.rs", lib),
                ("p/src/hidden.rs", ""),
                ("p/src/payload.inc", BLOCK),
                ("p/src/m.rs", ""),
                ("p/src/other.rs", BLOCK),
            ]);
            let err = tree.census().unwrap_err();
            assert!(err.contains(wanted), "{lib}: {err}");
        }
        // Raw spellings of the accepted forms are the same attributes, and
        // Buck's side of the cfg_attr pair is passed over.
        for lib in [
            "#[cfg_attr(not(buck_build), path = \"other.rs\")]\n\
             #[cfg_attr(buck_build, path = \"../mapped/other.rs\")]\nmod m;\n",
            "#[r#path = \"other.rs\"] mod m;\n",
            "#[cfg_attr(not(buck_build), r#path = \"other.rs\")] mod m;\n",
        ] {
            let tree = Tree::new(&[
                ("p/Cargo.toml", PACKAGE),
                ("p/src/lib.rs", lib),
                ("p/src/m.rs", ""),
                ("p/src/other.rs", BLOCK),
            ]);
            assert_eq!(
                tree.census().unwrap(),
                expect(&[("p/src/other.rs production", 1)]),
                "{lib}"
            );
        }
        // `#[r#allow(unsafe_code)]` is an allowance like `#[allow(unsafe_code)]`.
        assert_eq!(
            count_unsafe_code_allowances(
                "#[r#allow(unsafe_code)] fn f() {} #[cfg_attr(x, r#expect(unsafe_code))] fn g() {}"
                    .parse()
                    .unwrap()
            ),
            2
        );
    }

    /// The review probes (second version F1a-c, third version P1, P2 and
    /// P6, fourth version N1, N3 and N4): each shape that hid a file from an
    /// earlier walk now refuses,
    /// either because the walk follows it (and production rises) or because
    /// the walk refuses it as a construct it cannot place.
    #[test]
    fn every_review_probe_refuses() {
        // (label, lib.rs, extra files, text the refusal must contain)
        let probes: &[(&str, &str, &[(&str, &str)], &str)] = &[
            (
                "F1a pass-through macro",
                "macro_rules! p { ($($t:tt)*) => { $($t)* } }\np! { mod hidden; }\n",
                &[("p/src/hidden.rs", BLOCK)],
                "a macro call declares an out-of-line module",
            ),
            (
                "F1b module inside an include! fragment",
                "pub fn f() -> u8 { include!(\"frag.rs\") }\n",
                &[
                    ("p/src/frag.rs", "{ #[path = \"h.rs\"] mod h; h::f() }\n"),
                    ("p/src/h.rs", "pub fn f() -> u8 { unsafe { 1 } }\n"),
                ],
                "an include! fragment declares an out-of-line module",
            ),
            (
                "F1c renamed include",
                "use std::include as grab;\npub fn g() -> u8 { grab!(\"x.rs\") }\n",
                &[("p/src/x.rs", "unsafe { 2 }\n")],
                "a use that imports include!",
            ),
            (
                "P1 renamed include of a non-.rs payload",
                "use std::include as grab;\npub fn g() -> u8 { grab!(\"seat_p1.inc\") }\n",
                &[("p/src/seat_p1.inc", "unsafe { 3 }\n")],
                "a use that imports include!",
            ),
            (
                "P2 pass-through macro with a non-.rs path",
                "macro_rules! p { ($($t:tt)*) => { $($t)* } }\np! { #[path = \"seat_p2.txt\"] mod seat_p2; }\n",
                &[("p/src/seat_p2.txt", BLOCK)],
                "a macro call declares an out-of-line module",
            ),
            (
                "P6 pass-through path to a test target's file",
                "macro_rules! p { ($($t:tt)*) => { $($t)* } }\np! { #[path = \"../tests/seat_p6.rs\"] mod seat_p6; }\n",
                &[("p/tests/seat_p6.rs", BLOCK)],
                "a macro call declares an out-of-line module",
            ),
            (
                "leftover mod in a macro call",
                "some_macro!(fn x, mod leftover;);\n",
                &[("p/src/leftover.rs", BLOCK)],
                "a macro call declares an out-of-line module",
            ),
            (
                "N1 include! in a macro_rules! body, called from a submodule",
                "macro_rules! inc { () => { include!(\"seat_items.rs\"); } }\nmod seat_sub;\n",
                &[
                    ("p/src/seat_items.rs", "fn decoy() {}\n"),
                    (
                        "p/src/seat_sub/mod.rs",
                        "inc!();\n#[cfg(test)] mod seat_items;\n",
                    ),
                    ("p/src/seat_sub/seat_items.rs", BLOCK),
                ],
                "a macro_rules! body calls include!",
            ),
            (
                "N3 mod inside an included file",
                "include!(\"seat_inc/items.rs\");\n\
                 #[cfg(test)] #[path = \"seat_inc/seat_helper.rs\"] mod real;\n",
                &[
                    ("p/src/seat_inc/items.rs", "pub mod seat_helper;\n"),
                    ("p/src/seat_inc/items/seat_helper.rs", "fn decoy() {}\n"),
                    ("p/src/seat_inc/seat_helper.rs", BLOCK),
                ],
                "p/src/seat_inc/seat_helper.rs: production unsafe tokens rose from 0 to 1",
            ),
            (
                "N4 macro wrapping its input in an inline module",
                "macro_rules! seat_wrap { ($($t:tt)*) => { pub mod seat_gen { $($t)* } } }\n\
                 seat_wrap! { pub mod seat_hidden; }\n\
                 #[cfg(test)] #[path = \"seat_gen/seat_hidden.rs\"] mod real;\n",
                &[
                    ("p/src/seat_hidden.rs", "fn decoy() {}\n"),
                    ("p/src/seat_gen/seat_hidden.rs", BLOCK),
                ],
                "a macro_rules! body wraps its input in an inline module",
            ),
            (
                "G1 renamed include inside a macro_rules! body",
                "macro_rules! m { () => { use std::include as g; g!(\"seat_g1.rs\"); } }\n",
                &[("p/src/seat_g1.rs", BLOCK)],
                "a macro_rules! body names include without calling it",
            ),
            (
                "G1 renamed include inside an include! fragment",
                "pub fn f() -> u8 { include!(\"frag.rs\") }\n",
                &[(
                    "p/src/frag.rs",
                    "{ use core::include as g; g!(\"seat_g1.rs\") }\n",
                )],
                "an include! fragment names include without calling it",
            ),
            (
                "G2 wrapper receiving the mod keyword through a fragment",
                "macro_rules! w { ($k:tt $n:ident; $($t:tt)*) => { $k $n { $($t)* } } }\n\
                 w! { mod gen; pub mod hidden; }\n",
                &[
                    ("p/src/gen.rs", "fn decoy() {}\n"),
                    ("p/src/hidden.rs", "fn decoy() {}\n"),
                    ("p/src/gen/hidden.rs", BLOCK),
                ],
                "a macro call declares an out-of-line module",
            ),
        ];
        for (label, lib, extra, wanted) in probes {
            let tree = Tree::new(&[
                ("p/Cargo.toml", PACKAGE),
                ("p/src/lib.rs", ""),
                ("scripts/unsafe-scope.toml", ""),
            ]);
            let root = tree.0.clone();
            run_write(&args(&root, &["write", "--init"])).unwrap();
            std::fs::write(root.join("p/src/lib.rs"), lib).unwrap();
            for (path, body) in extra.iter() {
                let path = root.join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, body).unwrap();
            }
            let refusal = match run_check(&args(&root, &["check"])) {
                Ok(check) => {
                    assert_eq!(check.code, REFUSE, "{label}: {:?}", check.lines);
                    check.lines.join("\n")
                }
                Err(err) => err,
            };
            assert!(refusal.contains(wanted), "{label}: {refusal}");
        }
    }

    /// The landing-branch setting follows ci/landing-branches.env's rule: the
    /// variable when set (even empty), else the file's one KEY=value line,
    /// and a missing, empty, repeated or malformed setting refuses.
    #[test]
    fn the_landing_branch_setting_is_strict() {
        let var = "REVERIE_LANDING_BRANCH";
        let resolve = |env: Option<&str>, file: Option<&str>| {
            let tree = Tree::new(&[("ci/.keep", "")]);
            let path = tree.0.join("ci/landing-branches.env");
            if let Some(text) = file {
                std::fs::write(&path, text).unwrap();
            }
            resolve_branch(var, env.map(OsString::from), &path)
        };
        assert_eq!(resolve(Some("integration"), None).unwrap(), "integration");
        let good = "# comment\n\nHERMIT_LANDING_BRANCH=main\nREVERIE_LANDING_BRANCH=main\n";
        assert_eq!(resolve(None, Some(good)).unwrap(), "main");
        for (env, file, wanted) in [
            (
                Some(""),
                Some(good),
                "environment variable REVERIE_LANDING_BRANCH gives",
            ),
            (
                None,
                Some("REVERIE_LANDING_BRANCH=\n"),
                "which is not a branch name",
            ),
            (
                None,
                Some("REVERIE_LANDING_BRANCH=main\nREVERIE_LANDING_BRANCH=next\n"),
                "sets REVERIE_LANDING_BRANCH more than once",
            ),
            (
                None,
                Some("REVERIE_LANDING_BRANCH=main\nnot a setting\n"),
                "landing-branches.env:2 is not a KEY=value line",
            ),
            (
                None,
                Some("HERMIT_LANDING_BRANCH=main\n"),
                "does not set REVERIE_LANDING_BRANCH",
            ),
            (None, None, "and REVERIE_LANDING_BRANCH is not set"),
            (
                None,
                Some("REVERIE_LANDING_BRANCH=a..b\n"),
                "which is not a branch name",
            ),
        ] {
            let err = resolve(env, file).unwrap_err();
            assert!(err.contains(wanted), "{env:?} {file:?}: {err}");
        }
    }

    #[test]
    fn unreached_files_are_held_per_file() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", ""),
            ("p/src/stray.rs", "fn s() {}\n"),
            ("drop/q.rs", BLOCK),
            ("scripts/unsafe-scope.toml", ""),
        ]);
        let root = tree.0.clone();
        run_write(&args(&root, &["write", "--init", "--exclude-dir", "drop"])).unwrap();
        let text = std::fs::read_to_string(root.join("scripts/unsafe-baseline.txt")).unwrap();
        assert!(text.contains("unreached p/src/stray.rs 0\n"), "{text}");
        assert!(
            !text.contains("drop/q.rs"),
            "an excluded directory is left out: {text}"
        );
        // Without the exclusion, the excluded file is a new unreached file.
        let check = run_check(&args(&root, &["check"])).unwrap();
        assert!(
            check
                .lines
                .iter()
                .any(|l| l
                    .contains("drop/q.rs: a new file that no target reaches (1 unsafe tokens)")),
            "{:?}",
            check.lines
        );
        // Unsafe added to a held unreached file is a rise.
        std::fs::write(root.join("p/src/stray.rs"), BLOCK).unwrap();
        let check = run_check(&args(&root, &["check", "--exclude-dir", "drop"])).unwrap();
        assert!(
            check.lines.iter().any(|l| l.contains(
                "p/src/stray.rs: unsafe tokens in a file no target reaches rose from 0 to 1"
            )),
            "{:?}",
            check.lines
        );
        // A justified new unreached file passes; removing one refuses until written.
        std::fs::write(root.join("p/src/stray.rs"), "fn s() {}\n").unwrap();
        std::fs::write(root.join("p/src/later.rs"), "").unwrap();
        assert!(
            run_write(&args(&root, &["write", "--exclude-dir", "drop"]))
                .unwrap_err()
                .contains("--justify-unreached p/src/later.rs=<reason>")
        );
        run_write(&args(
            &root,
            &[
                "write",
                "--exclude-dir",
                "drop",
                "--justify-unreached",
                "p/src/later.rs=a fixture",
            ],
        ))
        .unwrap();
        assert_eq!(
            run_check(&args(&root, &["check", "--exclude-dir", "drop"]))
                .unwrap()
                .code,
            PASS
        );
        std::fs::remove_file(root.join("p/src/later.rs")).unwrap();
        let check = run_check(&args(&root, &["check", "--exclude-dir", "drop"])).unwrap();
        assert!(
            check
                .lines
                .iter()
                .any(|l| l
                    .contains("p/src/later.rs: a file the baseline holds as unreached is gone")),
            "{:?}",
            check.lines
        );
    }

    #[test]
    fn a_workspace_exclude_cannot_excuse_scanned_source() {
        // The plant a reviewer ran: the root workspace excludes vendored, and
        // vendored's own manifest tries to exclude ../p in turn. The walk
        // prunes only --exclude-dir, so that manifest is read, and without
        // this rule the census counts only q and passes its own check.
        let tree = Tree::new(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"p\", \"q\"]\nexclude = [\"vendored\"]\n",
            ),
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", BLOCK),
            (
                "q/Cargo.toml",
                "[package]\nname = \"q\"\nversion = \"0.1.0\"\n",
            ),
            ("q/src/lib.rs", ""),
            (
                "vendored/Cargo.toml",
                "[workspace]\nmembers = []\nexclude = [\"../p\"]\n",
            ),
            ("scripts/unsafe-scope.toml", ""),
        ]);
        let error = run_write(&args(&tree.0, &["write", "--init"])).unwrap_err();
        assert!(
            error.contains("vendored/Cargo.toml: workspace exclude \"../p\" doesn't lie under"),
            "{error}"
        );
        // An exclude inside its own subtree still works, wherever it's read.
        std::fs::write(
            tree.0.join("vendored/Cargo.toml"),
            "[workspace]\nmembers = []\nexclude = [\"nested\"]\n",
        )
        .unwrap();
        run_write(&args(&tree.0, &["write", "--init"])).unwrap();
        let text = std::fs::read_to_string(tree.0.join("scripts/unsafe-baseline.txt")).unwrap();
        assert!(text.contains("p/src/lib.rs"), "{text}");
    }

    #[test]
    fn an_excluded_directory_is_never_entered() {
        // What a fetch leaves inside a checkout: a registry crate whose
        // published tarball drops an example's root file, a manifest that
        // does not parse at all, and a workspace exclude reaching back out
        // of the excluded directory. None of it is this tree's source, and
        // with --exclude-dir the census reads none of it. Without the flag
        // the same tree refuses, so the pass isn't vacuous.
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", ""),
            (
                "ignored/registry/nom/Cargo.toml",
                "[package]\nname = \"nom\"\nversion = \"7.1.3\"\nedition = \"2021\"\n\n[[example]]\nname = \"custom_error\"\n",
            ),
            ("ignored/registry/nom/src/lib.rs", BLOCK),
            ("ignored/broken/Cargo.toml", "this is not [ toml"),
            (
                "ignored/escape/Cargo.toml",
                "[workspace]\nmembers = []\nexclude = [\"../../p\"]\n",
            ),
            ("scripts/unsafe-scope.toml", ""),
        ]);
        let root = tree.0.clone();
        run_write(&args(
            &root,
            &["write", "--init", "--exclude-dir", "ignored"],
        ))
        .unwrap();
        let text = std::fs::read_to_string(root.join("scripts/unsafe-baseline.txt")).unwrap();
        assert!(!text.contains("ignored/"), "{text}");
        assert_eq!(
            run_check(&args(&root, &["check", "--exclude-dir", "ignored"]))
                .unwrap()
                .code,
            PASS
        );
        // The compiler comparisons walk the tree again for virtual workspace
        // roots, and they stay out of the excluded directory too.
        let census = load_census(&args(&root, &["check", "--exclude-dir", "ignored"])).unwrap();
        assert_eq!(
            workspace_roots(&root, &census).unwrap(),
            vec![PathBuf::from("p")]
        );
        // The plant: without the flag the generated tree stops the census.
        assert!(run_check(&args(&root, &["check"])).is_err());
    }

    #[test]
    fn the_cargo_metadata_comparison_names_every_difference() {
        let tree = Tree::new(&[
            ("p/Cargo.toml", PACKAGE),
            ("p/src/lib.rs", ""),
            ("p/src/main.rs", ""),
            ("scripts/unsafe-scope.toml", ""),
        ]);
        let root = std::fs::canonicalize(&tree.0).unwrap();
        let metadata = |targets: &str| {
            format!("{{\"packages\": [{{\"name\": \"p\", \"targets\": [{targets}]}}]}}")
        };
        let lib = format!(
            "{{\"kind\": [\"lib\"], \"name\": \"p\", \"src_path\": \"{}\"}}",
            root.join("p/src/lib.rs").display()
        );
        let bin = format!(
            "{{\"kind\": [\"bin\"], \"name\": \"p\", \"src_path\": \"{}\"}}",
            root.join("p/src/main.rs").display()
        );
        let json = root.join("metadata.json");
        let compare = |doc: String| {
            std::fs::write(&json, doc).unwrap();
            let json_arg = json.display().to_string();
            run_compare_metadata(&args(
                &root,
                &["compare-cargo-metadata", "--metadata-json", &json_arg],
            ))
            .unwrap()
        };
        let same = compare(metadata(&format!("{lib}, {bin}")));
        assert_eq!(same.code, PASS, "{:?}", same.lines);
        // A broken copy of cargo's answer: one target missing, one renamed.
        let broken = compare(metadata(&lib.replace("\"name\": \"p\"", "\"name\": \"q\"")));
        assert_eq!(broken.code, REFUSE);
        assert_eq!(broken.lines.len(), 4, "{:?}", broken.lines);
    }

    #[test]
    fn normalize_keeps_climbs_above_the_start() {
        assert_eq!(normalize(Path::new("a/b/../c")), PathBuf::from("a/c"));
        assert_eq!(normalize(Path::new("a/../../x")), PathBuf::from("../x"));
        assert_eq!(
            normalize(Path::new("../../x/./y")),
            PathBuf::from("../../x/y")
        );
    }
}
