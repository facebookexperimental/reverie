#!/usr/bin/env python3
# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

"""List every include! invocation under a directory, for the Rustfmt gate.

cargo fmt does not expand include!, so scripts/rustfmt-gate.sh checks each
include! target of a scoped tree directly. This finds every invocation of
any spelling (`include!`, `include !`, with parentheses, brackets or braces,
on one line or several), skipping comments and string, raw-string and char
literals, and prints one tab-separated line per invocation:

  OK   <file> <line> <target>    the argument is one plain string literal in
                                 parentheses naming a relative .rs file
  BAD  <file> <line> <snippet>   any other form (a raw string, brackets or
                                 braces, a macro argument, a non-.rs target)

The gate checks every OK target and fails on any BAD line by file:line: it
cannot tell what such a form would include. There is no list of accepted
spellings to grow.

Usage: rustfmt-include-scan.py DIR | --self-test
"""

import os
import re
import sys
import tempfile

IDENT = re.compile(r"[A-Za-z0-9_]")
RAW_STRING = re.compile(r'b?r(#*)"')
PLAIN = re.compile(r'\s*\(\s*"([^"\\\n]*)"\s*,?\s*\)')
INVOCATION = re.compile(r"include\s*!")


def skip_block_comment(text, i):
    depth, i = 1, i + 2
    while i < len(text) and depth:
        if text.startswith("/*", i):
            depth, i = depth + 1, i + 2
        elif text.startswith("*/", i):
            depth, i = depth - 1, i + 2
        else:
            i += 1
    return i


def skip_string(text, i):
    """i is at the opening quote; returns the offset after the closing one."""
    i += 1
    while i < len(text) and text[i] != '"':
        i += 2 if text[i] == "\\" else 1
    return i + 1


def skip_char_or_lifetime(text, i):
    if text.startswith("\\", i + 1):
        j = text.find("'", i + 3)
        return len(text) if j < 0 else j + 1
    if i + 2 < len(text) and text[i + 2] == "'":
        return i + 3
    return i + 1


def code_offsets(text):
    """The offsets of the characters outside comments and literals."""
    offsets = set()
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        after_ident = bool(i) and bool(IDENT.match(text[i - 1]))
        raw = RAW_STRING.match(text, i) if c in "rb" and not after_ident else None
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            i = skip_block_comment(text, i)
        elif raw:
            close = '"' + raw.group(1)
            j = text.find(close, raw.end())
            i = n if j < 0 else j + len(close)
        elif c == "b" and not after_ident and text.startswith('b"', i):
            i = skip_string(text, i + 1)
        elif c == '"':
            i = skip_string(text, i)
        elif c == "'":
            i = skip_char_or_lifetime(text, i)
        else:
            offsets.add(i)
            i += 1
    return offsets


def scan_text(path, text):
    code = code_offsets(text)
    for match in INVOCATION.finditer(text):
        at = match.start()
        if at not in code or (at and IDENT.match(text[at - 1])):
            continue
        line = text.count("\n", 0, at) + 1
        arg = PLAIN.match(text, match.end())
        target = arg.group(1) if arg else ""
        if arg and target.endswith(".rs") and not target.startswith("/"):
            yield ("OK", path, line, target)
        else:
            end = text.find("\n", at)
            yield ("BAD", path, line, text[at : None if end < 0 else end].strip())


def scan(root):
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            if name.endswith(".rs"):
                path = os.path.join(base, name)
                with open(path, encoding="utf-8") as handle:
                    yield from scan_text(path, handle.read())


SELF_TEST = {
    "plain.rs": 'include!("ok.rs");\n',
    "raw.rs": 'fn f() {}\ninclude!(r"bad.rs");\n',
    "raw_hash.rs": 'include!(r#"bad.rs"#);\n',
    "brackets.rs": 'include!["bad.rs"];\n',
    "braces.rs": 'include! {"bad.rs"}\n',
    "spaced.rs": 'include ! ("ok.rs");\n',
    "multiline.rs": 'include!(\n    "ok.rs"\n);\n',
    "macro_arg.rs": 'include!(concat!("b", "ad.rs"));\n',
    "not_rs.rs": 'include!("bad.txt");\n',
    "skipped.rs": (
        'const S: &str = "include!(\\"no.rs\\")";\n'
        '// include!("no.rs")\n'
        '/* include!("no.rs") /* nested */ */\n'
        'const R: &str = r#"include!("no.rs")"#;\n'
        'const T: &str = include_str!("no.txt");\n'
        'my_include!("no.rs");\n'
    ),
    "char_quote.rs": "const Q: char = '\"';\nconst E: char = '\\'';\ninclude!(\"ok.rs\");\n",
}
SELF_TEST_EXPECTED = [
    ("BAD", "braces.rs", 1, 'include! {"bad.rs"}'),
    ("BAD", "brackets.rs", 1, 'include!["bad.rs"];'),
    ("OK", "char_quote.rs", 3, "ok.rs"),
    ("BAD", "macro_arg.rs", 1, 'include!(concat!("b", "ad.rs"));'),
    ("OK", "multiline.rs", 1, "ok.rs"),
    ("BAD", "not_rs.rs", 1, 'include!("bad.txt");'),
    ("OK", "plain.rs", 1, "ok.rs"),
    ("BAD", "raw.rs", 2, 'include!(r"bad.rs");'),
    ("BAD", "raw_hash.rs", 1, 'include!(r#"bad.rs"#);'),
    ("OK", "spaced.rs", 1, "ok.rs"),
]


def self_test():
    with tempfile.TemporaryDirectory() as root:
        for name, text in SELF_TEST.items():
            with open(os.path.join(root, name), "w", encoding="utf-8") as handle:
                handle.write(text)
        found = [
            (kind, os.path.relpath(path, root), line, detail)
            for kind, path, line, detail in scan(root)
        ]
    if found != SELF_TEST_EXPECTED:
        print("rustfmt-include-scan self-test FAILED:", file=sys.stderr)
        for row in found:
            print(f"  found    {row}", file=sys.stderr)
        for row in SELF_TEST_EXPECTED:
            print(f"  expected {row}", file=sys.stderr)
        return 1
    print(f"rustfmt-include-scan self-test: {len(SELF_TEST)} files, {len(found)} invocations")
    return 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) != 1 or not os.path.isdir(argv[0]):
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    for kind, path, line, detail in scan(argv[0]):
        print(f"{kind}\t{path}\t{line}\t{detail}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
