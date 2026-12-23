# Unreleased changelog entries

Each file here is one entry for the next release, and the change that makes
the entry true adds the file. Entries used to go at the top of the
Unreleased section in `CHANGELOG.md`, where any two concurrent changes
conflicted however unrelated their code was, so please don't add one there
again: `CHANGELOG.md` holds released versions, and this directory holds
what hasn't been released yet.

## Writing an entry

Name the file for the change, in lowercase letters and digits joined by
hyphens, as in `ptrace-child-sigtrap-exit.md`. There's no date, type or diff
number in the name, because a change has no diff number when you write its
entry and the day you write it isn't the day it lands. If another change
has taken the name you wanted, pick a more specific one rather than adding
your entry to their file.

The file holds exactly the text the release will carry, which is one
bullet with everything else indented under it:

```markdown
- reverie-ptrace: the backend now delivers the notice a Tool has to see,
  and the entry says what a Tool author can now rely on or has to do
  differently, including what still doesn't work.
  - A consequence that deserves its own line, such as an interface a
    `Tool` implementation must now provide, goes in a sub-bullet.
```

Write for someone deciding whether to take the release. The entries in
`CHANGELOG.md` are the model: they name the crate, backend or call, say
what changed from the Tool's or the guest's side, and admit the limits
that remain. A change no Tool author can observe doesn't need an entry at
all, and a fragment shouldn't claim a version bump, since Reverie's
packages move together at a release and the release decides what they
move to. LiteInst keeps its own `liteinst/CHANGELOG.md`, with its own
versions; an entry about the `liteinst` crate alone belongs there, and
one about what Reverie does with it belongs here.

Run `./scripts/changelog.rs check` before you submit. It names every file
here that isn't a well-formed entry, every entry that appears twice, and
any hand-written entry in the Unreleased section, all in one run.

## Making a release

`./scripts/changelog.rs assemble VERSION` moves these files into a new
`## VERSION` section in `CHANGELOG.md` and deletes exactly the files it
moved. It checks first and changes nothing when the check fails, it refuses
an empty directory, and VERSION has to come after the newest release
already in the file.

That's the mechanical step only. Entries arrive in file-name order, which
means nothing, so the release change still adds the date and summary
prose, separates the incompatible changes as the 0.5.8 section does, puts
the entries in the order readers should meet them, and aligns the
first-party package versions. An entry that lands while the release change
is in flight simply stays here for the next one.
