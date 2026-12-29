# Build results: `--out`, `moat get` and `--rev`

Only what Git knows comes back [as a branch](run.md#workspace). What `.gitignore` names is lost with the VM: a program
that `make` has built, a test report, coverage, screenshots. This is the second way out, for files that do not belong in Git.

```bash
moat run --out coverage/ claude              # a report from the session of an agent
moat run --out dist/ -- make dist            # a build without an agent
moat get 4be1c0 coverage/                    # while the session runs
moat outputs                                 # what is there, with its size
moat outputs prune                           # remove what is older than 30 days
```

A project can write down its paths in `moat.toml`:

```toml
[output]
paths = ["dist", "coverage"]
```

- **Paths** are files or directories in the workspace, relative and without `..`, at most 64. `.` is refused: it would be
  the whole workspace. Paths outside stay out, above all the home directory, because with a subscription the sign-in is
  there. That is against mistakes: an agent that wants to can copy the file into the workspace, as it can commit it.
- **They go to** `outputs/<session>/` in the [state directory](run.md#files-on-the-host), each at its place below the
  workspace. `--out-dir <DIR>` takes another directory, which has to be empty or not exist yet.
- **Also after a failure** of the program: that is when a test report is needed most. Not if the [setup](setup.md) fails,
  because then nothing has run.
- **Named paths stay out of the branch** as long as Git does not track them. Otherwise a `coverage/` that is not in
  `.gitignore` would also be in the last commit. Changes in files that Git tracks come back on the branch as always.
- **`[output]` needs no yes** of the user. It opens nothing, and it can choose neither the target nor the limit. Whoever
  [goes on without the file](policy.md#whose-policy-it-is) goes on without its paths, too.

Caches such as `target/` or `node_modules/` are no results. They are for the planned cache disk per project.

## What `moat` exits with

| The program | A path from `--out` | `moat` exits with |
|---|---|---|
| fails | whatever became of it | the code of the program |
| succeeds | is there | 0 |
| succeeds | is missing, or did not come back completely | 125, so that CI notices |

A path is missing if nothing arrived for it, also if there was only a symbolic link, or a directory of which everything
was left out. It did not come back completely if `tar` could not read all of it. **If only some files are left out, such as
a link next to a library, Moat names them and that is no failure:** many builds make links. For paths from `moat.toml` there is
only a notice, because not every session makes a build. `moat get` exits with 125 if one of its paths is missing.

## A clean build

A program that was built in the session of an agent cannot be trusted, even if the branch looks clean: the agent can have
changed the compiler in the VM, or the finished file. So work and build are separate:

1. The agent works, and its commits come back as `moat/4be1c0`.
2. The user reviews the branch.
3. `moat run --rev moat/4be1c0 --out dist/ -- make dist` builds exactly this commit in a fresh VM without an agent.

`--rev` takes everything that names a commit in the repository. Moat looks once which one that is, before anything
starts, and says so. A branch that moves meanwhile changes nothing.

- **The `moat.toml` that counts is the one in the user's checkout**, not the one of the commit. But a script that it names
  in `[setup]` is [part of the workspace](setup.md#the-scripts), so it is that of the commit.
- **The way in:** `git bundle` packs only what has a name, and the user's repository shall get no new one. So Moat has
  `git pack-objects` pack the commit there, and writes the few lines of a bundle in front of that.
- A malicious dependency can still change the result, but reaches only the hosts of the policy. A clean build must not
  share a cache disk with an agent.

## How the files get to the host

1. The program ends, and Moat ends everything else in the VM, as always.
2. The branch comes first, because it matters more, and then the sign-in, if one is kept. If one of the three fails, the
   others still come back. Ctrl-C while the files are on their way gives up only them.
3. `tar` in the VM packs the named paths as the user of the image. The host writes the stream to a file without reading
   it, and stops at the limit. The [protocol](proto.md) is the same: it is the output of a program.
4. The VM ends. Only then the host reads the archive, as with the Git bundle. `moat get` is the exception, like
   [`moat pull`](attach.md#pull).
5. Moat unpacks into a new directory next to the target and gives it the name of the target when everything is there. So
   half a result never looks finished.
6. Moat says where it is, how many files and bytes, and what it has left out. The [log](log.md) of the session has the
   numbers. `moat get` does its work in the client, so it is not in the log.

The image needs `tar`, but only if paths are named. That of GNU and that of BusyBox work. For a moment the host needs the
space twice, for the archive and for the files.

**Each `moat get` makes a directory of its own**, `outputs/<session>-2`, `-3` and so on, like the
[branches](attach.md#pull) of `moat pull`. `outputs/<session>` is for the end of the session. The agent goes on
meanwhile, so a file can be caught while it is being written; `tar` notices some of that, and Moat passes it on.

**The reader** is the one of [`moatvm-rootfs`](rootfs.md) for the layers of images. It bounds the headers and refuses
sparse files. What it reads is put on the disk by [`output.rs`](../crates/moatvm-session/src/output.rs).

## Security

**Every file was written by the attacker.** Moat runs none of them, and never writes into the user's repository unless
`--out-dir` says so.

| Attack | Countermeasure |
|---|---|
| Write outside of the target, with `..`, absolute paths or links | a new directory that only the user can enter, relative names only, no link is ever made, so none can be followed |
| Send something nobody has asked for | what is not at or below a named path is left out |
| Overwrite files, also through upper and lower case or other spellings of a letter | every file is created new; if the name is taken, the file is left out |
| A `.git` in the result whose configuration starts commands as soon as the user calls `git status` there | [no repository](#no-repository-in-a-result) |
| Devices, FIFOs, setuid, foreign owners | only files and directories, owned by the user, for nobody else, not executable |
| Fill the disk of the host | 1 GiB and 100,000 files and directories, more bytes only with `--out-max` on the command line; the stream may have a bit more than that, for its headers; 10 minutes for each GiB |
| A small archive with many hard links to one large file | what is written counts, so each copy does |
| Control characters in file names, and names that are not UTF-8 | such files are left out, and their names only shown escaped |
| A name with so many spaces that it goes on in the next row and looks like a line of Moat's | of several blanks in a row only the first is shown as it is |
| Somebody else's `moat.toml` names paths | it can choose neither the target nor the limit, and opens no network |

If a limit is exceeded or the archive is broken, there is no result at all, and Moat says why.

- **Symbolic links are left out**, and Moat names them. Resolving them in the VM with `tar -h` is no way: with a link to
  its own parent directory, `tar` went round in circles in a try.
- **Hard links become copies**, because Cargo makes the programs in `target/release` that way. Only a file that has just
  been unpacked can be copied.
- **The executable bit is always dropped**, also after a clean build. `chmod +x` is then a decision of the user.
- **The time of a file** is that of the unpacking.

### No repository in a result

Git looks for a repository in each directory from the current one upwards, and its configuration can name programs that
`git status` runs. Many shells call that for their prompt, so `cd` can be enough.

Leaving out `.git` is not all of it. **Git also takes a directory for a repository if it looks like the inside of one**:
with `HEAD`, `objects/`, `refs/` and `config`, whatever its name is. In a try, `git status` in such a directory ran a
command of the attacker's. `safe.bareRepository=explicit` stops that, but is not the default. Git needs the file `HEAD`
for it in every case. So left out are

- everything that is called `.git`, `.hg` or `.jj`, and what is in it, also in capitals, with characters that some file
  systems ignore, and in the short form of Windows (`GIT~1`);
- every file that is called `HEAD`, also in small letters.

A result is rarely missing one, and Moat names what it has left out.

### What stays open

**An HTML report can contain scripts.** If the user opens it in a browser, they run on the host and can send what is in
the report to the internet, past the policy. The same holds for HTML on the branch. It is one of the
[limits](threat-model.md#limits), and Moat points it out if there is HTML, SVG or XML in a result.

Other tools have files that they obey as well, such as `.envrc` or the tasks of an editor. Those ask before they run
something of a new directory. Moat leaves such files in, as on the branch.

## `moat outputs`

```
OUTPUT    SIZE     FILES  AGE    DIRECTORY
4be1c0-2  1.2 MiB  84     2h10m  /home/jane/.local/state/moat/outputs/4be1c0-2
a07f3e    310 MiB  3      3d     /home/jane/.local/state/moat/outputs/a07f3e
```

They stay until somebody removes them: a result can be all that is left of a session. `moat outputs prune` removes those
older than 30 days, `--older-than <DAYS>` sets another age, and 0 is all of them. Those of sessions that are running stay.
What went to a directory of `--out-dir` is the user's, and Moat does not remember it. A session never gets the name of an
older one that still has a result there.

## How it is tested

| Test | Needs | Command |
|---|---|---|
| Archives of an attacker: all of the attacks above; the target, `moat outputs`, the arguments | Git | `make test` |
| What stays out of the branch, a guest that never stops sending, `--rev`, against the real `moat-init` server without a VM | Git, `tar`, Linux | `make test` |
| Whole sessions: `--out`, `--rev`, `[output]`, `moat get`, exit codes | as [there](run.md#how-it-is-tested) | `make test-session` |
| A `tar` in the VM that is the attacker's | as [there](red-team.md) | `make test-red-team` |

## Not here yet

- Results in `moat web`, the workspace mode `copy`, and patterns such as `*.whl`.
