# Packs what is new in the workspace, as the agent's user. Nothing else runs in the VM any more, and the VM is about to
# go away: what this does not pack is lost. So it goes on with what is left when something fails, and says what is missing.
#
# Arguments: bundle, base commit, the most bytes the bundle may have, and paths that come back in another way
# (docs/output.md): what Git does not track there stays out. Exit code 3: there is nothing new.
# Prints one line for each thing that stays behind: a word (see `note` in workspace.rs), a space, a path or an error.
set -eu
out=$1 base=$2 most=$3
shift 3
export GIT_AUTHOR_NAME="${GIT_AUTHOR_NAME:-$(git config user.name || echo moat)}"
export GIT_AUTHOR_EMAIL="${GIT_AUTHOR_EMAIL:-$(git config user.email || echo moat@localhost)}"
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
git=$(git rev-parse --absolute-git-dir)

note() { printf '%s %s\n' "$1" "$(printf '%s\n' "$2" | tail -n 1)"; }

# Whether the repository in directory $1 has something that is neither committed nor reachable from the other arguments.
has_more() (
  cd "$1" && shift || exit 0
  [ -n "$(git status --porcelain 2>&1 | head -n 1)$(git rev-list -n 1 HEAD "$@" 2>&1 | head -n 1)" ]
)

# Whether directory $1 is a submodule or in one.
in_submodule() {
  [ -n "$(printf '%s\n' "$submodules" | while IFS= read -r module; do
    case "$1/" in "$module"/*) echo yes ;; esac
  done)" ]
}

# Whether directory $1 is at or below one of the other arguments.
is_output() {
  dir_=$1 && shift
  for path_; do
    case "$dir_/" in "$path_"/*) return 0 ;; esac
  done
  return 1
}

# Stages everything, but nothing new at or below the arguments. An entry in info/exclude would not do: a .gitignore in the
# workspace counts for more.
stage() {
  if [ $# -eq 0 ]; then
    git add -A --ignore-errors
    return
  fi
  for path_; do
    shift
    # Only a path that is not ignored (1). Git reports one that is as a mistake (0), and adds nothing at all if one leads
    # through a link or into a submodule (128). What is there would not be staged anyway.
    staged_=0
    git check-ignore -q -- "./$path_" 2>/dev/null || staged_=$?
    if [ $staged_ -eq 1 ]; then set -- "$@" ":(top,exclude,literal)$path_"; fi
  done
  staged_=0
  git add -A --ignore-errors -- . "$@" || staged_=$?
  # Better too much on the branch than work that is lost.
  if [ $staged_ -gt 1 ]; then
    git add -A --ignore-errors
    return
  fi
  git add -u --ignore-errors || staged_=1
  return $staged_
}

# Locks of a Git that was killed.
find "$git" -name '*.lock' -type f -exec rm -f {} + 2>/dev/null || true

# Git takes a repository in the repository as a link to its commit, and that commit would stay here. So it becomes an
# ordinary directory, unless it is a submodule or a second worktree.
submodules=$(git config -f .gitmodules --get-regexp '^submodule\..*\.path$' 2>/dev/null |
  sed 's/^submodule\..*\.path //') || submodules=
find . -path ./.git -prune -o -name .git -prune -print 2>/dev/null | while IFS= read -r path; do
  dir=${path#./} dir=${dir%/.git}
  if [ ! -e "$path" ] || git check-ignore -q -- "$dir" 2>/dev/null; then continue; fi
  if is_output "$dir" "$@"; then continue; fi
  if in_submodule "$dir"; then
    if has_more "$dir" --not --remotes; then note submodule "$dir"; fi
    continue
  fi
  if [ -f "$path" ]; then
    case $(cat "$path") in
    "gitdir: $git/worktrees/"*)
      printf '/%s/\n' "$(printf '%s\n' "$dir" | sed 's/[][\\*?! ]/\\&/g')" >>"$git/info/exclude" || true
      if has_more "$dir" "^$(git rev-parse HEAD)"; then note worktree "$dir"; fi
      continue
      ;;
    esac
  fi
  if rm -rf "$path"; then
    note nested "$dir"
    case $(git --literal-pathspecs ls-files -s -- "$dir" 2>/dev/null) in
    160000*) git --literal-pathspecs rm -q --cached -- "$dir" 2>/dev/null || true ;;
    esac
  fi
done || true

# What the agent did not commit becomes a last commit.
before=$(git rev-parse -q --verify 'HEAD^{commit}' || true)
why=
said=$(stage "$@" 2>&1) || why=${said:-git add failed}
if ! git diff --cached --quiet 2>/dev/null; then
  said=$(git -c core.hooksPath=/dev/null -c commit.gpgSign=false commit -q --no-verify \
    -m "Uncommitted changes at the end of the Moat session" 2>&1) || why=${why:-${said:-git commit failed}}
fi
if [ -n "$why" ]; then note uncommitted "$why"; fi

pack() {
  # An assignment: a command that fails inside a test counts as no output, and that would mean that there is no work.
  new=$(git rev-list -n 1 HEAD "^$base")
  if [ -z "$new" ]; then exit 3; fi
  rm -f "$out"
  said=$(git bundle create -q "$out" HEAD "^$base" 2>&1) || return 1
  if [ "$(wc -c <"$out")" -gt "$most" ]; then
    said="the result is larger than $most bytes"
    return 1
  fi
}

if ! pack; then
  # Without the last commit, if that is what it takes.
  if [ -z "$before" ] || [ "$before" = "$(git rev-parse HEAD)" ]; then
    printf '%s\n' "$said" | tail -n 3 >&2
    exit 1
  fi
  note uncommitted "$said"
  git update-ref --no-deref HEAD "$before"
  if ! pack; then
    printf '%s\n' "$said" | tail -n 3 >&2
    exit 1
  fi
fi
