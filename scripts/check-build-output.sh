#!/usr/bin/env bash
# One policy for the local pre-commit hook and the PR history check.
set -euo pipefail

if [[ ${1:-} == --install ]]; then
  if git config --get core.hooksPath >/dev/null; then
    echo "Custom core.hooksPath configured. Call scripts/check-build-output.sh from the existing pre-commit hook." >&2
    exit 1
  fi
  hooks=$(git rev-parse --git-path hooks)
  hook="$hooks/pre-commit"
  mkdir -p "$hooks"
  if [[ -f "$hook" && -x "$hook" ]] && cmp -s "$0" "$hook"; then
    echo "Build output check already installed."
    exit 0
  fi
  if [[ -e "$hook" || -L "$hook" ]]; then
    echo "Keeping existing $hook. Chain scripts/check-build-output.sh from it." >&2
    exit 1
  fi
  # Install a reviewed snapshot. Switching to a different branch must not
  # silently change which code runs at commit time.
  temp=$(mktemp "$hooks/pre-commit.XXXXXXXX")
  trap 'rm -f "$temp"' EXIT
  cp "$0" "$temp"
  chmod +x "$temp"
  ln "$temp" "$hook"
  echo "Installed $hook for this clone and its worktrees."
  exit 0
fi

# Also catch compiler output copied outside Cargo's default target directory.
artifacts=(
  ':(top,glob)**/target/**'
  ':(top,glob)**/.fingerprint/**'
  ':(top,glob)**/*.rlib'
  ':(top,glob)**/*.rmeta'
  ':(top,glob)**/*.rcgu.o'
  ':(top,glob)**/*.rcgu.obj'
)

case "$#" in
  0) files=$(git diff --cached --no-renames --name-only --diff-filter=AMT -- "${artifacts[@]}") ;;
  2)
    [[ $1 == --base && $2 =~ ^[0-9a-f]{40}$ ]] || exit 2
    files=$(git ls-files -- "${artifacts[@]}")
    ;;
  *) echo "Usage: $0 [--install | --base SHA]" >&2; exit 2 ;;
esac

if [[ -n "$files" ]]; then
  echo "Cargo build output detected. Remove it from the index, keeping local files:" >&2
  echo "  git rm -r --cached -- <build-directory-or-file>" >&2
  printf '%s\n' "$files" | sed -n '1,8s/^/  /p' >&2
  if [[ $# == 2 ]]; then
    echo "::error::Remove the output from each offending commit. Prevent recurrence with bash scripts/check-build-output.sh --install" >&2
  fi
  exit 1
fi

# A later deletion leaves the blobs in every full clone. Check merge parents,
# too. Deletion-only cleanups of pre-existing output must remain possible.
if [[ $# == 2 ]]; then
  # After a history rewrite the push event's previous SHA may no longer be
  # reachable from any branch. Inspect the entire replacement in that case.
  if [[ $(git rev-parse --is-shallow-repository) == true ]]; then
    echo "::error::History checks require a full commit graph. Fetch with --unshallow." >&2
    exit 1
  fi
  range=HEAD
  if git cat-file -e "$2^{commit}" 2>/dev/null; then
    range="$2..HEAD"
  fi
  introduced=$(git log -1 --format=%H -m --root --full-history --no-renames \
    --diff-filter=AMT "$range" -- "${artifacts[@]}")
  if [[ -n "$introduced" ]]; then
    echo "::error::Commit $introduced includes Cargo build output. Remove it from the commit that added it before merging." >&2
    echo "For earlier feedback run bash scripts/check-build-output.sh --install" >&2
    exit 1
  fi
fi
