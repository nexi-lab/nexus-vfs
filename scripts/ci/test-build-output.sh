#!/usr/bin/env bash
# Exercise Git itself so the checks cover the active index and commit range.
set -euo pipefail
guard="$(git rev-parse --show-toplevel)/scripts/check-build-output.sh"
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export HOME="$root" GIT_CONFIG_NOSYSTEM=1
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
git init -q "$root/repo"
cd "$root/repo"
git config user.name Fixture
git config user.email fixture@example.invalid
bash "$guard" --install
bash "$guard" --install

reject() {
  local message=$1
  shift
  if "$@" >"$root/output" 2>&1 || ! grep -Fq "$message" "$root/output"; then
    cat "$root/output" >&2
    echo "Expected rejection: $message" >&2
    exit 1
  fi
}

touch target.rs
git add target.rs
git commit -qm clean
base=$(git rev-parse HEAD)
missing=1111111111111111111111111111111111111111
bash "$guard" --base "$missing"
git clone -q --depth 1 "file://$root/repo" "$root/shallow"
(cd "$root/shallow" && reject 'full commit graph' bash "$guard" --base "$missing")
for file in target/debug/app 'nested path/target/a' custom/out.rlib custom/out.rmeta custom/out.rcgu.o custom/out.rcgu.obj custom/.fingerprint/data; do
  mkdir -p "$(dirname "$file")"
  touch "$file"
  git add -f -- "$file"
  reject 'Cargo build output detected' git commit -qm artifact
  git rm -q --cached -- "$file"
  test -f "$file"
done
git add -f target/debug/app
git commit --no-verify -qm bypass
bad=$(git rev-parse HEAD)
git rm -q --cached target/debug/app
git commit -qm cleanup
bash "$guard" --base "$bad"
reject "$bad" bash "$guard" --base "$base"
reject "$bad" bash "$guard" --base "$missing"
reject "$bad" bash "$guard" --base 0000000000000000000000000000000000000000

echo 'exit 42' > .git/hooks/pre-commit
reject 'Keeping existing' bash "$guard" --install
grep -qx 'exit 42' .git/hooks/pre-commit
git config core.hooksPath custom
reject 'Custom core.hooksPath' bash "$guard" --install
