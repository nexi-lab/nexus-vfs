#!/usr/bin/env bash
# Run a cargo test command and require that every named test ran.
#
#   named-tests.sh NAME [NAME ...] -- cargo test ... [-- LIBTEST_ARGS]
#
# libtest succeeds when a name matches no test, so a step that names a
# renamed test or module passes and runs nothing. The names are given to
# libtest as its filters, and each must match a test that passed or failed.
# A test that was ignored did not run.
set -u

names=()
while [ $# -gt 0 ] && [ "$1" != "--" ]; do
  names+=("$1")
  shift
done
if [ ${#names[@]} -eq 0 ] || [ $# -lt 2 ]; then
  echo "usage: named-tests.sh NAME [NAME ...] -- cargo test ... [-- LIBTEST_ARGS]" >&2
  exit 2
fi
shift

command=("$@")
libtest_args=no
exact=no
for argument in "$@"; do
  if [ "$libtest_args" = yes ] && [ "$argument" = "--exact" ]; then
    exact=yes
  elif [ "$argument" = "--" ]; then
    libtest_args=yes
  fi
done
if [ "$libtest_args" = no ]; then
  command+=(--)
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT
"${command[@]}" "${names[@]}" | tee "$log"
status=${PIPESTATUS[0]}
if [ "$status" -ne 0 ]; then
  exit "$status"
fi

# libtest reports each test as `test NAME ... RESULT`, coloured on some
# runners. A doc test's name has spaces, and a test that must panic carries
# a note after its name.
ran=$(sed -E $'s/\x1b\\[[0-9;]*m//g' "$log" \
  | sed -n -E '/ \.\.\. ignored/!s/^test (.+) \.\.\. .*$/\1/p' \
  | sed -E 's/ - should panic$//')

missing=0
for name in "${names[@]}"; do
  if [ "$exact" = yes ]; then
    matched=$(printf '%s\n' "$ran" | grep -c -F -x -- "$name")
  else
    matched=$(printf '%s\n' "$ran" | grep -c -F -- "$name")
  fi
  if [ "$matched" -eq 0 ]; then
    echo "::error::no test ran for '$name'"
    missing=1
  fi
done
exit "$missing"
