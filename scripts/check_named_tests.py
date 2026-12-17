"""Check that workflow steps name tests through .github/scripts/named-tests.sh.

libtest succeeds when a test name matches nothing. The helper fails such a
run, so a `cargo test` command in a workflow gives its test names to the
helper and none to cargo or libtest directly. The check reads a workflow one
line at a time, so a cargo command is one shell line.
"""
from pathlib import Path
import re
import shlex
import sys

# Options whose value is the next argument. An option missing here has its
# value reported as a test name, which is the direction that fails.
CARGO_VALUE_OPTIONS = {
    "-p", "--package", "--exclude", "--test", "--bin", "--example", "--bench", "-F", "--features",
    "--target", "--target-dir", "--profile", "--manifest-path", "--config", "-j", "--jobs",
    "--color", "--message-format", "-Z",
}
LIBTEST_VALUE_OPTIONS = {"--skip", "--test-threads", "--format", "--color", "--logfile", "-Z"}
STEP_COMMAND = re.compile(r"""^\s*(?:- )?(?:run: )?(?P<quote>['"]?)(?P<command>.*)(?P=quote)\s*$""")
STEP_LABEL = re.compile(r"^\s*(?:- )?name:")
FOLDED_STEP = re.compile(r"^(?P<indent>\s*)(?:- )?run: >[-+]?\s*$")


def commands(line):
    """The simple commands of one shell line, each as its arguments."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    command = []
    for token in lexer:
        if token and all(character in "();<>|&" for character in token):
            yield command
            command = []
        else:
            command.append(token)
    yield command


def arguments(tokens, value_options):
    """The arguments of `tokens` that are neither an option nor an option's value."""
    skip = False
    for token in tokens:
        if skip:
            skip = False
        elif token in value_options:
            skip = True
        elif not token.startswith(("-", "+")):
            yield token


def direct_names(command):
    """The test names `command` gives to cargo or libtest itself."""
    if "cargo" not in command:
        return []
    cargo = command[command.index("cargo") + 1:]
    libtest = cargo.index("--") if "--" in cargo else len(cargo)
    given = list(arguments(cargo[:libtest], CARGO_VALUE_OPTIONS))
    if given[:1] != ["test"]:
        return []
    return given[1:] + list(arguments(cargo[libtest + 1:], LIBTEST_VALUE_OPTIONS))


def check(root):
    """Each `(file, line number, names)` where a workflow names tests directly.

    `names` is None for a line that mentions cargo and is not one shell line:
    a line the shell cannot read alone, or a line of a folded step, which
    YAML joins to its neighbours.
    """
    found = []
    files = sorted((root / ".github").glob("workflows/*.yml")) + sorted((root / ".github").glob("actions/*/action.yml"))
    for file in files:
        folded = None
        for number, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
            if folded is not None and line.strip() and len(line) - len(line.lstrip()) <= folded:
                folded = None
            step = FOLDED_STEP.match(line)
            if step:
                folded = len(step["indent"])
            if "cargo" not in line or STEP_LABEL.match(line) or line.lstrip().startswith("#"):
                continue
            try:
                names = None if folded is not None else [
                    name for command in commands(STEP_COMMAND.match(line)["command"])
                    for name in direct_names(command)]
            except ValueError:
                names = None
            if names != []:
                found.append((file.relative_to(root).as_posix(), number, names))
    return found


def main():
    found = check(Path(__file__).resolve().parents[1])
    for file, number, names in found:
        finding = ("the line cannot be read as one shell line" if names is None else
                   f"{' '.join(names)}: name tests through .github/scripts/named-tests.sh, "
                   "which fails when a name matches no test that ran")
        print(f"::error file={file},line={number}::{finding}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
