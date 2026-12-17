"""Check what a `cargo test` step of a workflow can report.

libtest succeeds when a test name matches nothing. The helper
.github/scripts/named-tests.sh fails such a run, so a `cargo test` command in
a workflow gives its test names to the helper and none to cargo or libtest
directly.

Cargo stops at the first test binary that fails. A command that can run more
than one binary carries `--no-fail-fast`, so a failed step lists every failing
test and can be compared with another run name for name.

The check reads a workflow one line at a time, so a cargo command is one
shell line.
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
# One package with one of these selects one test binary.
ONE_TARGET = {"--lib", "--doc", "--test", "--bin", "--example", "--bench"}
MANY_TARGETS = {"--workspace", "--all", "--all-targets", "--tests", "--bins", "--examples", "--benches"}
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


def cargo_test(command):
    """The cargo arguments and the libtest arguments of a `cargo test` command, or None."""
    if "cargo" not in command:
        return None
    cargo = command[command.index("cargo") + 1:]
    libtest = cargo.index("--") if "--" in cargo else len(cargo)
    if list(arguments(cargo[:libtest], CARGO_VALUE_OPTIONS))[:1] != ["test"]:
        return None
    return cargo[:libtest], cargo[libtest + 1:]


def direct_names(command):
    """The test names `command` gives to cargo or libtest itself."""
    test = cargo_test(command)
    if test is None:
        return []
    cargo, libtest = test
    return list(arguments(cargo, CARGO_VALUE_OPTIONS))[1:] + list(arguments(libtest, LIBTEST_VALUE_OPTIONS))


def stops_at_first_failure(command):
    """Whether `command` can leave a test binary unrun after another failed.

    A selection this cannot read as one package and one target counts as
    several binaries, which is the direction that fails.
    """
    test = cargo_test(command)
    if test is None or {"--no-fail-fast", "--no-run"} & set(test[0]):
        return False
    options = [token.split("=")[0] for token in test[0]]
    packages = sum(option in ("-p", "--package") for option in options)
    targets = sum(option in ONE_TARGET for option in options)
    return (packages, targets) != (1, 1) or bool(MANY_TARGETS & set(options))


def cargo_lines(root):
    """Each `(file, line number, commands)` of a workflow line that mentions cargo.

    `commands` is None for a line that is not one shell line: a line the shell
    cannot read alone, or a line of a folded step, which YAML joins to its
    neighbours.
    """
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
                found = None if folded is not None else list(commands(STEP_COMMAND.match(line)["command"]))
            except ValueError:
                found = None
            yield file.relative_to(root).as_posix(), number, found


def check(root):
    """Each `(file, line number, names)` where a workflow names tests directly.

    `names` is None for a line that is not one shell line.
    """
    found = []
    for file, number, line in cargo_lines(root):
        names = None if line is None else [name for command in line for name in direct_names(command)]
        if names != []:
            found.append((file, number, names))
    return found


def stopped_early(root):
    """Each `(file, line number)` of a command that can stop before its last test binary."""
    return [(file, number) for file, number, line in cargo_lines(root)
            if line is not None and any(stops_at_first_failure(command) for command in line)]


def main():
    root = Path(__file__).resolve().parents[1]
    findings = [(file, number,
                 "the line cannot be read as one shell line" if names is None else
                 f"{' '.join(names)}: name tests through .github/scripts/named-tests.sh, "
                 "which fails when a name matches no test that ran")
                for file, number, names in check(root)]
    findings += [(file, number, "this command can run several test binaries: give cargo --no-fail-fast, "
                                "so a failure reports every failing binary")
                 for file, number in stopped_early(root)]
    for file, number, finding in sorted(findings):
        print(f"::error file={file},line={number}::{finding}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
