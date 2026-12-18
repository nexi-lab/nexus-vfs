"""A named test that did not run fails its step, workflows name tests only through the helper,
and a command over several test binaries runs them all."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from check_named_tests import check, stopped_early

HELPER = ROOT / ".github/scripts/named-tests.sh"


def run(names, output, status=0, libtest=()):
    """Run the helper over a command that prints `output`, its own arguments, and exits with `status`."""
    script = f'cat <<"OUTPUT"\n{output}\nOUTPUT\necho "arguments: $*"\nexit {status}'
    separator = ["--", *libtest] if libtest else []
    return subprocess.run(
        ["bash", str(HELPER), *names, "--", "bash", "-c", script, "cargo", *separator],
        stdout=subprocess.PIPE, text=True,
    )


class HelperTests(unittest.TestCase):
    def test_names_reach_libtest_after_its_own_options(self):
        self.assertIn("arguments: -- rollback:: membership::",
                      run(["rollback::", "membership::"], "test rollback::a ... ok\ntest membership::b ... ok").stdout)
        self.assertIn("arguments: -- --ignored one",
                      run(["one"], "test one ... ok", libtest=["--ignored"]).stdout)

    def test_a_test_that_passed_or_failed_ran(self):
        self.assertEqual(run(["rollback::"], "test rollback::a ... ok").returncode, 0)
        self.assertEqual(run(["rollback::"], "test rollback::a ... \x1b[32mok\x1b[m").returncode, 0)
        self.assertEqual(run(["rollback::"], "test rollback::a ... FAILED", status=101).returncode, 101)

    def test_a_test_that_must_panic_and_a_doc_test_ran(self):
        self.assertEqual(run(["refuses"], "test refuses - should panic ... ok", libtest=["--exact"]).returncode, 0)
        self.assertEqual(run(["zone::open"], "test src/lib.rs - zone::open (line 12) ... ok").returncode, 0)
        self.assertEqual(run(["zone::open"], "test src/lib.rs - zone::open (line 12) ... ignored").returncode, 1)

    def test_a_result_on_a_later_line_ran(self):
        self.assertEqual(run(["slow"], "test slow ... \nINFO a daemon the test started\nok").returncode, 0)

    def test_a_name_that_matches_nothing_fails(self):
        result = run(["renamed"], "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored")
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::no test ran for 'renamed'", result.stdout)

    def test_an_ignored_test_did_not_run(self):
        self.assertEqual(run(["slow"], "test slow ... ignored").returncode, 1)
        self.assertEqual(run(["slow"], "test slow ... \x1b[33mignored\x1b[m, needs a released daemon").returncode, 1)

    def test_each_name_needs_a_test_of_its_own(self):
        result = run(["one::", "two::"], "test one::a ... ok")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("'one::'", result.stdout)
        self.assertIn("'two::'", result.stdout)

    def test_an_exact_name_is_not_a_prefix(self):
        self.assertEqual(run(["case"], "test case_two ... ok", libtest=["--exact"]).returncode, 1)
        self.assertEqual(run(["case"], "test case ... ok", libtest=["--exact"]).returncode, 0)
        self.assertEqual(run(["case"], "test case_two ... ok").returncode, 0)

    def test_a_command_without_names_is_refused(self):
        self.assertEqual(subprocess.run(["bash", str(HELPER), "--", "true"], stderr=subprocess.DEVNULL).returncode, 2)
        self.assertEqual(subprocess.run(["bash", str(HELPER), "name"], stderr=subprocess.DEVNULL).returncode, 2)


class WorkflowTests(unittest.TestCase):
    def workflow(self, rule, *lines):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".github/workflows").mkdir(parents=True)
            (root / ".github/workflows/ci.yml").write_text("\n".join(lines) + "\n", encoding="utf-8")
            return [finding[1:] for finding in rule(root)]

    def findings(self, *lines):
        return self.workflow(check, *lines)

    def stopped_early(self, *lines):
        return [number for (number,) in self.workflow(stopped_early, *lines)]

    def test_this_repository_names_tests_through_the_helper(self):
        self.assertEqual(check(ROOT), [])

    def test_this_repository_runs_every_test_binary_of_a_command(self):
        self.assertEqual(stopped_early(ROOT), [])

    def test_a_command_over_several_binaries_without_the_flag_is_reported(self):
        self.assertEqual(self.stopped_early(
            "      - run: cargo test --workspace --all-features",
            "      - run: cargo test --locked -p raft@0.1.0 --test one --test two -- --test-threads=1",
            "          cargo --config ci.toml test -p agent --all-features --lib --test host_cleanup",
            "          cargo test --locked -p http-api --features rebac --tests",
            "      - run: .github/scripts/named-tests.sh one -- cargo test -p cluster -p raft@0.1.0 --test user_runtime",
            "      - run: .github/scripts/named-tests.sh one -- cargo test -p plugin --no-default-features -- --ignored",
            "      - run: cargo test --lib",
        ), [1, 2, 3, 4, 5, 6, 7])

    def test_one_binary_or_the_flag_passes(self):
        self.assertEqual(self.stopped_early(
            "      - run: cargo test --no-fail-fast --workspace --all-features",
            "      - run: cargo test --locked --no-fail-fast -p raft@0.1.0 --test one --test two -- --test-threads=1",
            "      - run: cargo test --locked -p raft@0.1.0 --test node_rpc_boundaries -- --test-threads 1",
            "      - run: .github/scripts/named-tests.sh rollback:: -- cargo test --package=cluster --test=idempotency -- --ignored",
            "      - run: .github/scripts/named-tests.sh zone:: -- cargo --config ci.toml test -p lib --features transport --lib",
            "          cargo test -p cluster -p raft@0.1.0 --test user_runtime --test metadata --no-run --message-format=json",
            "      - run: cargo test -p lib --doc",
            "      - run: cargo check --workspace",
            "      - name: \"Process instances: cargo test -p agent --lib --test host_cleanup\"",
        ), [])

    def test_a_name_given_to_cargo_or_libtest_is_reported(self):
        self.assertEqual(self.findings(
            "      - run: cargo test --locked -p raft@0.1.0 --lib zone_manager::tests",
            "        run: 'cargo --config ci.toml test -p raft@0.1.0 --test metadata -- record_io::'",
            "          cargo test -p cluster --test receipts typed_lifecycle -- --exact --test-threads=1",
            "          FLAG=1 cargo test -p cluster --features a,b one -- --skip slow two",
        ), [(1, ["zone_manager::tests"]), (2, ["record_io::"]), (3, ["typed_lifecycle"]), (4, ["one", "two"])])

    def test_a_name_left_in_the_command_under_the_helper_is_reported(self):
        self.assertEqual(self.findings(
            "      - run: .github/scripts/named-tests.sh one -- cargo test -p raft@0.1.0 --lib two",
        ), [(1, ["two"])])

    def test_commands_without_names_pass(self):
        self.assertEqual(self.findings(
            "      - name: \"Database bootstrap: cargo test -p lib redb_storage --lib\"",
            "        # cargo test -p lib redb_storage",
            "      - run: cargo test --workspace --all-features",
            "      - run: cargo test --locked -p raft@0.1.0 --test node_rpc_boundaries -- --test-threads 1",
            "      - run: .github/scripts/named-tests.sh rollback:: -- cargo test -p cluster --test idempotency -- --ignored",
            "          cargo test -p cluster --test user_runtime --no-run --message-format=json > \"$RUNNER_TEMP/artifacts.json\"",
            "          cargo run -p contracts --bin contractgen -- --check",
            "        run: cargo build -p plugin ${{ matrix.target && format('--target {0}', matrix.target) || '' }}",
        ), [])

    def test_a_line_that_cannot_be_read_is_reported(self):
        self.assertEqual(self.findings("          cargo test -p cluster 'unterminated"), [(1, None)])

    def test_a_command_spread_over_lines_is_reported(self):
        self.assertEqual(self.findings(
            "          cargo test -p cluster --test upgrade -- \\",
            "            mount_publication:: --test-threads=1",
            "      - run: >",
            "          cargo test -p cluster --test upgrade --",
            "          mount_publication:: --test-threads=1",
            "      - name: Download",
            "        run: >-",
            "          python3 scripts/artifacts.py download",
            "          --directory out",
            "      - run: cargo test --workspace",
        ), [(1, None), (4, None)])


if __name__ == "__main__":
    unittest.main()
