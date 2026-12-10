import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import adaptive_controller as controller


@unittest.skipUnless(all(shutil.which(x) for x in ("clang", "llvm-cov", "llvm-profdata")),
                     "LLVM coverage tools required")
class TestHarnessInstallation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "library.c"
        self.source.write_text("int api_old(int x) {\n  if (x == 0) {\n    return 10;\n  }\n  return 20;\n}\nint api_new(void) {\n  return 30;\n}\n")
        self.active = self.root / "active.c"
        self.old = "int api_old(int); int api_new(void);\nint LLVMFuzzerTestOneInput(const unsigned char*d, unsigned long n){return api_old(0); }\n"
        self.active.write_text(self.old)
        self.seed_dir = self.root / "corpus"
        self.seed_dir.mkdir()
        (self.seed_dir / "seed").write_bytes(b"A")
        collector = self.root / "collect.py"
        collector.write_text(COLLECTOR)
        self.config = {"_config_dir": self.root, "active_harness": str(self.active),
                       "seed_queue_dir": str(self.seed_dir), "coverage_lcov": str(self.root / "coverage.info"),
                       "coverage_refresh_command": sys.executable + " " + str(collector),
                       "harness_coverage_source_roots": [str(self.source)],
                       "harness_validate_command": "true", "harness_output_dir": str(self.root / "accepted"),
                       "journal_jsonl": str(self.root / "journal.jsonl")}
        self.target = {"file": str(self.source), "function": "api_new", "line": 8}
        self.env = dict(os.environ, TEST_LIBRARY=str(self.source))

    def candidate(self, body):
        p = self.root / "candidate.c"
        p.write_text("int api_old(int); int api_new(void);\nint LLVMFuzzerTestOneInput(const unsigned char*d, unsigned long n){" + body + "}\n")
        return p

    def test_same_api_but_lost_branch_is_rejected_and_active_unchanged(self):
        candidate = self.candidate("return api_old(1) + api_new();")
        with patch.object(controller, "check_harness_capabilities"):
            with self.assertRaisesRegex(controller.HarnessRegression, "loses .* covered source lines"):
                controller.install_artifact(self.config, "harness", candidate, self.target, self.env)
        self.assertEqual(self.active.read_text(), self.old)
        self.assertFalse((self.root / "accepted").exists())

    def test_combined_driver_is_installed_only_after_no_loss_and_target_hit(self):
        candidate = self.candidate("return api_old(0) + api_old(1) + api_new();")
        with patch.object(controller, "check_harness_capabilities", return_value={"required_apis": [], "candidate_apis": []}):
            installed = controller.install_artifact(self.config, "harness", candidate, self.target, self.env)
        self.assertEqual(self.active.read_bytes(), candidate.read_bytes())
        self.assertTrue(installed.is_file())
        self.assertEqual(next(self.root.glob("active.c.before_adaptive_*")).read_text(), self.old)

    def test_preserving_old_coverage_without_target_is_rejected(self):
        candidate = self.candidate("return api_old(0);")
        with self.assertRaisesRegex(controller.HarnessRegression, "does not cover target"):
            controller.check_harness_coverage(self.config, candidate, self.target, self.env)
        self.assertEqual(self.active.read_text(), self.old)

    def test_missing_historical_api_is_rejected(self):
        self.config["trace_command"] = "fake {trace}"
        baseline = self.root / "capability_baseline.json"
        baseline.write_text(json.dumps({"required_apis": ["api_old", "api_previous"]}))
        def trace_command(command, cwd, env, **paths):
            Path(paths["trace"]).write_text(json.dumps({"called_apis": ["api_new"]}))
        with patch.object(controller, "run_command", side_effect=trace_command):
            with self.assertRaisesRegex(controller.HarnessRegression, "api_previous"):
                controller.check_harness_capabilities(self.config, self.active, {"called_apis": ["api_old"]}, self.env)
        self.assertEqual(self.active.read_text(), self.old)


COLLECTOR = r'''import os, subprocess, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as d:
 p=Path(d)
 main=p/'main.c'
 main.write_text('int LLVMFuzzerTestOneInput(const unsigned char*,unsigned long); int main(void){LLVMFuzzerTestOneInput((const unsigned char*)"A",1);return 0;}')
 exe=p/'test'
 subprocess.run(['clang','-O0','-fprofile-instr-generate','-fcoverage-mapping',os.environ['TEST_LIBRARY'],os.environ['PROTEUS_COVERAGE_DRIVER'],str(main),'-o',str(exe)],check=True,capture_output=True)
 env=dict(os.environ,LLVM_PROFILE_FILE=str(p/'run.profraw'))
 subprocess.run([str(exe)],env=env,check=True)
 subprocess.run(['llvm-profdata','merge','-sparse',str(p/'run.profraw'),'-o',str(p/'run.profdata')],check=True)
 cov=subprocess.check_output(['llvm-cov','export','--format=lcov',str(exe),'-instr-profile='+str(p/'run.profdata')])
 Path(os.environ['PROTEUS_COVERAGE_OUTPUT']).write_bytes(cov)
'''
