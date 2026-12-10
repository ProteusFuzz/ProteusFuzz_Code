"""Regression checks for startup inputs and producer-owned stage outputs."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import adaptive_controller as controller
from adaptive_validation import (
    FileValidationError, check_coverage, generation_config_path, validate_inputs,
)


class TestAdaptiveFileChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        # Do not inherit an unrelated generator config from the test runner.
        self.env = patch.dict(os.environ)
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop("CONFIG_FILE", None)
        self.active = self.root / "active.c"
        self.active.write_text("int target(void) { return 1; }\n")
        self.example = self.root / "example.bin"
        self.example.write_bytes(b"A")
        self.toml = self.root / "config.toml"
        self.toml.write_text('[seed_generation]\nentry_driver_path = "active.c"\nexample_seed_path = "example.bin"\n')
        self.config = {
            "_config_dir": self.root, "active_harness": str(self.active),
            "generation_workdir": str(self.root), "generation_config_file": str(self.toml),
            "pipeline_workdir": str(self.root), "pipeline_command": "true",
            "trace_command": "true", "coverage_refresh_command": "true",
            "prepare_fuzz_command": "true", "fuzz_command": "true",
            "seed_validate_command": "true", "harness_validate_command": "true",
            "plateau_minutes": 1, "poll_seconds": 1,
            "selected_target_json": str(self.root / "selected.json"),
            "knowledge_json": str(self.root / "knowledge.json"),
            "trace_json": str(self.root / "trace.json"),
            "diagnosis_json": str(self.root / "diagnosis.json"),
            "journal_jsonl": str(self.root / "journal.jsonl"),
            "coverage_lcov": str(self.root / "coverage.info"),
            "seed_queue_dir": str(self.root / "new" / "corpus"),
            "harness_output_dir": str(self.root / "new" / "drivers"),
        }

    def write_json(self, name, data):
        path = Path(self.config[name])
        path.write_text(json.dumps(data))
        return path

    def pipeline_outputs(self):
        target = {"file": str(self.active), "function": "target", "line": 1}
        self.write_json("selected_target_json", {"selected_target": target})
        self.write_json("knowledge_json", [{**target, "uncovered_lines": [1], "api_call_chains": ["target"]}])
        return target

    def coverage(self):
        Path(self.config["coverage_lcov"]).write_text("SF:active.c\nDA:1,1\nend_of_record\n")

    def test_optional_paths_unset_or_null_are_allowed(self):
        self.config.update(static_knowledge_json=None, metadata_dependency_graph=None)
        validate_inputs(self.config, "campaign")
        self.assertFalse((self.root / "new").exists())

    def test_missing_static_and_mdg_are_both_reported_at_startup(self):
        self.config.update(static_knowledge_json="missing-static.json", metadata_dependency_graph="missing-mdg.json")
        with self.assertRaises(FileValidationError) as caught:
            controller.campaign(self.config)
        self.assertIn("static_knowledge_json", str(caught.exception))
        self.assertIn("metadata_dependency_graph", str(caught.exception))
        self.assertIn("preflight", str(caught.exception))

    def test_corrupt_static_json_is_not_silently_ignored(self):
        path = self.root / "static.json"
        path.write_text("{")
        self.config["static_knowledge_json"] = str(path)
        with self.assertRaisesRegex(FileValidationError, "cannot read valid JSON"):
            validate_inputs(self.config, "campaign")

    def test_json_with_wrong_root_type_is_rejected(self):
        path = self.root / "static.json"
        path.write_text("[]")
        self.config["static_knowledge_json"] = str(path)
        with self.assertRaisesRegex(FileValidationError, "JSON root must be dict"):
            validate_inputs(self.config, "campaign")

    def test_generator_config_is_required_before_fuzzing(self):
        self.toml.unlink()
        with patch.object(controller.subprocess, "Popen") as start:
            with self.assertRaisesRegex(FileValidationError, "generation_config_file/CONFIG_FILE"):
                controller.campaign(self.config)
        start.assert_not_called()

    def test_invalid_toml_is_reported_at_startup(self):
        self.toml.write_text("[broken")
        with self.assertRaisesRegex(FileValidationError, "invalid TOML"):
            validate_inputs(self.config, "campaign")

    def test_missing_entry_driver_and_example_are_detected(self):
        self.active.unlink()
        with self.assertRaisesRegex(FileValidationError, "entry_driver_path"):
            validate_inputs(self.config, "resolve")
        self.active.write_text("int target(void) {return 1;}")
        self.example.unlink()
        with self.assertRaisesRegex(FileValidationError, "example_seed_path"):
            validate_inputs(self.config, "resolve")

    def test_environment_config_precedence_matches_generator(self):
        os.environ["CONFIG_FILE"] = "other.toml"
        self.assertEqual(generation_config_path(self.config), self.root / "other.toml")
        with self.assertRaisesRegex(FileValidationError, "other.toml"):
            validate_inputs(self.config, "campaign")

    def test_missing_outputs_allowed_only_when_a_producer_is_configured(self):
        validate_inputs(self.config, "campaign")
        self.config.pop("pipeline_command")
        self.config.pop("trace_command")
        with self.assertRaises(FileValidationError) as caught:
            validate_inputs(self.config, "resolve")
        for field in ("selected_target_json", "knowledge_json", "trace_json"):
            self.assertIn(field, str(caught.exception))

    def test_existing_file_cannot_be_used_as_output_directory(self):
        self.config["seed_queue_dir"] = str(self.active)
        with self.assertRaisesRegex(FileValidationError, "wrong file type"):
            validate_inputs(self.config, "campaign")

    def test_successful_pipeline_without_outputs_fails_before_trace_or_llm(self):
        with patch.object(controller, "run_command") as command, patch.object(controller, "ask_llm") as llm:
            with self.assertRaisesRegex(FileValidationError, r"\[pipeline\].*selected_target_json"):
                controller.resolve_once(self.config)
        self.assertEqual(command.call_count, 1)
        llm.assert_not_called()

    def test_pipeline_missing_source_is_reported_before_trace(self):
        self.pipeline_outputs()
        self.write_json("selected_target_json", {"selected_target": {"file": str(self.root / "missing.c"), "function": "target", "line": 1}})
        with patch.object(controller, "run_command"), patch.object(controller, "ask_llm") as llm:
            with self.assertRaisesRegex(FileValidationError, "selected target source"):
                controller.resolve_once(self.config)
        llm.assert_not_called()

    def test_corrupt_default_capability_baseline_is_checked_before_fuzzing(self):
        (self.root / "capability_baseline.json").write_text("{")
        with self.assertRaisesRegex(FileValidationError, "capability_baseline_json"):
            validate_inputs(self.config, "campaign")

    def test_pipeline_mismatched_target_is_a_stage_file_error(self):
        self.pipeline_outputs()
        self.write_json("knowledge_json", [{"file": str(self.active), "function": "other", "uncovered_lines": [1]}])
        with patch.object(controller, "run_command"):
            with self.assertRaisesRegex(FileValidationError, "selected target is missing"):
                controller.resolve_once(self.config)

    def test_pipeline_empty_knowledge_is_rejected(self):
        self.pipeline_outputs()
        self.write_json("knowledge_json", [])
        with patch.object(controller, "run_command"):
            with self.assertRaisesRegex(FileValidationError, "non-empty list"):
                controller.resolve_once(self.config)

    def test_trace_command_must_produce_valid_json(self):
        self.pipeline_outputs()
        with patch.object(controller, "run_command"), patch.object(controller, "ask_llm") as llm:
            with self.assertRaisesRegex(FileValidationError, r"\[trace\].*trace_json"):
                controller.resolve_once(self.config)
        llm.assert_not_called()
        Path(self.config["trace_json"]).write_text("not JSON")
        with patch.object(controller, "run_command"):
            with self.assertRaisesRegex(FileValidationError, "cannot read valid JSON"):
                controller.resolve_once(self.config)

    def test_missing_generated_seed_is_rejected_before_installation(self):
        target = self.pipeline_outputs()
        diagnosis = self.write_json("diagnosis_json", {"decision": "seed"})
        result = Mock(returncode=0, stdout=json.dumps({"status": "success", "seed_path": "missing.seed"}))
        with patch.object(controller.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(FileValidationError, r"\[generation\].*seed_path"):
                controller.run_generator(self.config, "seed", target, 0, diagnosis)

    def test_missing_artifact_does_not_reach_validator_or_replace_harness(self):
        with patch.object(controller, "run_command") as command:
            with self.assertRaisesRegex(FileValidationError, r"\[installation\]"):
                controller.install_artifact(self.config, "harness", self.root / "absent.c", {}, {})
        command.assert_not_called()
        self.assertTrue(self.active.exists())

    def test_coverage_must_exist_and_be_valid(self):
        path = Path(self.config["coverage_lcov"])
        for content in (None, "", "not LCOV", "SF:a.c\nDA:1,bad\nend_of_record\n"):
            if content is not None:
                path.write_text(content)
            with self.assertRaises(FileValidationError):
                check_coverage(path)
        self.coverage()
        self.assertEqual(check_coverage(path), 1)

    def test_post_plateau_missing_output_is_recorded_and_harness_preserved(self):
        self.coverage()
        before = self.active.read_bytes()
        process = Mock()
        process.poll.return_value = None
        with patch.object(controller.subprocess, "Popen", return_value=process), \
             patch.object(controller, "run_command"), patch.object(controller, "stop_fuzzing") as stop, \
             patch.object(controller.PlateauDetector, "observe", return_value=True), \
             patch.object(controller, "ask_llm") as llm:
            self.assertEqual(controller.campaign(self.config, once=True), 1)
        record = json.loads(Path(self.config["journal_jsonl"]).read_text().splitlines()[-1])
        self.assertEqual(record["decision"], "input_failed")
        self.assertEqual(record["stage"], "pipeline")
        self.assertEqual(self.active.read_bytes(), before)
        llm.assert_not_called()
        stop.assert_called_once_with(process)

    def test_failed_stage_starts_the_next_fuzzing_cycle(self):
        self.coverage()
        self.config["max_rounds"] = 2
        process = Mock()
        process.poll.return_value = None
        with patch.object(controller.subprocess, "Popen", return_value=process) as start, \
             patch.object(controller, "run_command"), patch.object(controller, "stop_fuzzing"), \
             patch.object(controller.PlateauDetector, "observe", return_value=True):
            self.assertEqual(controller.campaign(self.config), 2)
        self.assertEqual(start.call_count, 2)
        records = [json.loads(line) for line in Path(self.config["journal_jsonl"]).read_text().splitlines()]
        self.assertEqual([item["decision"] for item in records], ["input_failed", "input_failed"])
        self.assertTrue(self.active.is_file())

    def test_missing_coverage_during_poll_stops_owned_process(self):
        process = Mock()
        process.poll.return_value = None
        with patch.object(controller.subprocess, "Popen", return_value=process), \
             patch.object(controller, "run_command"), patch.object(controller, "stop_fuzzing") as stop:
            with self.assertRaisesRegex(FileValidationError, r"\[coverage\]"):
                controller.campaign(self.config, once=True)
        stop.assert_called_once_with(process)

    def test_check_only_cli_does_not_run_any_project_commands(self):
        marker = self.root / "SHOULD_NOT_EXIST"
        self.config["fuzz_command"] = f"touch {marker}"
        self.config["pipeline_command"] = f"touch {marker}"
        config_file = self.root / "adaptive.json"
        serializable = {k: v for k, v in self.config.items() if k != "_config_dir"}
        config_file.write_text(json.dumps(serializable))
        argv = [sys.executable, str(Path(controller.__file__)), "campaign", "--config", str(config_file), "--check-only"]
        result = subprocess.run(argv, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "preflight_ok")
        self.assertFalse(marker.exists())
        serializable["static_knowledge_json"] = str(self.root / "absent.json")
        config_file.write_text(json.dumps(serializable))
        result = subprocess.run(argv, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 2)
        self.assertIn("static_knowledge_json", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
