import sys
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adaptive_trigger import PlateauDetector, afl_covered_edges, lcov_covered_lines
from target_selector import select_highest_impact_line
from seed_generator.kaitai import KaitaiError, KaitaiSeedGenerator, serialize
from chains.graph_utils import build_chains_for_func
from adaptive_controller import prefilter_target, query_mdg, validate_diagnosis


KSY = """meta:
  id: seed_schema
  endian: le
seq:
  - id: magic
    contents: [0x41, 0x42]
  - id: length
    type: u2
  - id: payload
    size: length
"""


class TestAdaptiveTrigger(unittest.TestCase):
    def test_plateau_resets_after_meaningful_gain(self):
        detector = PlateauDetector(10, min_gain=2, min_runtime=5)
        self.assertFalse(detector.observe(10, 0))
        self.assertFalse(detector.observe(11, 8))
        self.assertFalse(detector.observe(12, 9))
        self.assertFalse(detector.observe(12, 18))
        self.assertTrue(detector.observe(12, 19))

    def test_lcov_deduplicates_and_afl_sums(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "coverage.info"
            info.write_text("SF:a.c\nDA:1,1\nDA:2,0\nend_of_record\nSF:a.c\nDA:1,2\n")
            self.assertEqual(lcov_covered_lines(info), 1)
            a, b = root / "a", root / "b"
            a.write_text("edges_found : 10\n")
            b.write_text("edges_found : 4\n")
            self.assertEqual(afl_covered_edges([a, b]), 14)
            named = root / "run" / "out" / "worker" / "fuzzer_stats"
            named.parent.mkdir(parents=True)
            named.write_text("edges_found : 7\n")
            self.assertEqual(afl_covered_edges([root / "run" / "out" / "default" / "fuzzer_stats"]), 7)


class TestTargetSelection(unittest.TestCase):
    def test_api_chain_keyword_contract(self):
        chains = build_chains_for_func(
            {"target": {"api"}}, {"api": "a.c", "target": "a.c"},
            "target", {"api"}, None, limit_depth=2, limit_count=5)
        self.assertEqual(chains, [["api", "target"]])

    def test_dominator_selects_condition_over_branch_leaves(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "fixture.c"
            source.write_text("int f(int x) {\n  int z = 0;\n  if (x) {\n"
                              "    z = 1;\n    z = 2;\n  } else {\n"
                              "    z = 3;\n  }\n  return z;\n}\n")
            result = {"file": str(source), "start_line": 1, "end_line": 10,
                      "uncovered_lines": ["3", "4", "5", "7", "9"], "chain_count": 1}
            self.assertEqual(select_highest_impact_line([result]), (0, 3, 5))

    def test_unreachable_function_is_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "fixture.c"
            source.write_text("int f(void) { return 1; }\n")
            result = {"file": str(source), "start_line": 1, "end_line": 1,
                      "uncovered_lines": ["1"], "chain_count": 0}
            with self.assertRaises(ValueError):
                select_highest_impact_line([result])


class TestKaitaiGeneration(unittest.TestCase):
    def test_compiler_uses_outdir_long_option(self):
        class Completed:
            returncode = 0
            stderr = ""
            stdout = ""
        with tempfile.TemporaryDirectory() as tmp:
            generator = KaitaiSeedGenerator(None, compiler="ksc")
            with patch("seed_generator.kaitai.subprocess.run", return_value=Completed()) as run:
                generator._compile(KSY, Path(tmp))
            command = run.call_args.args[0]
            self.assertEqual(command[:4], ["ksc", "--target", "python", "--outdir"])
            self.assertEqual(command[4], tmp)

    def test_serialization_checks_length(self):
        import yaml
        schema = yaml.safe_load(KSY)
        self.assertEqual(serialize(schema, {"length": 3, "payload": [1, 2, 3]}),
                         b"AB\x03\x00\x01\x02\x03")
        with self.assertRaises(KaitaiError):
            serialize(schema, {"length": 4, "payload": [1, 2, 3]})

    def test_compiler_refinement_and_values(self):
        class Client:
            replies = iter([
                {"ksy": KSY, "target_driver_id": 7},
                {"ksy": KSY},
                {"field_values": {"length": 2, "payload": [3, 4]}, "target_driver_id": 7},
            ])
            def ask_json(self, prompt):
                return next(self.replies)
        generator = KaitaiSeedGenerator(Client(), max_refinements=1)
        with patch.object(generator, "_compile", side_effect=[KaitaiError("syntax"), None]) as compile_mock, \
             patch.object(generator, "_roundtrip") as roundtrip_mock:
            result = generator.generate("4142", {"function": "f"}, [])
        self.assertEqual(result["core_bytes"], b"AB\x02\x00\x03\x04")
        self.assertEqual(result["target_driver_id"], 7)
        self.assertEqual(compile_mock.call_count, 2)
        self.assertEqual(roundtrip_mock.call_count, 2)
        self.assertEqual(roundtrip_mock.call_args_list[0].args[0], b"AB")
        self.assertEqual(roundtrip_mock.call_args_list[1].args[0], result["core_bytes"])

    def test_diagnosis_changes_and_recompiles_ksy(self):
        class Client:
            prompts = []
            replies = iter([
                {"ksy": KSY, "target_driver_id": 7},
                {"ksy": KSY},
                {"field_values": {"length": 2, "payload": [0x42, 0]}, "target_driver_id": 7},
            ])
            def ask_json(self, prompt):
                self.prompts.append(prompt)
                return next(self.replies)
        client = Client()
        with tempfile.TemporaryDirectory() as tmp:
            reason = Path(tmp) / "diagnosis.json"
            reason.write_text(json.dumps({"decision": "seed", "constraints": ["payload[0] == 0x42"],
                                          "reason_trace": ["byte mismatch"]}))
            with patch.dict(os.environ, {"PROTEUS_REASON_TRACE_PATH": str(reason)}):
                generator = KaitaiSeedGenerator(client, max_refinements=1)
                with patch.object(generator, "_compile") as compile_mock, \
                     patch.object(generator, "_roundtrip"):
                    result = generator.generate("4142", {"function": "f"}, [])
        self.assertEqual(compile_mock.call_count, 2)
        self.assertIn("payload[0] == 0x42", client.prompts[1])
        self.assertEqual(result["core_bytes"], b"AB\x02\x00\x42\x00")


class TestAdaptiveController(unittest.TestCase):
    def test_requires_runtime_trace_evidence(self):
        block = {"api_call_chains": {"1": ["toy_api->toy_parse"]}}
        self.assertIn("called_apis", prefilter_target(block, {}, "toy_api(data, size);"))
        self.assertIsNone(prefilter_target(block, {"called_apis": ["toy_api"],
                                                 "observed_values": {"byte": 1}},
                                             "toy_api(data, size);"))

    def test_mdg_finds_producer_sequence(self):
        graph = {"nodes": {"opened": {"producer_api": "open"},
                            "ready": {"producer_api": "init"}},
                 "edges": [{"from": "__entry__", "to": "opened"},
                           {"from": "opened", "to": "ready"}]}
        self.assertEqual(query_mdg(graph, "ready", []), ["open", "init"])
        with self.assertRaises(ValueError):
            query_mdg(graph, "unknown", [])

    def test_rejects_contradictory_continue(self):
        with self.assertRaisesRegex(ValueError, "contradicts"):
            validate_diagnosis({"decision": "continue",
                                "reason_trace": ["Data constraint satisfiable by input; should be seed"]})


if __name__ == "__main__":
    unittest.main()
