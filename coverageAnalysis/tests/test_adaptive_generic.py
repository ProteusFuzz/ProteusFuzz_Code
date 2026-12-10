"""Library-independent target selection, diagnosis and campaign regressions."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import adaptive_controller as controller
from target_selector import select_highest_impact_line


class TestAdaptiveGeneric(unittest.TestCase):
    def test_covered_magic_guard_can_target_its_uncovered_body(self):
        with tempfile.TemporaryDirectory() as name:
            source = Path(name)/'magic.c'
            source.write_text('int gate(int x) {\n if (x == 42) {\n  return 1;\n }\n return 0;\n}\n')
            result = {'file': str(source), 'start_line': 1, 'end_line': 6,
                      'uncovered_lines': ['3'], 'chain_count': 1}
            self.assertEqual(select_highest_impact_line([result], include_guarded_blocks=True), (0, 3, 1))

    def test_input_guarded_api_can_still_use_seed(self):
        diagnosis = {'decision': 'seed', 'reason_trace': ['Input x selects the existing query call'],
                     'constraints': ['x == 42']}
        trace = {'called_apis': ['load_api'], 'harness_api_capabilities': ['load_api', 'query_api']}
        self.assertEqual(controller.validate_diagnosis(diagnosis, trace=trace,
                         block={'api_call_chains': ['query_api -> parse_query']})['decision'], 'seed')

    def test_proven_missing_api_is_rejected_as_seed(self):
        with self.assertRaisesRegex(ValueError, 'harness capability'):
            controller.validate_diagnosis({'decision': 'seed', 'reason_trace': ['guess'], 'constraints': ['x=42']},
                trace={'called_apis': ['load'], 'harness_api_capabilities': ['load']},
                block={'api_call_chains': ['query -> parse_query']})

    def test_post_plateau_failure_records_and_starts_next_round(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            config = {'_config_dir': root, 'fuzz_command': 'stub', 'budget_hours': 1,
                      'max_rounds': 2, 'plateau_minutes': 30, 'coverage_lcov': str(root/'coverage.info'),
                      'journal_jsonl': str(root/'journal.jsonl')}
            process = Mock()
            process.poll.return_value = None
            with patch.object(controller, 'validate_inputs'), \
                 patch.object(controller, 'run_command'), patch.object(controller, 'check_coverage', return_value=1), \
                 patch.object(controller.subprocess, 'Popen', return_value=process) as start, \
                 patch.object(controller, 'stop_fuzzing'), \
                 patch.object(controller.PlateauDetector, 'observe', return_value=True), \
                 patch.object(controller, 'resolve_once', side_effect=RuntimeError('simulated API failure')):
                self.assertEqual(controller.campaign(config), 2)
            self.assertEqual(start.call_count, 2)
            records = [json.loads(line) for line in (root/'journal.jsonl').read_text().splitlines()]
            self.assertEqual([x['decision'] for x in records], ['remediation_failed']*2)


if __name__ == '__main__':
    unittest.main()
