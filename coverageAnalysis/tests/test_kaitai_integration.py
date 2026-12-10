"""Run the seed CLI with a real Kaitai compiler and deterministic LLM replies.

Set KAITAI_COMPILER to the compiler path, or put ksc/kaitai-struct-compiler on
PATH. Without it, this integration test is skipped.
"""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import generate_seed_main


class TestKaitaiSeedCLI(unittest.TestCase):
    def test_real_compiler_refinement_and_seed_output(self):
        compiler = (os.environ.get("KAITAI_COMPILER") or shutil.which("ksc")
                    or shutil.which("kaitai-struct-compiler"))
        if not compiler:
            self.skipTest("Kaitai compiler is unavailable")
        bad_ksy = "meta:\n  id: seed_schema\nseq:\n  - id: data\n    type: missing_type\n"
        good_ksy = ("meta:\n  id: seed_schema\n  endian: le\nseq:\n"
                    "  - id: magic\n    contents: [0x41, 0x42]\n"
                    "  - id: length\n    type: u2\n"
                    "  - id: payload\n    size: length\n")

        class FakeClient:
            def __init__(self):
                self.replies = iter([
                    {"ksy": bad_ksy, "target_driver_id": 7},
                    {"ksy": good_ksy},
                    {"field_values": {"length": 3, "payload": [1, 2, 3]},
                     "target_driver_id": 7},
                ])
            def ask_json(self, prompt):
                return next(self.replies)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "target.c"
            source.write_text("int target(void) {\n  int a = 1;\n  return a;\n}\n")
            driver = root / "driver_7.c"
            driver.write_text("int LLVMFuzzerTestOneInput_7(const unsigned char *data, "
                              "unsigned long size) { return 0; }\n")
            entry = root / "entry.cpp"
            entry.write_text("void route() { memcpy(&driverIndex, selector, 1); "
                             "switch (driverIndex % 1) { case 0: "
                             "return LLVMFuzzerTestOneInput_7(data, size); } }\n")
            example = root / "example.bin"
            example.write_bytes(bytes.fromhex("41420300010203"))
            info = root / "get_info_for_LLM.json"
            info.write_text(json.dumps([{
                "file": str(source), "function": "target", "uncovered_lines": ["3"],
                "api_call_chains": {"0": ["target"]},
                "matched_fuzz_drivers": [str(driver)],
            }]))
            config = root / "config.toml"
            config.write_text("[seed_generation]\n" +
                              f'entry_driver_path = "{entry}"\n' +
                              f'example_seed_path = "{example}"\n' +
                              f'kaitai_compiler = "{compiler}"\n' +
                              'seed_mode = "binary"\nbinary_mode = "kaitai"\n' +
                              'kaitai_max_refinements = 2\n')
            previous_cwd = Path.cwd()
            try:
                os.chdir(root)
                with patch.dict(os.environ, {"CONFIG_FILE": str(config)}), \
                     patch.object(generate_seed_main, "SeedLLMClient", FakeClient), \
                     patch.object(sys, "argv", ["generate_seed_main.py", "3", str(info),
                                               "0", str(source), "0"]), \
                     contextlib.redirect_stdout(io.StringIO()):
                    generate_seed_main.main()
            finally:
                os.chdir(previous_cwd)
            seed = root / "block0_target_driver_7_chain0"
            self.assertEqual(seed.read_bytes(), bytes.fromhex("0041420300010203"))
            self.assertEqual((root / (seed.name + ".ksy")).read_text(), good_ksy)


if __name__ == "__main__":
    unittest.main()
