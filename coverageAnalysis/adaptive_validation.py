"""Read-only input and stage-output checks for the adaptive controller."""

import json
import os
from pathlib import Path

from adaptive_trigger import lcov_covered_lines


class FileValidationError(RuntimeError):
    def __init__(self, stage, name, path, reason):
        self.stage = stage
        super().__init__(f"[{stage}] {name} ({path}): {reason}")


def config_path(config, name, required=True):
    value = config.get(name)
    if not value:
        if required:
            raise FileValidationError("preflight", name, "unset", "required config field is missing")
        return None
    if not isinstance(value, (str, os.PathLike)):
        raise FileValidationError("preflight", name, "invalid", "expected a filesystem path")
    path = Path(value).expanduser()
    return path if path.is_absolute() else Path(config["_config_dir"]) / path


def check_file(path, stage, name, nonempty=True):
    path = Path(path)
    try:
        if not path.is_file():
            raise OSError("file does not exist or is not a regular file")
        with path.open("rb") as stream:
            if nonempty and not stream.read(1):
                raise OSError("file is empty")
    except OSError as exc:
        raise FileValidationError(stage, name, path, str(exc)) from exc
    return path


def check_json(path, stage, name, expected=None):
    path = check_file(path, stage, name)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise FileValidationError(stage, name, path, f"cannot read valid JSON: {exc}") from exc
    if expected is not None and not isinstance(data, expected):
        raise FileValidationError(stage, name, path, f"JSON root must be {expected.__name__}")
    return data


def check_directory(path, stage, name):
    path = Path(path)
    if not path.is_dir() or not os.access(path, os.R_OK | os.X_OK):
        raise FileValidationError(stage, name, path, "directory is missing or inaccessible")
    return path


def check_output(path, stage, name, directory=False):
    """Check writable destinations without creating directories or files."""
    path = Path(path)
    if path.exists():
        if (directory and not path.is_dir()) or (not directory and not path.is_file()):
            raise FileValidationError(stage, name, path, "destination has the wrong file type")
        access = os.W_OK | (os.X_OK if directory else 0)
        if not os.access(path, access):
            raise FileValidationError(stage, name, path, "destination is not writable")
    parent = path.parent
    while not parent.exists() and parent != parent.parent:
        parent = parent.parent
    if not parent.is_dir() or not os.access(parent, os.W_OK | os.X_OK):
        raise FileValidationError(stage, name, path, f"parent directory is not writable: {parent}")


def generation_config_path(config):
    # Match subprocess CONFIG_FILE precedence and its generation_workdir cwd.
    value = os.environ.get("CONFIG_FILE")
    if value is None:
        value = config.get("generation_config_file", str(Path(__file__).resolve().parent / "config.toml"))
    if not value:
        raise FileValidationError("preflight", "generation_config_file/CONFIG_FILE", "unset", "empty TOML path")
    path = Path(value).expanduser()
    return path if path.is_absolute() else config_path(config, "generation_workdir") / path


def validate_generation_inputs(config, stage="preflight"):
    workdir = check_directory(config_path(config, "generation_workdir"), stage, "generation_workdir")
    if not os.access(workdir, os.W_OK):
        raise FileValidationError(stage, "generation_workdir", workdir, "directory is not writable")
    path = check_file(generation_config_path(config), stage, "generation_config_file/CONFIG_FILE")
    try:
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise FileValidationError(stage, "generation_config_file/CONFIG_FILE", path, f"invalid TOML: {exc}") from exc
    seed = data.get("seed_generation", {})
    if not isinstance(seed, dict):
        raise FileValidationError(stage, "seed_generation", path, "expected a TOML table")
    for key in ("entry_driver_path", "example_seed_path"):
        value = seed.get(key)
        if not value:
            if key == "entry_driver_path" or (seed.get("seed_mode") == "binary" and seed.get("binary_mode", "kaitai") == "kaitai"):
                raise FileValidationError(stage, key, path, "required seed_generation field is missing")
            continue
        if not isinstance(value, str):
            raise FileValidationError(stage, key, path, "expected a filesystem path")
        item = Path(value).expanduser()
        item = item if item.is_absolute() else workdir / item
        check_file(item, stage, key, nonempty=(key == "entry_driver_path"))


def validate_inputs(config, mode):
    """Fail before starting fuzzing; producer-owned outputs may be absent."""
    errors = []

    def check(action):
        try:
            action()
        except (FileValidationError, OSError, ValueError, TypeError) as exc:
            errors.append(str(exc))

    check(lambda: check_directory(config["_config_dir"], "preflight", "config directory"))
    check(lambda: check_file(config_path(config, "active_harness"), "preflight", "active_harness"))
    check(lambda: check_output(config_path(config, "active_harness"), "preflight", "active_harness"))
    check(lambda: validate_generation_inputs(config))
    for name in ("static_knowledge_json", "metadata_dependency_graph"):
        if config.get(name):
            check(lambda name=name: check_json(config_path(config, name), "preflight", name, dict))
    for name in ("diagnosis_json", "journal_jsonl", "seed_queue_dir", "harness_output_dir"):
        check(lambda name=name: check_output(config_path(config, name), "preflight", name,
                                             directory=name.endswith("_dir")))
    for name in ("seed_validate_command", "harness_validate_command"):
        if not config.get(name):
            errors.append(f"[preflight] {name}: validation command is required")
    if config.get("pipeline_command"):
        check(lambda: check_directory(config_path(config, "pipeline_workdir"), "preflight", "pipeline_workdir"))
    for name, producer, expected in (("selected_target_json", "pipeline_command", dict),
                                      ("knowledge_json", "pipeline_command", list),
                                      ("trace_json", "trace_command", dict)):
        if config.get(producer):
            check(lambda name=name: check_output(config_path(config, name), "preflight", name))
        else:
            check(lambda name=name, expected=expected: check_json(config_path(config, name), "preflight", name, expected))
    def check_baseline():
        baseline = config_path(config, "capability_baseline_json", required=False)
        if baseline is None:
            baseline = config_path(config, "journal_jsonl").with_name("capability_baseline.json")
        check_output(baseline, "preflight", "capability_baseline_json")
        if baseline.exists():
            check_json(baseline, "preflight", "capability_baseline_json", dict)
    check(check_baseline)
    if mode == "campaign":
        if not config.get("fuzz_command"):
            errors.append("[preflight] fuzz_command: required for campaign mode")
        if not config.get("prepare_fuzz_command"):
            errors.append("[preflight] prepare_fuzz_command: required to rebuild an accepted harness")
        if config.get("coverage_refresh_command"):
            check(lambda: check_output(config_path(config, "coverage_lcov"), "preflight", "coverage_lcov"))
        else:
            check(lambda: check_coverage(config_path(config, "coverage_lcov"), "preflight"))
    if errors:
        raise FileValidationError("preflight", "configuration", config["_config_dir"],
                                  "input checks failed:\n  - " + "\n  - ".join(errors))


def check_pipeline_outputs(config):
    selected = check_json(config_path(config, "selected_target_json"), "pipeline", "selected_target_json", dict)
    target = selected.get("selected_target")
    if not isinstance(target, dict) or not target.get("file") or not target.get("function"):
        raise FileValidationError("pipeline", "selected_target_json", config_path(config, "selected_target_json"),
                                  "missing selected_target file/function")
    try:
        if int(target["line"]) <= 0:
            raise ValueError("line must be positive")
    except (KeyError, ValueError, TypeError) as exc:
        raise FileValidationError("pipeline", "selected_target_json", config_path(config, "selected_target_json"),
                                  "selected_target.line must be a positive integer") from exc
    # Source paths are used by subprocesses from generation_workdir.
    source = Path(target["file"])
    if not source.is_absolute():
        source = config_path(config, "generation_workdir") / source
    check_file(source, "pipeline", "selected target source")
    blocks = check_json(config_path(config, "knowledge_json"), "pipeline", "knowledge_json", list)
    if not blocks or not all(isinstance(block, dict) for block in blocks):
        raise FileValidationError("pipeline", "knowledge_json", config_path(config, "knowledge_json"),
                                  "expected a non-empty list of target objects")
    try:
        matched = any(block.get("file") == target["file"] and
                      block.get("function") == target["function"] and
                      str(target["line"]) in {str(line) for line in block.get("uncovered_lines", [])}
                      for block in blocks)
    except TypeError as exc:
        raise FileValidationError("pipeline", "knowledge_json", config_path(config, "knowledge_json"),
                                  "uncovered_lines must be a list") from exc
    if not matched:
        raise FileValidationError("pipeline", "knowledge_json", config_path(config, "knowledge_json"),
                                  "selected target is missing from the enriched knowledge base")


def check_coverage(path, stage="coverage"):
    path = check_file(path, stage, "coverage_lcov")
    try:
        text = path.read_text(encoding="utf-8")
        if not any(line.startswith("SF:") for line in text.splitlines()) or "end_of_record" not in text:
            raise ValueError("expected an LCOV source record ending with end_of_record")
        return lcov_covered_lines(path)
    except (OSError, UnicodeError, ValueError) as exc:
        raise FileValidationError(stage, "coverage_lcov", path, f"invalid LCOV report: {exc}") from exc
