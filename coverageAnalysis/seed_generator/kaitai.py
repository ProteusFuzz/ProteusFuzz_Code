"""Compile/refine a Kaitai schema, then serialize explicit field values.

The compiler verifies the KSY. Serialization intentionally supports a bounded
KSY subset and rejects unsupported constructs rather than emitting bad bytes.
"""

import ast
import importlib.util
import json
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import yaml
from reason_context import load_reason_trace


class KaitaiError(ValueError):
    pass


def _number(value, fields):
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        raise KaitaiError(f"Unsupported numeric expression: {value!r}")
    def evaluate(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.Name) and isinstance(fields.get(node.id), int):
            return fields[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv)):
            left, right = evaluate(node.left), evaluate(node.right)
            return {ast.Add: lambda: left + right, ast.Sub: lambda: left - right,
                    ast.Mult: lambda: left * right, ast.FloorDiv: lambda: left // right}[type(node.op)]()
        raise KaitaiError(f"Unsupported numeric expression: {value!r}")
    return evaluate(ast.parse(value, mode="eval").body)


def _contents(value):
    if isinstance(value, str):
        return value.encode("ascii")
    if isinstance(value, list) and all(isinstance(n, int) and 0 <= n <= 255 for n in value):
        return bytes(value)
    raise KaitaiError("contents must be an ASCII string or byte list")


def serialize(schema: dict, values: dict, max_bytes: int = 1_000_000) -> bytes:
    """Serialize seq/types with scalar integers, strings, bytes and repeats."""
    if not isinstance(schema, dict) or not isinstance(values, dict):
        raise KaitaiError("KSY and field_values must be objects")
    meta = schema.get("meta")
    if not isinstance(meta, dict):
        raise KaitaiError("KSY must define meta")
    endian = meta.get("endian", "be")
    if endian not in ("be", "le"):
        raise KaitaiError("Only fixed big/little endian schemas are supported")
    byte_order = ">" if endian == "be" else "<"
    types = schema.get("types", {})

    def record(definition, data):
        if not isinstance(data, dict):
            raise KaitaiError("Nested values must be an object")
        out = bytearray()
        parsed = {}
        for field in definition.get("seq", []):
            name = field["id"]
            if "if" in field or "process" in field or "enum" in field or "valid" in field:
                raise KaitaiError(f"Unsupported KSY field feature: {name}")
            raw = data.get(name)
            if "contents" in field:
                part = _contents(field["contents"])
                if raw is not None and raw != list(part) and raw != part.decode("ascii", errors="ignore"):
                    raise KaitaiError(f"Value conflicts with contents for {name}")
                parsed[name] = part
            else:
                repeat = field.get("repeat")
                if repeat not in (None, "expr"):
                    raise KaitaiError(f"Unsupported repeat mode for {name}: {repeat}")
                if repeat == "expr":
                    count = _number(field.get("repeat-expr"), parsed)
                    if not isinstance(raw, list) or len(raw) != count:
                        raise KaitaiError(f"{name} requires {count} values")
                    items = raw
                else:
                    items = [raw]
                parts = []
                for item in items:
                    typ = field.get("type", "bytes")
                    if re.fullmatch(r"[us][1248](?:le|be)?", typ):
                        codes = {1: "b", 2: "h", 4: "i", 8: "q"}
                        code = codes[int(typ[1])]
                        if typ[0] == "u":
                            code = code.upper()
                        if not isinstance(item, int):
                            raise KaitaiError(f"{name} must be an integer")
                        order = {"le": "<", "be": ">"}.get(typ[2:], byte_order)
                        parts.append(struct.pack(order + code, item))
                    elif typ in ("str", "bytes"):
                        if typ == "str":
                            if not isinstance(item, str):
                                raise KaitaiError(f"{name} must be a string")
                            part = item.encode(field.get("encoding", "UTF-8"))
                        else:
                            if not isinstance(item, list) or not all(isinstance(n, int) and 0 <= n <= 255 for n in item):
                                raise KaitaiError(f"{name} bytes must be a list of integers")
                            part = bytes(item)
                        if "size" not in field:
                            raise KaitaiError(f"{name} needs a fixed or field-derived size")
                        size = _number(field["size"], parsed)
                        if len(part) != size:
                            raise KaitaiError(f"{name} is {len(part)} bytes; schema requires {size}")
                        parts.append(part)
                    elif typ in types:
                        parts.append(record(types[typ], item))
                    else:
                        raise KaitaiError(f"Unsupported KSY type: {typ}")
                part = b"".join(parts)
                parsed[name] = raw
            out.extend(part)
            if len(out) > max_bytes:
                raise KaitaiError("Serialized seed exceeds max_bytes")
        return bytes(out)
    return record(schema, values)


class KaitaiSeedGenerator:
    def __init__(self, client, compiler="auto", max_refinements=4):
        self.client = client
        self.compiler = (
            shutil.which("ksc") or shutil.which("kaitai-struct-compiler") or "ksc"
        ) if compiler == "auto" else compiler
        self.max_refinements = max_refinements

    def _compile(self, spec, directory):
        path = directory / "seed_schema.ksy"
        path.write_text(spec, encoding="utf-8")
        try:
            proc = subprocess.run([self.compiler, "--target", "python", "--outdir", str(directory), str(path)],
                                  capture_output=True, text=True, timeout=60)
        except FileNotFoundError as exc:
            raise KaitaiError(f"Kaitai compiler not found: {self.compiler}") from exc
        except subprocess.TimeoutExpired as exc:
            raise KaitaiError("Kaitai compiler timed out") from exc
        if proc.returncode:
            raise KaitaiError((proc.stderr or proc.stdout).strip() or "KSY compiler failed")

    @staticmethod
    def _roundtrip(core, directory):
        generated = directory / "seed_schema.py"
        if not generated.exists():
            raise KaitaiError("Kaitai compiler did not emit a Python parser")
        spec = importlib.util.spec_from_file_location("proteus_generated_seed_schema", generated)
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
            parsed = module.SeedSchema.from_bytes(core)
            if not parsed._io.is_eof():
                raise KaitaiError("Generated parser did not consume the whole seed")
        except ImportError as exc:
            raise KaitaiError("Install the kaitaistruct Python runtime for seed validation") from exc
        except Exception as exc:
            raise KaitaiError(f"Generated seed failed Kaitai parser validation: {exc}") from exc

    def generate(self, example_hex, location_function, driver_candidates):
        diagnosis = load_reason_trace("seed")
        context = json.dumps({"target": location_function,
                              "drivers": [{"id": d.get("driver_id"), "code": d.get("code", "")}
                                          for d in driver_candidates],
                              "diagnostic_constraints": diagnosis.get("constraints", []),
                              "reason_trace": diagnosis.get("reason_trace", [])}, ensure_ascii=False)
        prompt = ("Infer a seed-specific Kaitai Struct .ksy for the binary input below. "
                  "Use fixed endian and seq/types with integer, fixed-size str/bytes or repeat-expr fields. "
                  "Preserve a parseable structure while allowing changes to reach the target. "
                  "Set meta.id to seed_schema. Return JSON with ksy (YAML string) "
                  "and target_driver_id (integer). "
                  "Do not include selector bytes.\nExample hex:\n" + (example_hex or "") +
                  "\nTarget context:\n" + context)
        answer = self.client.ask_json(prompt)
        if not isinstance(answer, dict) or not isinstance(answer.get("ksy"), str):
            raise KaitaiError("LLM did not return a KSY specification")
        spec = answer["ksy"]
        driver_id = answer.get("target_driver_id")
        with tempfile.TemporaryDirectory(prefix="proteus-ksy-") as tmp:
            directory = Path(tmp)
            for attempt in range(self.max_refinements + 1):
                try:
                    schema = yaml.safe_load(spec)
                    if not isinstance(schema, dict) or "seq" not in schema:
                        raise KaitaiError("KSY must define a seq")
                    if not isinstance(schema.get("meta"), dict) or schema["meta"].get("id") != "seed_schema":
                        raise KaitaiError("KSY meta.id must be seed_schema")
                    self._compile(spec, directory)
                    if example_hex:
                        self._roundtrip(bytes.fromhex(example_hex), directory)
                    break
                except (yaml.YAMLError, KaitaiError) as exc:
                    if attempt == self.max_refinements:
                        raise KaitaiError(f"KSY invalid after {attempt + 1} attempts: {exc}") from exc
                    refined = self.client.ask_json("Fix this Kaitai Struct YAML. Return JSON with ksy only. "
                                                   f"Compiler/parser error: {exc}\nKSY:\n{spec}")
                    if not isinstance(refined, dict) or not isinstance(refined.get("ksy"), str):
                        raise KaitaiError("LLM did not return a corrected KSY")
                    spec = refined["ksy"]
            if diagnosis:
                changed = self.client.ask_json(
                    "Modify this already compiler-valid Kaitai Struct schema to address the "
                    "diagnostic agent's data constraints. Preserve parseability and meta.id=seed_schema. "
                    "Return JSON with ksy only. Do not return binary bytes.\nKSY:\n" + spec +
                    "\nDiagnosis:\n" + json.dumps({
                        "constraints": diagnosis.get("constraints", []),
                        "reason_trace": diagnosis.get("reason_trace", [])}, ensure_ascii=False))
                if not isinstance(changed, dict) or not isinstance(changed.get("ksy"), str):
                    raise KaitaiError("LLM did not return a diagnosis-guided KSY")
                spec = changed["ksy"]
                for attempt in range(self.max_refinements + 1):
                    try:
                        schema = yaml.safe_load(spec)
                        if not isinstance(schema, dict) or "seq" not in schema:
                            raise KaitaiError("KSY must define a seq")
                        if not isinstance(schema.get("meta"), dict) or schema["meta"].get("id") != "seed_schema":
                            raise KaitaiError("KSY meta.id must be seed_schema")
                        self._compile(spec, directory)
                        break
                    except (yaml.YAMLError, KaitaiError) as exc:
                        if attempt == self.max_refinements:
                            raise KaitaiError(f"Diagnosis-guided KSY invalid after {attempt + 1} attempts: {exc}") from exc
                        refined = self.client.ask_json(
                            "Fix this diagnosis-guided Kaitai Struct YAML. Preserve the diagnostic "
                            "constraints. Return JSON with ksy only. "
                            f"Compiler/parser error: {exc}\nKSY:\n{spec}")
                        if not isinstance(refined, dict) or not isinstance(refined.get("ksy"), str):
                            raise KaitaiError("LLM did not return a corrected KSY")
                        spec = refined["ksy"]
            for attempt in range(self.max_refinements + 1):
                answer_values = self.client.ask_json(
                    "Give JSON with field_values matching this KSY and satisfying target conditions. "
                    "Use integer values for numeric fields and integer arrays for bytes. "
                    "Return target_driver_id as well. No selector bytes.\nKSY:\n" + spec +
                    "\nTarget context:\n" + context)
                try:
                    if not isinstance(answer_values, dict):
                        raise KaitaiError("LLM returned no field values")
                    core = serialize(schema, answer_values["field_values"])
                    if not core:
                        raise KaitaiError("Empty binary seed")
                    self._roundtrip(core, directory)
                    driver_id = answer_values.get("target_driver_id", driver_id)
                    return {"core_bytes": core, "ksy": spec, "target_driver_id": driver_id}
                except (KeyError, ValueError, TypeError, ZeroDivisionError,
                        struct.error, LookupError, SyntaxError) as exc:
                    if attempt == self.max_refinements:
                        raise KaitaiError(f"Unable to serialize field values: {exc}") from exc
                    context += f"\nPrevious field values were invalid: {exc}"
        raise KaitaiError("Unexpected Kaitai generation failure")
