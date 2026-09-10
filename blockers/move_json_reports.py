#!/usr/bin/env python3
"""Move JSON artifacts from one folder to another without recursion."""

from __future__ import annotations

import argparse
import logging
import shutil
import sys
from pathlib import Path


def configure_logger() -> logging.Logger:
    """Build a reusable logger for consistent output formatting."""
    logger = logging.getLogger("move_json_reports")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S")
        )
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger


def parse_arguments() -> argparse.Namespace:
    """Parse CLI arguments for source and destination directories."""
    parser = argparse.ArgumentParser(
        description="Move JSON files from a specified source to a target directory without recursion."
    )
    parser.add_argument(
        "-s",
        "--source",
        type=Path,
        default=Path("pugixml_uncovered_results_CLI"),
        help="Directory that contains the JSON files to move.",
    )
    parser.add_argument(
        "-d",
        "--destination",
        type=Path,
        default=Path("pugixml_uncovered_results_CLI_all_json"),
        help="Directory to move the JSON files into.",
    )
    return parser.parse_args()


def normalize_path(path: Path) -> Path:
    """Expand user segments and return an absolute path."""
    return path.expanduser().resolve()


def assert_directory(path: Path, description: str) -> Path:
    """Verify an existing path is a directory."""
    normalized = normalize_path(path)
    if not normalized.exists():
        raise FileNotFoundError(f"{description} {normalized} does not exist.")
    if not normalized.is_dir():
        raise NotADirectoryError(f"{description} {normalized} is not a directory.")
    return normalized


def prepare_destination(path: Path, logger: logging.Logger) -> Path:
    """Ensure the destination path is present and writable."""
    normalized = normalize_path(path)
    if normalized.exists():
        if not normalized.is_dir():
            raise NotADirectoryError(f"Destination {normalized} is not a directory.")
        return normalized
    logger.info("Destination %s missing; creating it.", normalized)
    normalized.mkdir(parents=True, exist_ok=True)
    return normalized


def collect_json_files(source_dir: Path) -> list[Path]:
    """Return non-recursive JSON files from the source directory."""
    return [
        candidate
        for candidate in source_dir.iterdir()
        if candidate.is_file() and candidate.suffix.lower() == ".json"
    ]


def move_file(source_file: Path, destination_dir: Path) -> None:
    """Move a single file and raise if the target already exists."""
    target = destination_dir / source_file.name
    if target.exists():
        raise FileExistsError(f"Target {target} already exists.")
    shutil.move(str(source_file), str(target))


def move_json_files(source_dir: Path, destination_dir: Path, logger: logging.Logger) -> None:
    """Move all JSON files from source to destination, logging progress."""
    json_files = collect_json_files(source_dir)
    if not json_files:
        logger.info("No JSON files found in %s; nothing to move.", source_dir)
        return
    for json_file in json_files:
        logger.info("Moving %s to %s", json_file.name, destination_dir)
        move_file(json_file, destination_dir)
    logger.info("Moved %d JSON file(s).", len(json_files))


def main() -> None:
    logger = configure_logger()
    args = parse_arguments()
    try:
        source_dir = assert_directory(args.source, "Source directory")
        destination_dir = prepare_destination(args.destination, logger)
        if source_dir.samefile(destination_dir):
            raise ValueError("Source and destination directories point to the same location.")
        move_json_files(source_dir, destination_dir, logger)
    except Exception as exc:  # pragma: no cover - exit path
        logger.error("Unable to complete operation: %s", exc)
        sys.exit(1)


if __name__ == "__main__":
    main()
