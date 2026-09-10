#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Checkpoint Manager Module.
Provides resume support and manages fuzzing workflow state.
"""

import json
import os
import shutil
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional, Any


class CheckpointManager:
    """Thread-safe checkpoint manager for the fuzzing workflow."""

    # Stage definitions.
    ERROR_CHAIN_STAGES = [
        "afl_compile_primary",
        "afl_fuzz_primary",
        "coverage_collect",
        "line_check",
        "post_update"
    ]

    VALIDATION_DRIVER_STAGES = [
        "afl_compile_validation",
        "gcov_compile_validation",
        "afl_fuzz_validation",
        "gcov_replay",
        "cleanup"
    ]

    def __init__(self, checkpoint_dir: str):
        """
        Initialize the checkpoint manager.

        Args:
            checkpoint_dir: Checkpoint directory.
        """
        self.checkpoint_file = Path(checkpoint_dir) / "state.json"
        self.checkpoint_dir = Path(checkpoint_dir)
        self.lock = threading.Lock()
        self._ensure_checkpoint_dir()

    def _ensure_checkpoint_dir(self):
        """Ensure the checkpoint directory exists."""
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)

    def _load_state(self) -> Dict:
        """Load the state file."""
        if not self.checkpoint_file.exists():
            return self._create_initial_state()

        try:
            with open(self.checkpoint_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            print(f"⚠ Failed to load checkpoint state: {e}")
            return self._create_initial_state()

    def _save_state(self, state: Dict):
        """Atomically save the state file (temp file + rename)."""
        temp_file = self.checkpoint_file.with_suffix('.tmp')
        try:
            with open(temp_file, 'w', encoding='utf-8') as f:
                json.dump(state, f, indent=2, ensure_ascii=False)
            temp_file.rename(self.checkpoint_file)
        except Exception as e:
            print(f"❌ Failed to save checkpoint state: {e}")
            if temp_file.exists():
                temp_file.unlink()

    def _create_initial_state(self) -> Dict:
        """Create the initial state."""
        return {
            "meta": {
                "version": 1,
                "created_at": datetime.now().isoformat(),
                "last_run_id": "",
                "updated_at": datetime.now().isoformat()
            },
            "error_chain": {},
            "validation_driver": {}
        }

    def _get_next_stage_index(self, stages: list, completed_stages: Dict) -> int:
        """Get the next stage index to run."""
        for i, stage in enumerate(stages):
            if stage not in completed_stages or completed_stages[stage].get("status") != "completed":
                return i
        return len(stages)  # All stages are completed.

    def begin_stage(self, task_id: str, stage: str, context: Optional[Dict] = None) -> bool:
        """
        Begin a stage.

        Args:
            task_id: Task ID (error_chain directory or validation_driver path).
            stage: Stage name.
            context: Context info.

        Returns:
            Whether the stage started successfully.
        """
        with self.lock:
            state = self._load_state()

            # Determine task domain.
            task_domain = self._get_task_domain(task_id)

            if task_domain not in state:
                state[task_domain] = {}

            if task_id not in state[task_domain]:
                state[task_domain][task_id] = {"stages": {}}

            if "stages" not in state[task_domain][task_id]:
                state[task_domain][task_id]["stages"] = {}

            # Update stage state.
            state[task_domain][task_id]["stages"][stage] = {
                "status": "running",
                "ts": datetime.now().isoformat(),
                "ctx": context or {}
            }

            # Update metadata.
            state["meta"]["updated_at"] = datetime.now().isoformat()

            self._save_state(state)
            return True

    def complete_stage(self, task_id: str, stage: str, context: Optional[Dict] = None):
        """
        Complete a stage.

        Args:
            task_id: Task ID.
            stage: Stage name.
            context: Updated context info.
        """
        with self.lock:
            state = self._load_state()
            task_domain = self._get_task_domain(task_id)

            if task_domain not in state or task_id not in state[task_domain]:
                return

            if stage not in state[task_domain][task_id]["stages"]:
                return

            # Update stage state.
            stage_info = state[task_domain][task_id]["stages"][stage]
            stage_info["status"] = "completed"
            stage_info["ts"] = datetime.now().isoformat()

            # Update context.
            if context:
                stage_info["ctx"] = {**stage_info.get("ctx", {}), **context}

            # Update metadata.
            state["meta"]["updated_at"] = datetime.now().isoformat()

            self._save_state(state)

    def fail_stage(self, task_id: str, stage: str, error: str, context: Optional[Dict] = None):
        """
        Mark a stage as failed.

        Args:
            task_id: Task ID.
            stage: Stage name.
            error: Error message.
            context: Context info.
        """
        with self.lock:
            state = self._load_state()
            task_domain = self._get_task_domain(task_id)

            # Ensure domain exists without overwriting existing data.
            if task_domain not in state:
                state[task_domain] = {}

            # Ensure task exists without overwriting existing data.
            if task_id not in state[task_domain]:
                state[task_domain][task_id] = {"stages": {}}

            # Ensure stages exists without overwriting existing data.
            if "stages" not in state[task_domain][task_id]:
                state[task_domain][task_id]["stages"] = {}

            # Update stage state.
            state[task_domain][task_id]["stages"][stage] = {
                "status": "failed",
                "ts": datetime.now().isoformat(),
                "error": error,
                "ctx": context or {}
            }

            # Update metadata.
            state["meta"]["updated_at"] = datetime.now().isoformat()

            self._save_state(state)

    def next_stage(self, task_id: str) -> tuple:
        """
        Get the next stage to run.

        Args:
            task_id: Task ID.

        Returns:
            (domain, stage_name, stage_index) or (None, None, -1) if all stages are completed.
        """
        with self.lock:
            state = self._load_state()
            task_domain = self._get_task_domain(task_id)

            if task_domain not in state or task_id not in state[task_domain]:
                # New task, start from the first stage.
                stages = self.ERROR_CHAIN_STAGES if task_domain == "error_chain" else self.VALIDATION_DRIVER_STAGES
                return task_domain, stages[0], 0

            stages = self.ERROR_CHAIN_STAGES if task_domain == "error_chain" else self.VALIDATION_DRIVER_STAGES
            completed_stages = state[task_domain][task_id].get("stages", {})

            next_index = self._get_next_stage_index(stages, completed_stages)

            if next_index >= len(stages):
                # All stages completed.
                return None, None, -1

            return task_domain, stages[next_index], next_index

    def get_stage_status(self, task_id: str, stage: str) -> Optional[Dict]:
        """Get the status for a specific stage."""
        with self.lock:
            state = self._load_state()
            task_domain = self._get_task_domain(task_id)

            if task_domain not in state or task_id not in state[task_domain]:
                return None

            return state[task_domain][task_id].get("stages", {}).get(stage)

    def is_task_completed(self, task_id: str) -> bool:
        """Check whether a task has completed all stages."""
        with self.lock:
            state = self._load_state()
            task_domain = self._get_task_domain(task_id)

            if task_domain not in state or task_id not in state[task_domain]:
                return False

            stages = self.ERROR_CHAIN_STAGES if task_domain == "error_chain" else self.VALIDATION_DRIVER_STAGES
            completed_stages = state[task_domain][task_id].get("stages", {})

            for stage in stages:
                if stage not in completed_stages or completed_stages[stage].get("status") != "completed":
                    return False

            return True

    def reset_task(self, task_id: str):
        """Reset task state."""
        with self.lock:
            state = self._load_state()
            task_domain = self._get_task_domain(task_id)

            if task_domain in state and task_id in state[task_domain]:
                del state[task_domain][task_id]
                state["meta"]["updated_at"] = datetime.now().isoformat()
                self._save_state(state)

    def bootstrap(self, cleanup_func):
        """
        On startup, clean up all running or failed tasks.

        Args:
            cleanup_func: Cleanup function that accepts task_id.
        """
        with self.lock:
            state = self._load_state()

            # Clean running/failed tasks in error_chain.
            for task_id, task_info in list(state["error_chain"].items()):
                stages = task_info.get("stages", {})
                for stage_name, stage_info in stages.items():
                    if stage_info.get("status") in ["running", "failed"]:
                        print(f"🔄 Cleaning incomplete task: {task_id} - {stage_name}")
                        try:
                            cleanup_func(task_id)
                        except Exception as e:
                            print(f"⚠ Failed to clean task: {task_id} - {e}")
                        break  # Only clean each task once.

            # Clean running/failed tasks in validation_driver.
            for task_id, task_info in list(state["validation_driver"].items()):
                stages = task_info.get("stages", {})
                for stage_name, stage_info in stages.items():
                    if stage_info.get("status") in ["running", "failed"]:
                        print(f"🔄 Cleaning incomplete task: {task_id} - {stage_name}")
                        try:
                            cleanup_func(task_id)
                        except Exception as e:
                            print(f"⚠ Failed to clean task: {task_id} - {e}")
                        break  # Only clean each task once.

            # Save state again.
            self._save_state(state)

    def flush_running(self, cleanup_func):
        """
        Mark all running tasks as failed.

        Args:
            cleanup_func: Cleanup function.
        """
        with self.lock:
            state = self._load_state()

            # Clean running tasks in error_chain.
            for task_id, task_info in list(state["error_chain"].items()):
                stages = task_info.get("stages", {})
                for stage_name, stage_info in stages.items():
                    if stage_info.get("status") == "running":
                        print(f"🔄 Interrupting task: {task_id} - {stage_name}")
                        try:
                            cleanup_func(task_id)
                        except Exception as e:
                            print(f"⚠ Failed to clean task: {task_id} - {e}")
                        # Mark as failed.
                        stage_info["status"] = "failed"
                        stage_info["ts"] = datetime.now().isoformat()
                        stage_info["error"] = "interrupted"
                        break

            # Clean running tasks in validation_driver.
            for task_id, task_info in list(state["validation_driver"].items()):
                stages = task_info.get("stages", {})
                for stage_name, stage_info in stages.items():
                    if stage_info.get("status") == "running":
                        print(f"🔄 Interrupting task: {task_id} - {stage_name}")
                        try:
                            cleanup_func(task_id)
                        except Exception as e:
                            print(f"⚠ Failed to clean task: {task_id} - {e}")
                        # Mark as failed.
                        stage_info["status"] = "failed"
                        stage_info["ts"] = datetime.now().isoformat()
                        stage_info["error"] = "interrupted"
                        break

            # Save state again.
            self._save_state(state)

    def _get_task_domain(self, task_id: str) -> str:
        """Determine domain based on task_id."""
        # validation_driver task IDs are driver file paths containing "driver_".
        if "driver_" in task_id:
            return "validation_driver"
        return "error_chain"

    def get_all_tasks(self, domain: str) -> Dict:
        """Get all tasks for the specified domain."""
        with self.lock:
            state = self._load_state()
            return state.get(domain, {})

    def clear_all(self):
        """Clear all state."""
        with self.lock:
            if self.checkpoint_file.exists():
                self.checkpoint_file.unlink()
