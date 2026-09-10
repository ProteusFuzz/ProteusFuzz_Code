#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys

try:
    from short_fuzzing_processor import ShortFuzzingProcessor
except ImportError:
    from .short_fuzzing_processor import ShortFuzzingProcessor


__all__ = ["ShortFuzzingProcessor", "main"]


def main():
    """Main entry point."""
    import argparse

    parser = argparse.ArgumentParser(description='Short fuzzing and coverage evaluation automation script')
    parser.add_argument('--config', default='config.toml', help='Config file path (default: config.toml)')
    parser.add_argument('--max-processes', type=int, default=1, help='Max parallel processes (default: 1)')
    parser.add_argument('--timeout', type=int, default=300, help='Per-fuzzing timeout in seconds (default: 300)')
    parser.add_argument('--checkpoint', default=None, help='Checkpoint file path (default: <output_dir>/.checkpoints/state.json)')
    parser.add_argument('--no-resume', action='store_true', help='Disable resume and restart all tasks')
    parser.add_argument('--flush-inflight', action='store_true', help='Mark all in-flight tasks as failed')

    args = parser.parse_args()

    try:
        processor = ShortFuzzingProcessor(
            config_path=args.config,
            checkpoint_path=args.checkpoint,
            enable_resume=not args.no_resume
        )

        # If in flush mode, clean up all running tasks and exit.
        if args.flush_inflight:
            print("🔄 Flushing all running tasks...")
            processor.checkpoint_manager.flush_running(processor.validator.cleanup_fuzzing_artifacts)
            print("✅ Flush complete")
            return

        processor.run(max_processes=args.max_processes)

    except KeyboardInterrupt:
        print("\\n⚠ Execution interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\\n❌ Execution failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
