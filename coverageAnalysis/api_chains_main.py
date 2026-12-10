#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Main entry point for API call chain analysis.
Builds call graphs from C/C++ source files and identifies API call chains.
"""

import argparse
import json
from pathlib import Path
import sys

# Add chains module to path if needed
sys.path.insert(0, str(Path(__file__).parent))

from chains import (
    load_config, 
    load_json, 
    logger, 
    get_default_jobs,
    build_call_graph,
    load_api_functions,
    match_api_to_usr,
    process_uncovered_functions
)
from target_selector import select_highest_impact_line

def main():
    """Main entry point for API call chain analysis"""
    # Parse command line arguments
    parser = argparse.ArgumentParser(description="Build precise C/C++ call chains using libclang")
    parser.add_argument("--depth", type=int, default=None,
                        help="Only output chains of specific depth")
    parser.add_argument("--max-chains-per-func", type=int, default=None,
                        help="Maximum chains per function")
    parser.add_argument("--target-selection", choices=("batch", "dominator"), default=None,
                        help="Batch all uncovered functions or select one CFG-dominator target")
    parser.add_argument("--jobs", type=int, default=get_default_jobs(),
                        help="Number of parallel processes (AST & BFS). Default = half of CPU cores; min=1")
    args = parser.parse_args()

    # Normalize and clamp to minimum
    args.jobs = max(1, int(args.jobs))

    # Load configuration
    config = load_config("config.toml")

    # Define paths
    paths = {
        "uncovered": f"{config['general']['output_dir']}/uncovered.json",
        "func_json": f"{config['general']['output_dir']}/functions.json",
        "api_list": config["inputs"]["api_json"],
        "compile_commands": f"{config['general']['output_dir']}/compile_commands.json",
        "output": f"{config['general']['output_dir']}/api_chains_final_depth_n.json"
    }

    # Get target source files
    target_source_files = config["file_mappings"]["target_source_file"]
    if isinstance(target_source_files, str):
        target_source_files = [target_source_files]

    # Allowed file set (only cross-file call chains among these files)
    allowed_files_set = set(map(lambda p: str(Path(p).resolve()), target_source_files))

    try:
        logger.info("Loading data files...")
        uncovered_data = load_json(paths["uncovered"])
        functions_data = load_json(paths["func_json"])
        api_index = load_api_functions(paths["api_list"], target_source_files)

        logger.info("Building call graph with libclang...")
        functions, call_graph, reverse_call_graph, call_site_metadata = build_call_graph(
            paths["compile_commands"],
            allowed_files_set,
            target_source_files,
            args.jobs
        )

        logger.info(f"Found {len(functions)} functions")
        logger.info(f"Built call graph with {sum(len(v) for v in call_graph.values())} edges")

        # Match APIs to USRs
        api_usrs, api_usr_map = match_api_to_usr(api_index, functions)
        logger.info(f"Identified {len(api_usrs)} API functions")

        # Process uncovered functions (optional parallel BFS)
        logger.info("Processing uncovered functions and building call chains...")
        results, unmatched_stats = process_uncovered_functions(
            uncovered_data, functions_data, functions,
            reverse_call_graph, api_usrs, target_source_files, args,
            call_site_metadata
        )

        selection_mode = args.target_selection or config.get("target_selection", {}).get("mode", "dominator")
        selected_target = None
        if selection_mode == "dominator":
            result_index, line, impact = select_highest_impact_line(results)
            selected = results[result_index]
            selected["uncovered_lines"] = [str(line)]
            selected["target_line"] = line
            selected["dominated_uncovered_nodes"] = impact
            selected_target = {"file": selected["file"], "function": selected["function"],
                               "line": line, "dominated_uncovered_nodes": impact}
            results = [selected]
            logger.info(f"Selected CFG dominator target: {selected_target}")

        # Calculate total chain count
        total_chain_count = sum(r.get("chain_count", 0) for r in results)
        logger.info(f"[summary] total chains: {total_chain_count}")

        # Print stats to log
        total_unmatched = sum(unmatched_stats.values())
        if total_unmatched > 0:
            logger.info(f"\n{'='*60}")
            logger.info("Known Limitations Summary")
            logger.info(f"{'='*60}")
            logger.info(f"Functions with synthetic entries (call chains unavailable):")
            logger.info(f"  Lambda functions:     {unmatched_stats['lambda']}")
            logger.info(f"  Operator overloads:   {unmatched_stats['operator']}")
            logger.info(f"  Other:                {unmatched_stats['other']}")
            if len(results) > 0:
                logger.info(f"  Total:                {total_unmatched}")
                logger.info(f"  Impact:               ~{100*total_unmatched/len(results):.1f}% of processed functions")
            logger.info(f"{'='*60}\n")

        # Build output JSON structure
        output = {
            "functions": {usr: info.to_dict() for usr, info in functions.items()},
            "api_functions": api_usr_map,
            "call_chains": results,
            "total_chain_count": total_chain_count
        }
        if selected_target:
            output["selected_target"] = selected_target

        # Save results
        with open(paths["output"], 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2, ensure_ascii=False)

        logger.info(f"Results saved to {paths['output']}")
        logger.info("Done!")

    except Exception as e:
        logger.error(f"Error during execution: {str(e)}", exc_info=True)
        raise

if __name__ == "__main__":
    main()
