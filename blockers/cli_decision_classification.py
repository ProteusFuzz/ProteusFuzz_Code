#!/usr/bin/env python3
import json
import os
import shutil
from pathlib import Path
from collections import defaultdict

def scan_and_classify_json_files():
    # Define source and target directories (modify this)
    source_dir = Path("/root/cov_fuzz/blockers/pugixml_uncovered_results_CLI_all_json")
    target_dir = Path("/root/cov_fuzz/blockers/pugixml_uncovered_results_CLI_all_json_classification")

    # Create target directory
    target_dir.mkdir(parents=True, exist_ok=True)

    # Dictionary to store classification results
    # key: (decision, blocker_type) tuple
    # value: list of file paths
    classification = defaultdict(list)

    # Scan all JSON files
    print(f"Scanning directory: {source_dir}")
    json_files = list(source_dir.glob("**/*.json"))
    print(f"Found {len(json_files)} JSON files")

    # Read and classify each JSON file
    for json_file in json_files:
        try:
            with open(json_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # Extract decision and blocker_type
            decision = data.get("decision", "unknown")
            blocker_type = data.get("blocker_type", "unknown")

            # Use tuple as classification key
            key = (decision, blocker_type)
            classification[key].append(json_file)

        except json.JSONDecodeError as e:
            print(f"Warning: Cannot parse JSON file {json_file}: {e}")
        except Exception as e:
            print(f"Warning: Error processing file {json_file}: {e}")

    # Create classification folders and copy files
    print(f"\nStarting classification and copying files to: {target_dir}")
    summary = []
    
    for (decision, blocker_type), files in classification.items():
        # Create folder name (safely handle special characters)
        folder_name = f"{decision}_{blocker_type}".replace("/", "_").replace(" ", "_").replace(".", "_")
        class_folder = target_dir / folder_name
        class_folder.mkdir(parents=True, exist_ok=True)

        # Copy files to classification folder
        for file_path in files:
            dest_path = class_folder / file_path.name
            shutil.copy2(file_path, dest_path)
        
        summary.append({
            "decision": decision,
            "blocker_type": blocker_type,
            "folder": folder_name,
            "file_count": len(files)
        })

        print(f"  - {folder_name}: {len(files)} files")

    # Generate summary report
    summary_file = target_dir / "classification_summary.json"
    with open(summary_file, 'w', encoding='utf-8') as f:
        json.dump({
            "total_files": len(json_files),
            "total_categories": len(classification),
            "categories": summary
        }, f, indent=2, ensure_ascii=False)
    
    # Generate human-readable summary report
    summary_text_file = target_dir / "classification_summary.txt"
    with open(summary_text_file, 'w', encoding='utf-8') as f:
        f.write("JSON File Classification Summary Report\n")
        f.write("=" * 80 + "\n\n")
        f.write(f"Total files: {len(json_files)}\n")
        f.write(f"Number of categories: {len(classification)}\n\n")
        f.write("Detailed classification:\n")
        f.write("-" * 80 + "\n")

        for item in sorted(summary, key=lambda x: x['file_count'], reverse=True):
            f.write(f"\nClassification: {item['folder']}\n")
            f.write(f"  Decision: {item['decision']}\n")
            f.write(f"  Blocker Type: {item['blocker_type']}\n")
            f.write(f"  File count: {item['file_count']}\n")

    print(f"\nClassification completed!")
    print(f"Total files: {len(json_files)}")
    print(f"Number of categories: {len(classification)}")
    print(f"Summary report saved to: {summary_file}")
    print(f"Text report saved to: {summary_text_file}")

if __name__ == "__main__":
    scan_and_classify_json_files()