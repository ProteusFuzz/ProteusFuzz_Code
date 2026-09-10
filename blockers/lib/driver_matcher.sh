#!/usr/bin/env bash
# driver_matcher.sh - Driver matching and extraction module
# Responsible for building function-to-driver mapping, extracting API call chains, matching related driver programs

set -euo pipefail

# Load shared configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

# ========== Mapping Building Functions ==========

# Function: Build function name to matched_fuzz_drivers mapping
build_function_driver_mapping() {
    local info_json="$1"
    local mapping_file="$2"

    log_stdout "INFO" "Building function->driver mapping from INFO_JSON..."

    # Build a temporary mapping file, each line format: function_name|driver_path1,driver_path2,...
    jq -r '
        (
            if type == "array" then .[]
            elif type == "object" then
                if .functions then .functions[]
                else to_entries[] | {function:.key} + .value
                end
            end
        ) as $entry |
        $entry |
        (.function // .name // .func // "UNKNOWN_FUNCTION") as $fn |
        if .matched_fuzz_drivers then
            ($fn + "|" + (.matched_fuzz_drivers | if type == "array" then join(",") else tostring end))
        else empty end
    ' "$info_json" > "$mapping_file"

    log_stdout "INFO" "Mapping built with $(wc -l < "$mapping_file") entries"
}

# ========== API Call Chain Extraction Functions ==========

# Function: Extract chain head API function name from api_call_chains
extract_chain_head_api() {
    local api_chains="$1"

    if [[ -z "$api_chains" ]] || [[ "$api_chains" == "null" ]]; then
        echo ""
        return
    fi

    # Try to parse JSON format api_call_chains
    local head_fn=$(echo "$api_chains" | jq -r '
        if type == "string" then
            match("^[^( ]+") | .string | rtrimstr(" ")
        elif type == "array" then
            if .[0] then
                if (.[0] | type) == "string" then
                    .[0] as $first_chain |
                    if ($first_chain | test(" -> ")) then
                        ($first_chain | split(" -> ")[0]) as $first_component |
                        if ($first_component | test("\\(")) then
                            ($first_component | match("^[^( ]+") | .string | rtrimstr(" "))
                        else
                            $first_component | rtrimstr(" ")
                        end
                    else
                        if ($first_chain | test("\\(")) then
                            ($first_chain | match("^[^( ]+") | .string | rtrimstr(" "))
                        else
                            $first_chain
                        end
                    end
                elif (.[0] | type) == "array" then
                    if .[0] | length > 0 then
                        .[0][0].function // .[0][0].definition // empty
                    else empty end
                elif (.[0] | type) == "object" then
                    .[0].function // .[0].definition // empty
                else empty
                end
            else empty end
        elif type == "object" then
            if (keys | length) > 0 then
                .[keys[0]] as $first_chain_array
                | if ($first_chain_array | type) == "array" then
                    if (($first_chain_array | length) > 0) then
                        $first_chain_array[0] as $first_chain
                        | if ($first_chain | type) == "string" then
                            $first_chain | match("^[^( ]+") | .string | rtrimstr(" ")
                        else
                            $first_chain.function // $first_chain.definition
                        end
                    else empty end
                else empty end
            else empty end
        else empty end
    ' 2>/dev/null || echo "")

    echo "$head_fn"
}

# Function: Extract call chain list (preserve original structure), return up to top 3 raw JSON fragments
extract_api_chain_list() {
    local api_chains="$1"

    if [[ -z "$api_chains" ]] || [[ "$api_chains" == "null" ]]; then
        echo "[]"
        return
    fi

    echo "$api_chains" | jq -c '
        def gather($x):
            if $x == null then []
            elif ($x|type) == "string" then [$x]
            elif ($x|type) == "array" then reduce $x[] as $item ([]; . + gather($item))
            elif ($x|type) == "object" then
                if ($x|keys_unsorted | length) == 0 then []
                else reduce ($x[]?) as $item ([]; . + gather($item))
                end
            else []
            end;
        gather(.)
    ' 2>/dev/null || echo "[]"
}

# ========== Driver Program Extraction Functions ==========

# Function: Get driver programs related to a specific API
get_matched_drivers() {
    local entry="$1"
    local api_chains="$2"
    local mapping_file="$3"
    local include_dirs_ref="$4"  # Reference variable name for returning directory list

    log_stdout "INFO" "Extracting drivers for function with chains..."

    # Extract chain head API function name
    local head_fn=$(extract_chain_head_api "$api_chains")
    local drivers=""

    if [[ -n "$head_fn" ]]; then
        log_stdout "INFO" "Chain head API: $head_fn"

        # Find drivers from chain head API in mapping (use awk for exact match to avoid regex metacharacter issues)
        local mapped_drivers=$(awk -F'|' '$1 == "'"${head_fn}"'" {print $2; exit}' "$mapping_file" 2>/dev/null || echo "")

        if [[ -n "$mapped_drivers" ]]; then
            log_stdout "INFO" "Found drivers from chain head API: $head_fn"
            drivers="$mapped_drivers"
        else
            log_stdout "WARN" "No drivers mapped for chain head API: $head_fn"
            log_stdout "WARN" "Falling back to current entry's matched_fuzz_drivers"
        fi
    fi

    # If no drivers found for chain head, fall back to current entry
    if [[ -z "${drivers}" ]]; then
        if echo "$entry" | jq -e '.matched_fuzz_drivers' >/dev/null 2>&1; then
            log_stdout "INFO" "Using current entry's matched_fuzz_drivers"
            drivers=$(echo "$entry" | jq -r '.matched_fuzz_drivers | if type == "array" then join(",") else tostring end')
        else
            log_stdout "WARN" "No matched drivers found"
            eval "$include_dirs_ref=''"
            return
        fi
    fi

    # Process driver paths and randomly select ceil(N/2)
    IFS=',' read -ra driver_array <<< "$drivers"
    local selected_drivers=()
    local total_drivers=${#driver_array[@]}

    # Calculate number of drivers to select: ceil(N/2)
    local num_to_select=$(( (total_drivers + 1) / 2 ))

    # If number of drivers is less than or equal to needed, select all
    if [[ $total_drivers -le $num_to_select ]]; then
        for driver_path in "${driver_array[@]}"; do
            driver_path=$(echo "$driver_path" | xargs)  # Trim whitespace
            selected_drivers+=("$driver_path")
        done
    else
        # Random selection: generate random index array using shuf, then select first num_to_select
        local -a selected_indices=()
        mapfile -t selected_indices < <(seq 0 $((total_drivers - 1)) | shuf | head -n "$num_to_select")

        for idx in "${selected_indices[@]}"; do
            driver_path=$(echo "${driver_array[$idx]}" | xargs)
            selected_drivers+=("$driver_path")
        done
    fi

    if [[ ${#selected_drivers[@]} -eq 0 ]]; then
        log_stdout "WARN" "No matched drivers found"
        eval "$include_dirs_ref=''"
        return
    fi

    log_stdout "INFO" "Found ${#selected_drivers[@]} matched drivers"

    local driver_content=""
    local counter=0
    local -a include_dirs=()

    # Collect all driver directories (for --include-directories)
    for driver_path in "${selected_drivers[@]}"; do
        local driver_dir=$(dirname "$driver_path")
        local found=0
        for existing in "${include_dirs[@]}"; do
            if [[ "$existing" == "$driver_dir" ]]; then
                found=1
                break
            fi
        done
        if [[ $found -eq 0 ]]; then
            include_dirs+=("$driver_dir")
        fi
    done

    # Build driver content
    for driver_path in "${selected_drivers[@]}"; do
        counter=$((counter+1))
        if [[ -f "$driver_path" ]]; then
            log_stdout "INFO" "Reading driver: $driver_path"
            local driver_code=$(<"$driver_path")
            driver_content+="### Driver Example $counter: $driver_path\n\n\`\`\`c\n$driver_code\n\`\`\`\n\n"
        else
            log_stdout "WARN" "Driver file not found: $driver_path"
            driver_content+="### Driver Example $counter: $driver_path (file not found)\n\n"
        fi
    done

    # Return include directories (colon-separated)
    local include_dirs_str=$(IFS=':'; echo "${include_dirs[*]}")
    eval "$include_dirs_ref='$include_dirs_str'"

    # If no valid drivers found, return prompt message
    if [[ -z "$driver_content" ]]; then
        echo "The API is called by existing fuzz drivers, but none could be loaded for analysis."
    else
        echo -e "$driver_content"
    fi
}

# Export functions for use by other scripts
if [[ "${BASH_SOURCE[0]}" != "${0}" ]]; then
    export -f build_function_driver_mapping extract_chain_head_api
    export -f extract_api_chain_list get_matched_drivers
fi
