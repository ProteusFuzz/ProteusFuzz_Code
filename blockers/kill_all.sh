#!/usr/bin/env bash
# Emergency cleanup script: kill all remaining LLM and worker processes

echo "🧹 Emergency cleanup of all remaining processes..."
echo ""

# 1. Kill all LLM processes
echo "1️⃣  Cleaning up LLM processes..."
pkill -KILL -f "claude" 2>/dev/null && echo "  ✓ Killed claude process" || echo "  - No claude process
pkill -KILL -f "qwen" 2>/dev/null && echo "  ✓ Killed qwen process" || echo "  - No qwen process"
pkill -KILL -f "codex" 2>/dev/null && echo "  ✓ Killed codex process" || echo "  - No codex process"

# 2. Kill all worker processes
echo ""
echo "2️⃣  Cleaning up worker processes..."
pkill -KILL -f "task_worker.sh" 2>/dev/null && echo "  ✓ Killed worker process" || echo "  - No worker process"

# 3. Kill parallel/xargs processes
echo ""
echo "3️⃣  Cleaning up parallel/xargs processes..."
pkill -KILL -f "parallel.*task_wrapper.sh" 2>/dev/null && echo "  ✓ Killed parallel process" || echo "  - No parallel process"
pkill -KILL -f "xargs.*task_wrapper.sh" 2>/dev/null && echo "  ✓ Killed xargs process" || echo "  - No xargs process"

# 4. Kill main script processes
echo ""
echo "4️⃣  Cleaning up main script processes..."
pkill -KILL -f "analyze_libmagic_uncovered_parallel.sh" 2>/dev/null && echo "  ✓ Killed main script process" || echo "  - No main script process"

echo ""
echo "✅ Cleanup completed!"
echo ""
echo "Verifying remaining processes:"
sleep 1

REMAINING=$(pgrep -f "claude|qwen|codex|task_worker|parallel.*process|xargs.*process" 2>/dev/null | wc -l)
if [[ $REMAINING -eq 0 ]]; then
    echo "✅ All processes cleaned up"
else
    echo "⚠️  $REMAINING processes remaining, manual check required:"
    ps aux | grep -E "claude|qwen|codex|task_worker|parallel|xargs" | grep -v grep | grep -v kill_all
fi
