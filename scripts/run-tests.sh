#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=env.sh
source "$SCRIPT_DIR/env.sh"
# Build first if needed, then run all registered tests.
if [ ! -f "$PROJECT_DIR/build/CMakeCache.txt" ]; then
    cmake -S "$PROJECT_DIR" -B "$PROJECT_DIR/build" -DCMAKE_BUILD_TYPE="${BUILD_TYPE:-Release}"
fi
cmake --build "$PROJECT_DIR/build" -j"$(nproc 2>/dev/null || echo 2)"
ctest --test-dir "$PROJECT_DIR/build" --output-on-failure "$@"
