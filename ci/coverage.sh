#!/bin/sh
# Run the tests under coverage, and fail under 100%.
#
# The tests run the scanner twice over: some call its functions in-process,
# others run `python3 gitsafescan.py <repo>` as a child process and read the
# exit code and the two streams. A plain `coverage run` sees only the parent,
# so a sitecustomize on PYTHONPATH starts coverage in every child process and
# `coverage combine` merges the pieces. Only gitsafescan.py is measured: the
# test file is not the program under test.
#
#     sh ci/coverage.sh
#
# 100 is the whole rule: statements, branches and lines, with nothing
# excluded. A line no test reaches is rewritten so a test reaches it, mocked,
# or deleted when it is dead code - never named as an exception.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export COVERAGE_FILE="$work/.coverage"

# Child processes start coverage themselves through this.
cat > "$work/sitecustomize.py" <<'PY'
import coverage

coverage.process_startup()
PY

cat > "$work/coverage.rc" <<'RC'
[run]
branch = True
source = .
parallel = True
relative_files = True

[report]
include = gitsafescan.py
fail_under = 100
show_missing = True
RC

COVERAGE_PROCESS_START="$work/coverage.rc" PYTHONPATH="$work:$root" \
    python3 -m coverage run --rcfile="$work/coverage.rc" -m unittest test_gitsafescan.py
python3 -m coverage combine --rcfile="$work/coverage.rc" --quiet
python3 -m coverage report --rcfile="$work/coverage.rc"
