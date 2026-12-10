#!/usr/bin/env python3
"""Run the FRIDGE security checks: python3 run_checks.py [options] [test files], with the same options as pytest.

A thin wrapper around pytest. It adds this folder to the command line unless you name test files in it yourself, so
option values work in both forms (--results-json out.json and --results-json=out.json) from any directory.

Plain pytest scans its arguments before it has loaded conftest.py, where the FRIDGE options are defined. If no test
path is given and an option's separate value is an existing file outside this folder (--results-json /tmp/old.json,
--kubeconfig ~/.kube/config), pytest takes that file as the tests to run. It then never loads conftest.py and rejects
every FRIDGE option as unrecognised. Naming this folder (pytest . ...) avoids that, which is what this wrapper does.
"""

import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


def _names_tests_here(args: list[str]) -> bool:
    """True if an argument is a test file or folder in this suite (e.g. test_network.py or test_network.py::test_x)."""
    for arg in args:
        if arg.startswith("-"):
            continue
        path = Path(arg.split("::")[0]).resolve()
        if path.exists() and (path == HERE or HERE in path.parents) and (path.is_dir() or path.suffix == ".py"):
            return True
    return False


def main(argv: list[str]) -> int:
    args = list(argv) if _names_tests_here(argv) else [str(HERE), *argv]
    return int(pytest.main(args))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
