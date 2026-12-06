"""Test CLI scripts using the same sibling imports as their normal entry points."""

from pathlib import Path
import sys

scripts_directory = str(Path(__file__).resolve().parents[2] / 'scripts')
if scripts_directory not in sys.path:
    sys.path.insert(0, scripts_directory)
