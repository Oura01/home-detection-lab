"""Fail if any Sigma rule cannot be loaded."""
import pathlib
import sys

from sigma.collection import SigmaCollection

files = sorted(pathlib.Path("sigma").glob("*.yml"))
if not files:
    sys.exit("No Sigma rules found")

for path in files:
    rules = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
    rules.resolve_rule_references()
    print(f"OK  {path}  ({len(rules.rules)} document(s))")
