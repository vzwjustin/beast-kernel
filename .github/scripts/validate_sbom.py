"""Validate a CycloneDX 1.5 JSON file against the strict schema.

Usage: validate_sbom.py FILE...
Exits 1 on the first invalid file. Needs cyclonedx-python-lib[json-validation].
"""
import sys

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

failed = False
for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as handle:
        error = JsonStrictValidator(SchemaVersion.V1_5).validate_str(handle.read())
    # The library's message ends with the whole schema; the first line is the cause.
    cause = "" if error is None else str(error).splitlines()[0]
    print(f"{path}: {'valid' if error is None else f'INVALID: {cause}'}")
    failed = failed or error is not None
sys.exit(1 if failed else 0)
