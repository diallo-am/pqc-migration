import sys
from cyclonedx.schema import OutputFormat, SchemaVersion
from cyclonedx.validation import make_schemabased_validator

v = make_schemabased_validator(OutputFormat.JSON, SchemaVersion.V1_6)
err = v.validate_str(open(sys.argv[1], encoding="utf-8").read())
print("VALIDE" if err is None else f"INVALIDE : {err}")
