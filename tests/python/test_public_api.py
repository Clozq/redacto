"""F05 T5: every public function is driven by at least one golden runner."""

import inspect

import redacto
from golden import PYTHON_GOLDEN, all_cases
from redacto.compat import presidio
from redacto.integrations import logging as redacto_logging

# Public callable → the golden `fn` whose runner calls it.
COVERED = {
    "redacto.analyze": "analyze",
    "redacto.redact": "redact",
    "redacto.char_offset": "char_offset",
    "redacto.config_schema": "analyze_config",
    "redacto.Session.restore": "session_restore",
    "redacto.Session.restore_stream": "session_restore",
    "redacto.Session.forget": "session_restore",
    "redacto.Session.export_vault": "session_restore",
    "redacto.Session.import_vault": "session_restore",
    "redacto.Redactor": "analyze_config",
    "redacto.Redactor.analyze": "analyze_config",
    "redacto.Redactor.redact": "redactor_redact",
    "redacto.Redactor.from_config": "redactor_redact",
    "redacto.Redactor.session": "redactor_redact",
    "redacto.Redactor.redact_stream": "redactor_redact",
    "redacto.Redactor.redact_file": "redactor_redact",
    "redacto.redact_stream": "redact",
    "redacto.redact_batch": "redact",
    "redacto.Redactor.redact_batch": "redactor_redact",
    "redacto.redact_file": "redact",
    "presidio.AnalyzerEngine.analyze": "presidio_analyze",
    "presidio.AnalyzerEngine.get_supported_entities": "presidio_analyze",
    "presidio.AnonymizerEngine.anonymize": "presidio_anonymize",
    "presidio.AnonymizerEngine.get_anonymizers": "presidio_anonymize",
    "presidio.OperatorConfig.from_json": "presidio_anonymize",
    "logging.RedactingFilter.filter": "logging_filter",
}

PLAIN_DATA = {
    "ENTITIES",
    "NoKeyWarning",
    "OperatorResult",
    "RecognizerResult",
    "RedactResult",
    "VaultError",
    "__version__",
    "EngineResult",
}


def _public() -> set[str]:
    names: set[str] = set()
    for prefix, module in (
        ("redacto", redacto),
        ("presidio", presidio),
        ("logging", redacto_logging),
    ):
        for name in module.__all__:
            if name in PLAIN_DATA:
                continue
            obj = getattr(module, name)
            if inspect.isclass(obj):
                methods = [m for m, _ in inspect.getmembers(obj, callable) if not m.startswith("_")]
                own = [m for m in methods if m in vars(obj)]
                names.update(f"{prefix}.{name}.{m}" for m in own)
                if not own:
                    names.add(f"{prefix}.{name}")
            else:
                names.add(f"{prefix}.{name}")
    return names


def test_every_public_function_has_a_golden_runner() -> None:
    public = _public()
    missing = public - set(COVERED)
    assert not missing, f"public functions with no golden runner: {sorted(missing)}"
    fns = {case["fn"] for _, case in all_cases() + all_cases(PYTHON_GOLDEN)}
    unused = {name: fn for name, fn in COVERED.items() if fn not in fns}
    assert not unused, f"mapped to golden fns that have no cases: {unused}"


def test_typed_sample_user_file_runs(root: object) -> None:
    import runpy
    from pathlib import Path

    sample = Path(str(root)) / "tests" / "typing" / "sample_usage.py"
    namespace = runpy.run_path(str(sample))
    assert "[x]" in namespace["main"]()
