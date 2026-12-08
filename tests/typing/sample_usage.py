"""A user's file touching every public API: `make check` runs mypy strict on it; pytest runs it."""

import logging

import redacto
from redacto import (
    ENTITIES,
    NoKeyWarning,
    OperatorResult,
    RecognizerResult,
    Redactor,
    RedactResult,
    Session,
    __version__,
    analyze,
    char_offset,
    config_schema,
    redact,
)
from redacto.compat.presidio import (
    AnalyzerEngine,
    AnonymizerEngine,
    EngineResult,
    OperatorConfig,
)
from redacto.compat.presidio import RecognizerResult as PresidioResult
from redacto.integrations.logging import RedactingFilter


def main() -> str:
    text = "Ada Lovelace <jane@example.com> CUST-123456"
    version: str = __version__
    entities: tuple[str, ...] = ENTITIES
    found: list[RecognizerResult] = analyze(text, entities=["EMAIL_ADDRESS"], score_threshold=0.5)
    offset: int = char_offset(text, 5)
    schema: dict[str, object] = config_schema()

    session = Session("FAKE-sample-key", hash_length=10)
    plain: RedactResult = redact(
        text, operators={"DEFAULT": {"type": "pseudonym"}}, session=session
    )
    items: list[OperatorResult] = plain.items

    redactor = Redactor.from_config(
        {
            "rules": [{"name": "c", "entity": "CUSTOMER_ID", "pattern": r"CUST-\d{6}"}],
            "dictionaries": [{"name": "s", "entity": "PERSON", "terms": ["Ada Lovelace"]}],
        },
        key="FAKE-sample-key",
    )
    spans = [("PERSON", 0, 3, 0.9)]
    custom: RedactResult = redactor.redact(text, extra_spans=spans, session=redactor.session())
    more: list[RecognizerResult] = redactor.analyze(text, extra_spans=spans)
    known: tuple[str, ...] = redactor.entities + redactor.detected_entities

    analyzer = AnalyzerEngine()
    results: list[PresidioResult] = analyzer.analyze(text=text, language="en")
    anonymized: EngineResult = AnonymizerEngine().anonymize(
        text, results, {"DEFAULT": OperatorConfig("replace", {"new_value": "[x]"})}
    )

    handler = logging.NullHandler()
    handler.addFilter(RedactingFilter(fields=["user"]))
    warning: type[Warning] = NoKeyWarning
    summary = [version, str(len(entities)), str(len(found)), str(offset), str(len(schema))]
    summary += [str(len(items)), custom.text, str(len(more)), str(len(known))]
    summary += [anonymized.text, warning.__name__, redacto.__name__]
    return " ".join(summary)


if __name__ == "__main__":
    print(main())
