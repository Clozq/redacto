"""F05 T3: the Presidio README example runs with only the import line changed; gaps raise."""

import contextlib
import io
from typing import Any

import pytest
from redacto.compat.presidio import (
    AnalyzerEngine,
    AnonymizerEngine,
    OperatorConfig,
    RecognizerResult,
)

# Presidio's README example, verbatim apart from the import line and a fiction-range number
# (D-09: the README's own number is not in a reserved range).
README = """
from redacto.compat.presidio import AnalyzerEngine, AnonymizerEngine

text="My phone number is 212-555-0123"

# Set up the engine, loads the NLP module (spaCy model by default) and other PII recognizers
analyzer = AnalyzerEngine()

# Call analyzer to get results
results = analyzer.analyze(text=text,
                           entities=["PHONE_NUMBER"],
                           language='en')
print(results)

# Analyzer results are passed to the AnonymizerEngine for anonymization

anonymizer = AnonymizerEngine()

anonymized_text = anonymizer.anonymize(text=text,analyzer_results=results)

print(anonymized_text)
"""


def test_readme_example_runs_unchanged() -> None:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exec(compile(README, "<presidio-readme>", "exec"), {})  # noqa: S102 - fixed text
    assert out.getvalue() == (
        "[type: PHONE_NUMBER, start: 19, end: 31, score: 0.75]\n"
        "text: My phone number is <PHONE_NUMBER>\n"
        "items:\n"
        "[\n"
        "    {'start': 19, 'end': 33, 'entity_type': 'PHONE_NUMBER', "
        "'text': '<PHONE_NUMBER>', 'operator': 'replace'}\n"
        "]\n\n"
    )


def test_operator_configs_and_custom_lambdas() -> None:
    text = "mail jane@example.com"
    results = AnalyzerEngine().analyze(text=text, language="en")
    out = AnonymizerEngine().anonymize(
        text, results, {"EMAIL_ADDRESS": OperatorConfig("custom", {"lambda": lambda v: v[::-1]})}
    )
    assert out.text == "mail moc.elpmaxe@enaj"
    assert '"operator": "custom"' in out.to_json()
    assert OperatorConfig.from_json({"type": "mask", "chars_to_mask": 2}).params == {
        "chars_to_mask": 2
    }


def test_results_from_presidio_shapes_and_overlaps() -> None:
    text = "see https://admin:FAKEpass9@db.example.com/x"
    results = [
        RecognizerResult("URL_CREDENTIALS", 12, 27, 0.95),
        RecognizerResult("PERSON", 12, 17, 1.0),
    ]
    assert results[1].contained_in(results[0]) and results[0].intersects(results[1]) == 5
    assert AnonymizerEngine().anonymize(text, results).text == (
        "see https://<URL_CREDENTIALS>@db.example.com/x"
    )


@pytest.mark.parametrize(
    ("call", "gap"),
    [
        (lambda: AnalyzerEngine().analyze("x", "en", entities=["PERSON"]), "PERSON"),
        (lambda: AnalyzerEngine(nlp_engine=object()), "NLP engine"),
        (lambda: AnalyzerEngine().analyze("x", "en", context=["mail"]), "context"),
        (lambda: AnalyzerEngine().analyze("x", "en", ad_hoc_recognizers=[object()]), "ad-hoc"),
        (
            lambda: AnalyzerEngine().analyze("x", "en", allow_list=["a"], allow_list_match="regex"),
            "allow_list_match",
        ),
        (lambda: AnalyzerEngine().analyze("x", "en", return_decision_process=True), "decision"),
        (
            lambda: AnonymizerEngine().anonymize(
                "ab", [RecognizerResult("X", 0, 1, 1.0)], {"X": OperatorConfig("encrypt", {})}
            ),
            "encrypt",
        ),
        (
            lambda: AnonymizerEngine().anonymize(
                "ab",
                [RecognizerResult("X", 0, 1, 1.0)],
                {"X": OperatorConfig("hash", {"salt": b"s"})},
            ),
            "salt",
        ),
    ],
)
def test_gaps_raise_naming_what_is_missing(call: Any, gap: str) -> None:
    with pytest.raises(NotImplementedError, match=gap):
        call()


def test_bad_inputs_raise_value_errors() -> None:
    with pytest.raises(ValueError, match="language"):
        AnalyzerEngine().analyze("x", "xx")
    with pytest.raises(ValueError, match="analyzer_results"):
        AnonymizerEngine().anonymize("ab", [RecognizerResult("X", 1, 9, 1.0)])
    with pytest.raises(ValueError, match="unknown operator"):
        AnonymizerEngine().anonymize(
            "ab", [RecognizerResult("X", 0, 1, 1.0)], {"X": OperatorConfig("scramble")}
        )


def test_empty_entity_list_means_every_entity_and_operator_quirks() -> None:
    text = "mail jane@example.com and call 212-555-0123"
    found = AnalyzerEngine().analyze(text, "en", entities=[])
    assert [r.entity_type for r in found] == ["EMAIL_ADDRESS", "PHONE_NUMBER"]
    out = AnonymizerEngine().anonymize(
        text, found, {"DEFAULT": OperatorConfig("replace", {"new_value": ""})}
    )
    assert out.text == "mail <EMAIL_ADDRESS> and call <PHONE_NUMBER>"
    with pytest.raises(TypeError, match="OperatorConfig"):
        AnonymizerEngine().anonymize(text, found, {"DEFAULT": {"type": "redact"}})  # type: ignore[dict-item]
