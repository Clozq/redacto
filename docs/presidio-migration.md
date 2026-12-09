# Moving from Presidio

`redacto.compat.presidio` mirrors Presidio's `AnalyzerEngine.analyze` and
`AnonymizerEngine.anonymize`, so a script that uses them changes one line. This is Presidio's
README example (with a fiction-range phone number), before and after:

```diff
-from presidio_analyzer import AnalyzerEngine
-from presidio_anonymizer import AnonymizerEngine
+from redacto.compat.presidio import AnalyzerEngine, AnonymizerEngine
 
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
```

The converted script, which runs as is:

```python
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
```

It prints what Presidio prints:

```text
[type: PHONE_NUMBER, start: 19, end: 31, score: 0.75]
text: My phone number is <PHONE_NUMBER>
items:
[
    {'start': 19, 'end': 33, 'entity_type': 'PHONE_NUMBER', 'text': '<PHONE_NUMBER>', 'operator': 'replace'}
]
```

## What maps

| Presidio | redacto |
|---|---|
| `AnalyzerEngine().analyze(text, language, entities, score_threshold, allow_list)` | same call; `language` does not change results (the detectors are patterns) |
| `RecognizerResult` (`entity_type`, `start`, `end`, `score`, `to_dict`, `intersects`...) | same |
| `AnonymizerEngine().anonymize(text, analyzer_results, operators)` | same, returning `text` and `items` |
| operators `replace`, `redact`, `mask`, `hash` (SHA-256/512, unkeyed as in Presidio), `keep`, `custom` | same `OperatorConfig` |
| EMAIL_ADDRESS, PHONE_NUMBER, CREDIT_CARD, US_SSN, IBAN_CODE, IP_ADDRESS | built in ([what is detected](detection.md)) |

## What does not, and what to do instead

Naming an entity redacto cannot detect in `entities=` raises `NotImplementedError` naming the gap.
Without `entities=`, Presidio's usual call, `analyze` returns only what redacto detects: names and
places are not found and nothing says so. Before relying on a migrated script, feed names in as
spans or dictionaries (first row below).

```python
try:
    analyzer.analyze(text="Ada Quill called", entities=["PERSON"], language="en")
except NotImplementedError as gap:
    assert "PERSON" in str(gap)
else:
    raise AssertionError("PERSON must be refused, not silently missed")
assert analyzer.analyze(text="Ada Quill called", language="en") == []
```

The other rows raise `NotImplementedError` when used.

| Presidio | Instead |
|---|---|
| NER entities (PERSON, LOCATION, NRP, DATE_TIME...) | your own model's spans via `redacto.redact(text, extra_spans=...)` or `redacto.integrations.ner`; names you know as a dictionary |
| recognizer registries, ad-hoc and custom recognizers | regex rules and dictionaries in a [config](../README.md#custom-rules-dictionaries-and-allow-lists) |
| context words, decision process, NLP engines | none: scores are fixed per detector |
| regex allow-lists | an exact `allow` list in the config |
| `encrypt` / `decrypt` operators | pseudonyms with a session and its vault (`session.restore`, `export_vault`) |
| hash salts | redacto's own `hash` and `pseudonym` operators, which are keyed; the compat `hash` is unkeyed SHA-256, which can be brute-forced for short values such as SSNs and phone numbers |

## Differences to know

- Overlaps are resolved coverage-first: a span inside another is dropped and partial overlaps are
  trimmed, so nothing detected stays visible. Presidio merges same-type overlaps.
- `items` come in text order.
- redacto adds what Presidio lacks: API keys, JWTs, private keys and URL credentials; stable
  pseudonyms (`{"type": "pseudonym"}`) with restore; streaming and batch redaction.
