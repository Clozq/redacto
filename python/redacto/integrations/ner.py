"""Adapters from NER models you already run to redacto's caller spans (D-10: no bundled model).

    import spacy
    from redacto.integrations.ner import spacy_spans

    nlp = spacy.load("en_core_web_sm")
    doc = nlp(text)
    result = redacto.redact(text, extra_spans=spacy_spans(doc), operators=...)

    from redacto.integrations.ner import gliner_spans
    preds = model.predict_entities(text, ["person", "location"])
    result = redacto.redact(text, extra_spans=gliner_spans(preds))

Neither spaCy nor GLiNER is imported here: any object with the same shape works. Offsets are
character offsets, as both libraries report them. Labels missing from the map are dropped.
"""

from collections.abc import Iterable, Mapping
from typing import Any

#: spaCy (OntoNotes, CoNLL) labels → redacto entity types.
SPACY_LABELS: Mapping[str, str] = {
    "PERSON": "PERSON",
    "PER": "PERSON",
    "GPE": "LOCATION",
    "LOC": "LOCATION",
    "FAC": "LOCATION",
    "ORG": "ORGANIZATION",
    "NORP": "NRP",
    "DATE": "DATE_TIME",
    "TIME": "DATE_TIME",
}

#: GLiNER labels (compared lowercased) → redacto entity types.
GLINER_LABELS: Mapping[str, str] = {
    "person": "PERSON",
    "name": "PERSON",
    "location": "LOCATION",
    "address": "LOCATION",
    "city": "LOCATION",
    "country": "LOCATION",
    "organization": "ORGANIZATION",
    "company": "ORGANIZATION",
    "nationality": "NRP",
    "religion": "NRP",
    "date": "DATE_TIME",
    "time": "DATE_TIME",
}

Span = tuple[str, int, int, float]


def spacy_spans(
    doc: Any, *, labels: Mapping[str, str] | None = None, score: float = 0.85
) -> list[Span]:
    """Spans for a spaCy `Doc` (or anything with `.ents` holding `label_`, `start_char`,
    `end_char`), each with `score`."""
    table = SPACY_LABELS if labels is None else labels
    spans = []
    for ent in doc.ents:
        entity = table.get(ent.label_)
        if entity is not None:
            spans.append((entity, int(ent.start_char), int(ent.end_char), float(score)))
    return spans


def gliner_spans(
    predictions: Iterable[Mapping[str, Any]],
    *,
    labels: Mapping[str, str] | None = None,
    score_threshold: float = 0.0,
) -> list[Span]:
    """Spans for GLiNER's `predict_entities` output (mappings with start, end, label and score);
    predictions under `score_threshold` are dropped."""
    table = GLINER_LABELS if labels is None else {k.lower(): v for k, v in labels.items()}
    spans = []
    for p in predictions:
        entity = table.get(str(p["label"]).lower())
        score = float(p.get("score", 1.0))
        if entity is not None and score >= score_threshold:
            spans.append((entity, int(p["start"]), int(p["end"]), score))
    return spans
