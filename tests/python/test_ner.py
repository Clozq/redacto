"""F10 T4: NER adapters turn stand-in spaCy and GLiNER output into spans (no model download)."""

from dataclasses import dataclass

import redacto
from redacto.integrations.ner import gliner_spans, spacy_spans

KEY = "FAKE-ner-key"
PSEUDO = {"DEFAULT": {"type": "pseudonym"}}
TEXT = "Zed Quill met Ada Quill in Springfield on Monday. Mail jane@example.com"


@dataclass
class Ent:
    label_: str
    start_char: int
    end_char: int


@dataclass
class Doc:
    ents: list[Ent]


def at(name: str, text: str = TEXT) -> tuple[int, int]:
    i = text.index(name)
    return i, i + len(name)


def test_spacy_like_doc_names_get_stable_pseudonyms() -> None:
    doc = Doc(
        [Ent("PERSON", *at("Zed Quill")), Ent("GPE", *at("Springfield")), Ent("CARDINAL", 0, 3)]
    )
    spans = spacy_spans(doc)
    assert [s[0] for s in spans] == ["PERSON", "LOCATION"]
    first = redacto.redact(TEXT, extra_spans=spans, operators=PSEUDO, key=KEY).text
    again = redacto.redact(TEXT, extra_spans=spans, operators=PSEUDO, key=KEY).text
    assert first == again and "Zed Quill" not in first and "Springfield" not in first
    assert "<EMAIL_ADDRESS_" in first
    other = "Later, Zed Quill called."
    later = redacto.redact(
        other,
        extra_spans=spacy_spans(Doc([Ent("PERSON", *at("Zed Quill", other))])),
        operators=PSEUDO,
        key=KEY,
    ).text
    token = first.split()[0]
    assert token in later
    assert spacy_spans(doc, labels={"GPE": "LOCATION"}) == [("LOCATION", *at("Springfield"), 0.85)]


def test_gliner_like_predictions_with_threshold_and_labels() -> None:
    preds = [
        {"start": at("Ada Quill")[0], "end": at("Ada Quill")[1], "label": "Person", "score": 0.93},
        {"start": 0, "end": 3, "label": "person", "score": 0.2},
        {"start": at("Monday")[0], "end": at("Monday")[1], "label": "weekday", "score": 0.99},
    ]
    spans = gliner_spans(preds, score_threshold=0.5)
    assert spans == [("PERSON", *at("Ada Quill"), 0.93)]
    out = redacto.redact(TEXT, extra_spans=spans).text
    assert "Ada Quill" not in out and "Zed Quill" in out
    assert gliner_spans(preds, labels={"Weekday": "DATE_TIME"}) == [
        ("DATE_TIME", *at("Monday"), 0.99)
    ]
