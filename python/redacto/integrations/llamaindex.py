"""LlamaIndex integration. Needs `pip install 'redacto[llamaindex]'`.

    from redacto.integrations.llamaindex import RedactingPostprocessor

    engine = index.as_query_engine(node_postprocessors=[RedactingPostprocessor()])

Retrieved nodes are copied with their text redacted before they reach the model; scores and
metadata are kept and the index's own nodes are never changed.
"""

from typing import Any

from redacto._optional import require
from redacto._redactor import Redactor

llama_index_core = require("llama_index.core", "llamaindex")

from llama_index.core.bridge.pydantic import PrivateAttr  # noqa: E402
from llama_index.core.postprocessor.types import BaseNodePostprocessor  # noqa: E402
from llama_index.core.schema import MetadataMode, NodeWithScore, QueryBundle  # noqa: E402


class RedactingPostprocessor(BaseNodePostprocessor):
    """Redacts the text of retrieved nodes. `options` are `Redactor.redact_batch`'s."""

    _redactor: Redactor = PrivateAttr()
    _options: dict[str, Any] = PrivateAttr()

    def __init__(self, redactor: Redactor | None = None, **options: Any) -> None:
        super().__init__()
        self._redactor = redactor if redactor is not None else Redactor()
        self._options = options

    @classmethod
    def class_name(cls) -> str:
        return "RedactingPostprocessor"

    def _postprocess_nodes(
        self, nodes: list[NodeWithScore], query_bundle: QueryBundle | None = None
    ) -> list[NodeWithScore]:
        texts = [n.node.get_content(metadata_mode=MetadataMode.NONE) for n in nodes]
        results = self._redactor.redact_batch(texts, **self._options)
        out = []
        for scored, result in zip(nodes, results, strict=True):
            node = scored.node.model_copy(deep=True)
            node.set_content(result.text)
            out.append(NodeWithScore(node=node, score=scored.score))
        return out
