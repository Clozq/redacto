"""F10 T6: the LlamaIndex postprocessor redacts copies of retrieved nodes (synthetic values)."""

import pytest

pytest.importorskip("llama_index.core")

from llama_index.core.schema import NodeWithScore, TextNode  # noqa: E402
from redacto.integrations.llamaindex import RedactingPostprocessor  # noqa: E402


def test_nodes_are_copied_with_redacted_text() -> None:
    nodes = [
        NodeWithScore(node=TextNode(text="mail jane@example.com", metadata={"page": 3}), score=0.9),
        NodeWithScore(node=TextNode(text="nothing here"), score=0.4),
    ]
    out = RedactingPostprocessor().postprocess_nodes(nodes)
    assert [n.node.get_content() for n in out] == ["mail <EMAIL_ADDRESS>", "nothing here"]
    assert [n.score for n in out] == [0.9, 0.4]
    assert out[0].node.metadata == {"page": 3} and out[0].node.node_id == nodes[0].node.node_id
    assert nodes[0].node.get_content() == "mail jane@example.com"
    keyed = RedactingPostprocessor(operators={"DEFAULT": {"type": "pseudonym"}}, key="FAKE-k")
    assert "<EMAIL_ADDRESS_" in keyed.postprocess_nodes(nodes)[0].node.get_content()
