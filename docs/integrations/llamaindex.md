# LlamaIndex

```sh
pip install 'redacto[llamaindex]'
```

`RedactingPostprocessor` redacts retrieved nodes before they reach the model. Use it as
`index.as_query_engine(node_postprocessors=[RedactingPostprocessor()])`, or on nodes directly:

```python
from llama_index.core.schema import NodeWithScore, TextNode

from redacto.integrations.llamaindex import RedactingPostprocessor

nodes = [
    NodeWithScore(node=TextNode(text="Contact jane@example.com", metadata={"page": 3}), score=0.9)
]
out = RedactingPostprocessor().postprocess_nodes(nodes)
assert out[0].node.get_content() == "Contact <EMAIL_ADDRESS>"
assert out[0].score == 0.9 and out[0].node.metadata == {"page": 3}
assert nodes[0].node.get_content() == "Contact jane@example.com"  # the index's nodes untouched
```

Nodes are copied with their text redacted; scores and metadata are kept. Options as for
`redact` (`operators`, `key`, `entities`, `redactor=`).
