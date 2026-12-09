# LangChain

```sh
pip install 'redacto[langchain]'
```

## Documents

```python
from langchain_core.documents import Document

from redacto.integrations.langchain import RedactingTransformer

docs = [Document(page_content="Ticket from jane@example.com", metadata={"source": "crm"})]
clean = RedactingTransformer().transform_documents(docs)
assert clean[0].page_content == "Ticket from <EMAIL_ADDRESS>"
assert clean[0].metadata == {"source": "crm"}  # copied, not shared
```

## Chains: the model sees pseudonyms, the user sees their own words

```python
import os

from langchain_core.output_parsers import StrOutputParser
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.runnables import RunnableLambda

from redacto.integrations.langchain import reversible

pair = reversible(key=os.environ["REDACTO_KEY"])  # pseudonyms, one session for the conversation
prompt = ChatPromptTemplate.from_messages([("user", "{question}")])
seen = []


def model(prompt_value):  # stands in for a chat model
    text = prompt_value.to_messages()[-1].content
    seen.append(text)
    return f"I will reply to {text.split()[-1]}"


chain = prompt | pair.redact | RunnableLambda(model) | StrOutputParser() | pair.restore
answer = chain.invoke({"question": "Draft a reply to jane@example.com"})
assert "jane@example.com" not in seen[0]
assert answer == "I will reply to jane@example.com"
```

`redact` takes text, messages, lists of messages or prompt values and returns the same shape;
in messages it covers the content and tool-call arguments. `restore` does the reverse, also on
streamed text (tokens split across chunks are restored). Messages are restored whole, so put a
string output parser before it when streaming. To redact one template variable only:
`{"question": pair.redact} | prompt | llm`.
