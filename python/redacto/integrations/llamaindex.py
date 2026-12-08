"""LlamaIndex integration (F10). Needs `pip install 'redacto[llamaindex]'`."""

from redacto._optional import require

llama_index_core = require("llama_index.core", "llamaindex")
