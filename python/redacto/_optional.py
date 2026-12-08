"""Lazy imports for optional integrations, with an install hint when the extra is missing."""

import importlib
from types import ModuleType


def require(module: str, extra: str) -> ModuleType:
    """Import `module`, or raise ImportError telling the user which redacto extra installs it."""
    try:
        return importlib.import_module(module)
    except ModuleNotFoundError as exc:
        # Only a missing framework gets the install hint; a broken install raises as it is.
        missing = exc.name or ""
        if missing and (module == missing or module.startswith(missing + ".")):
            hint = f"pip install 'redacto[{extra}]'"
            message = f"this integration needs {module!r}; install it with: {hint}"
            raise ImportError(message) from exc
        raise
