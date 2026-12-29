"""Compatibility launcher for the canonical :mod:`vulnforge.dashboard` app.

Use ``vulnforge dashboard`` or ``uvicorn vulnforge.dashboard:app`` for new
installations. This module contains no independent routes or data layer.
"""
from vulnforge.dashboard import app, main

__all__ = ["app", "main"]  # compatibility re-exports for `uvicorn server:app`

if __name__ == "__main__":
    main()
