"""
SentinelWatch Backend - FastAPI application package.

The canonical application factory and command-line entry points live in
``sentinelwatch_backend.main`` and ``sentinelwatch_backend.cli``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import FastAPI

if TYPE_CHECKING:
    from .config import BackendConfig


def create_app(config: BackendConfig | None = None) -> FastAPI:
    """Return the production application factory used by the CLI and tests.

    Keep the package-level import compatible while delegating routing,
    middleware, and lifecycle configuration to the canonical implementation.
    """
    from .main import create_app as create_main_app

    return create_main_app(config)


__all__ = ["create_app"]
