"""Check registry. Importing this package registers every domain's checks."""
from . import admin, ai, backup, dbaccess, encryption, guardrails, network, observability  # noqa: F401
from .base import DOMAINS, REGISTRY, Finding, run_all  # noqa: F401
