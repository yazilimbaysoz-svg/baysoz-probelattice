"""Baysoz Probelattice - Kubernetes probe lifecycle safety oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from .model import Finding, Inventory, Severity
from .rules import RULES, evaluate

__all__ = ["RULES", "Finding", "Inventory", "Severity", "evaluate", "__version__"]

__version__ = "1.0.0"
ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"
HOMEPAGE = "https://github.com/yazilimbaysoz-svg/baysoz-probelattice"
