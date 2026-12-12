"""Error types for Baysoz Probelattice.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations


class ProbelatticeError(Exception):
    """Base class for all Probelattice errors."""


class ManifestError(ProbelatticeError):
    """Raised when a manifest cannot be read or parsed."""

    def __init__(self, source: str, message: str) -> None:
        self.source = source
        self.message = message
        super().__init__(f"{source}: {message}")


class UsageError(ProbelatticeError):
    """Raised for invalid command line usage."""
