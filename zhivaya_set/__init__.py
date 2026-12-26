"""Zhivaya Set: encrypted, versioned company folder prototype."""
__version__ = "0.1.0"
from .vault import Vault, VaultError, SnapshotInfo
__all__ = ["Vault", "VaultError", "SnapshotInfo"]
