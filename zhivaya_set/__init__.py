"""Digital Bunker: local encrypted storage and continuity demo prototype."""
__version__ = "0.2.0"
from .vault import Vault, VaultError, SnapshotInfo
from .replication import ReplicationManager, ReplicationError

__all__ = ["Vault", "VaultError", "SnapshotInfo", "ReplicationManager", "ReplicationError"]
