"""Digital Bunker: local encrypted storage and continuity prototype."""
__version__ = "0.4.0"
from .vault import Vault, VaultError, SnapshotInfo
from .replication import ReplicationManager, ReplicationError
from .storage import KopiaBackend, KopiaConfig, StorageError, seaweedfs_probes
from .control import ControlPlaneError, validate_config, load_config, append_audit, verify_audit
from .scheduler import SchedulerError, run_due_jobs
__all__ = ["Vault", "VaultError", "SnapshotInfo", "ReplicationManager",
           "ReplicationError", "KopiaBackend", "KopiaConfig", "StorageError",
           "seaweedfs_probes", "ControlPlaneError", "validate_config",
           "load_config", "append_audit", "verify_audit", "SchedulerError", "run_due_jobs"]
