"""Safe Kopia/SeaweedFS integration primitives for Digital Bunker."""
from __future__ import annotations
import json, os, shutil, subprocess, urllib.error, urllib.request, re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence
from urllib.parse import urlparse

class StorageError(RuntimeError):
    """Operator-safe storage integration error."""

@dataclass(frozen=True)
class KopiaConfig:
    executable: str = "kopia"
    timeout_seconds: int = 1800
    def __post_init__(self):
        if not 1 <= self.timeout_seconds <= 86400:
            raise ValueError("timeout_seconds must be 1..86400")
        if not self.executable or Path(self.executable).name != self.executable:
            raise ValueError("executable must be a command name")

def _redact(value: str) -> str:
    for pattern in (
        r"(?i)(secret[-_ ]?access[-_ ]?key\s*[=:]\s*)[^\s,;]+",
        r"(?i)(access[-_ ]?key\s*[=:]\s*)[^\s,;]+",
        r"(?i)(password\s*[=:]\s*)[^\s,;]+",
        r"(?i)(token\s*[=:]\s*)[^\s,;]+",
    ):
        value = re.sub(pattern, r"\1[REDACTED]", value)
    return value

class KopiaBackend:
    """Kopia CLI adapter. No shell, deletion, retention mutation or restore."""
    def __init__(self, config=None, runner=subprocess.run, environ=None):
        self.config = config or KopiaConfig()
        self.runner = runner
        self.environ = dict(os.environ if environ is None else environ)

    def _run(self, args: Sequence[str], timeout=None) -> str:
        binary = shutil.which(self.config.executable)
        if binary is None:
            raise StorageError(f"{self.config.executable} is not installed or not on PATH")
        command = (binary, *args)
        try:
            result = self.runner(command, check=False, capture_output=True, text=True,
                                 timeout=timeout or self.config.timeout_seconds, env=self.environ)
        except subprocess.TimeoutExpired as exc:
            raise StorageError("Kopia command timed out") from exc
        except OSError as exc:
            raise StorageError(f"Unable to execute Kopia: {exc}") from exc
        stdout, stderr = _redact(result.stdout or ""), _redact(result.stderr or "")
        if result.returncode:
            detail = stderr.strip() or stdout.strip() or "no diagnostic output"
            raise StorageError(f"Kopia command failed ({result.returncode}): {detail[:1200]}")
        return stdout.strip()

    def version(self): return self._run(("--version",), timeout=15)
    def repository_status(self): return self._run(("repository", "status"))
    def snapshot_list(self): return self._run(("snapshot", "list", "--all"))

    def create_snapshot(self, source, description=""):
        path = Path(source).expanduser().resolve(strict=True)
        if not path.is_dir(): raise StorageError("Snapshot source must be an existing directory")
        if len(description) > 200 or any(ord(c) < 32 for c in description):
            raise StorageError("Description must be at most 200 printable characters")
        args = ["snapshot", "create", str(path)]
        if description: args.extend(("--description", description))
        return self._run(args)

    def verify(self, percent=1):
        if isinstance(percent, bool) or not isinstance(percent, int) or not 1 <= percent <= 100:
            raise ValueError("percent must be an integer from 1 to 100")
        return self._run(("snapshot", "verify", f"--verify-files-percent={percent}"))

@dataclass(frozen=True)
class EndpointProbe:
    name: str
    url: str
    reachable: bool
    status_code: int | None
    detail: str

def probe_http_endpoint(name, url, timeout=4.0):
    """Read-only HTTPS probe with normal certificate verification."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Endpoint must be HTTPS and contain no embedded credentials")
    if not 0 < timeout <= 30: raise ValueError("timeout must be >0 and <=30 seconds")
    request = urllib.request.Request(url, headers={"User-Agent": "DigitalBunker-Health/0.1"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return EndpointProbe(name, url, 200 <= response.status < 300, response.status, "HTTP response")
    except urllib.error.HTTPError as exc:
        ok = exc.code in (401, 403, 405)
        return EndpointProbe(name, url, ok, exc.code, "Auth/method response" if ok else "HTTP error")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return EndpointProbe(name, url, False, None, type(exc).__name__)

def seaweedfs_probes(master_url="", s3_url=""):
    if not master_url and not s3_url: raise ValueError("Configure at least one SeaweedFS endpoint")
    result = []
    if master_url:
        result.append(probe_http_endpoint("seaweedfs-master", master_url.rstrip("/") + "/cluster/status"))
    if s3_url:
        result.append(probe_http_endpoint("seaweedfs-s3", s3_url.rstrip("/") + "/"))
    return result

def status_report(kopia, master_url="", s3_url=""):
    installed = shutil.which(kopia.config.executable) is not None
    report = {"kopia": {"installed": installed}}
    if installed:
        try:
            report["kopia"].update(version=kopia.version(), repository=kopia.repository_status(),
                                   snapshots=kopia.snapshot_list())
        except StorageError as exc: report["kopia"]["error"] = str(exc)
    report["seaweedfs"] = ([p.__dict__ for p in seaweedfs_probes(master_url, s3_url)]
                           if master_url or s3_url else {"configured": False})
    return report

def render_report(report):
    return json.dumps(report, ensure_ascii=False, indent=2)
