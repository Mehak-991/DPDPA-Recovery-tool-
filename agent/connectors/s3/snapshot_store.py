"""Durable, local, metadata-only snapshot store for incremental S3 scanning.

Lets incremental scanning continue after an agent restart, without a Core database
migration and without object keys leaving the client environment.

What is stored (one JSON file per bucket + prefix):

* per object: ETag and last-modified (UTC ISO-8601), the incremental-scan metadata;
* objects are identified by **HMAC-SHA256(secret, bucket + NUL + key)**, never by key.
  Keys can contain personal data (``customers/9876543210/…``), and a plain hash of a
  10-digit number is trivially brute-forced, so a random 32-byte per-store secret
  (``.snapshot-key``, created once) keys the digest;
* the file name is a digest of bucket + prefix, so neither appears on disk.

No object content, no keys, no bucket or prefix names and no credentials are written.

Security and robustness:

* **Location.** The default is a per-user directory (``%LOCALAPPDATA%\\dpdpa-agent\\
  s3-snapshots`` on Windows, ``$XDG_STATE_HOME`` or ``~/.local/state/dpdpa-agent/
  s3-snapshots`` elsewhere). ``DPDPA_AGENT_STATE_DIR`` overrides it.
* **Permissions.** On POSIX the directory is created ``0700`` and files ``0600``. On
  Windows, POSIX modes do not apply; protection comes from the per-user profile
  directory's ACLs.
* **Atomic writes.** Each write goes to a temporary file in the same directory, is
  fsynced, then replaces the old file with ``os.replace``. A crash leaves either the old
  or the new snapshot, never a torn one.
* **Fail-safe loading.** A missing, corrupt, wrong-version or wrong-scope snapshot loads
  as "no snapshot", so every object is rescanned (never wrongly skipped). The same
  happens if the secret is lost.

Save a snapshot only after a scan succeeded, and include only objects that were scanned
successfully or skipped as unchanged, so failed objects are retried next time.
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
import tempfile
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from agent.connectors.s3.change_detection import (
    ObjectVersion,
    ScanPlan,
    plan_incremental_scan,
    snapshot_from_dict,
    snapshot_to_dict,
)
from agent.connectors.s3.errors import S3ConnectorError
from agent.connectors.s3.models import S3ObjectAsset

logger = logging.getLogger(__name__)

FORMAT: Final = "dpdpa-s3-snapshot"
FORMAT_VERSION: Final = 1
HMAC_KEY_FILE: Final = ".snapshot-key"
STATE_DIR_ENV: Final = "DPDPA_AGENT_STATE_DIR"
_SECRET_BYTES: Final = 32


class SnapshotStoreError(S3ConnectorError):
    """The snapshot store could not be written (permissions, disk). No paths or keys."""

    code = "snapshot_store_error"


def default_snapshot_dir(environ: Mapping[str, str] | None = None) -> Path:
    """Per-user state directory for S3 snapshots (see the module docstring)."""
    env = os.environ if environ is None else environ
    if env.get(STATE_DIR_ENV):
        return Path(env[STATE_DIR_ENV]) / "s3-snapshots"
    if os.name == "nt" and env.get("LOCALAPPDATA"):
        return Path(env["LOCALAPPDATA"]) / "dpdpa-agent" / "s3-snapshots"
    base = (
        Path(env["XDG_STATE_HOME"])
        if env.get("XDG_STATE_HOME")
        else Path.home() / ".local" / "state"
    )
    return base / "dpdpa-agent" / "s3-snapshots"


class LocalSnapshotStore:
    """Read and write incremental-scan snapshots in a local directory."""

    def __init__(self, directory: Path | None = None) -> None:
        self.directory = Path(directory) if directory is not None else default_snapshot_dir()

    def __repr__(self) -> str:
        return "LocalSnapshotStore()"

    # ------------------------------------------------------------------ secret / digests

    def _ensure_directory(self) -> None:
        try:
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            if os.name == "posix":
                os.chmod(self.directory, 0o700)
        except OSError:
            raise SnapshotStoreError("Snapshot directory could not be created") from None

    def _secret(self, *, create: bool) -> bytes | None:
        path = self.directory / HMAC_KEY_FILE
        try:
            raw = path.read_text(encoding="ascii").strip()
            secret = bytes.fromhex(raw)
            if len(secret) == _SECRET_BYTES:
                return secret
            logger.warning("Snapshot secret is malformed; snapshots will be rebuilt")
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            logger.warning("Snapshot secret is unreadable; snapshots will be rebuilt")
        if not create:
            return None
        secret = secrets.token_bytes(_SECRET_BYTES)
        try:
            if path.exists():
                path.unlink()
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(secret.hex())
        except FileExistsError:  # another process created it first
            return self._secret(create=False)
        except OSError:
            raise SnapshotStoreError("Snapshot secret could not be written") from None
        return secret

    @staticmethod
    def _mac(secret: bytes, *parts: str) -> str:
        return hmac.new(secret, "\0".join(parts).encode("utf-8"), hashlib.sha256).hexdigest()

    def _file_for(self, secret: bytes, bucket: str, prefix: str) -> tuple[Path, str]:
        scope = self._mac(secret, "scope", bucket, prefix)
        return self.directory / f"s3-{scope[:32]}.json", scope

    # ------------------------------------------------------------------ load / save

    def load(self, bucket: str, prefix: str = "") -> dict[str, ObjectVersion] | None:
        """Stored versions keyed by object digest, or ``None`` if there is no usable
        snapshot (missing, corrupt, other format version, other scope, lost secret)."""
        secret = self._secret(create=False)
        if secret is None:
            return None
        path, scope = self._file_for(secret, bucket, prefix)
        try:
            data: Any = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            logger.warning("S3 snapshot %s is unreadable; all objects will be rescanned", path.name)
            return None
        if (
            not isinstance(data, dict)
            or data.get("format") != FORMAT
            or data.get("format_version") != FORMAT_VERSION
            or data.get("scope") != scope
            or not isinstance(data.get("objects"), dict)
        ):
            logger.warning("S3 snapshot %s is invalid; all objects will be rescanned", path.name)
            return None
        return snapshot_from_dict(data["objects"])

    def save(self, bucket: str, prefix: str, assets: Iterable[S3ObjectAsset]) -> int:
        """Atomically replace the snapshot for ``bucket`` + ``prefix``. Returns the number
        of objects recorded."""
        self._ensure_directory()
        secret = self._secret(create=True)
        if secret is None:  # pragma: no cover - create=True always returns a secret
            raise SnapshotStoreError("Snapshot secret unavailable")
        path, scope = self._file_for(secret, bucket, prefix)
        versions = {
            self._mac(secret, "object", bucket, a.key): ObjectVersion.from_asset(a) for a in assets
        }
        document = {
            "format": FORMAT,
            "format_version": FORMAT_VERSION,
            "scope": scope,
            "saved_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
            "object_count": len(versions),
            "objects": snapshot_to_dict(versions),
        }
        tmp_name: str | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(dir=self.directory, prefix=".tmp-", suffix=".json")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(document, fh, sort_keys=True, separators=(",", ":"))
                fh.flush()
                os.fsync(fh.fileno())
            if os.name == "posix":
                os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, path)
            tmp_name = None
        except OSError:
            raise SnapshotStoreError("S3 snapshot could not be written") from None
        finally:
            if tmp_name is not None:
                Path(tmp_name).unlink(missing_ok=True)
        logger.info("Saved S3 snapshot %s: %d object(s)", path.name, len(versions))
        return len(versions)

    # ------------------------------------------------------------------ planning

    def plan(self, bucket: str, prefix: str, assets: Iterable[S3ObjectAsset]) -> ScanPlan:
        """Incremental plan for the current listing against the stored snapshot.

        Removed objects are counted but cannot be named, because keys are not stored.
        """
        current = list(assets)
        stored = self.load(bucket, prefix) or {}
        secret = self._secret(create=False) if stored else None
        previous: dict[str, ObjectVersion] = {}
        matched: set[str] = set()
        if secret is not None:
            for asset in current:
                digest = self._mac(secret, "object", bucket, asset.key)
                if digest in stored:
                    previous[asset.key] = stored[digest]
                    matched.add(digest)
        base = plan_incremental_scan(previous, current)
        return ScanPlan(
            base.decisions, base.removed_keys, removed_unnamed=len(stored) - len(matched)
        )
