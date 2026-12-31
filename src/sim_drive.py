"""Simulated Google Drive with separate remote server state and local synced mount.

Models real Drive behaviors required by Plan 46 R2 & Coordinator QC:
- Pinned subfolder IDs & mandatory paginated listing (nextPageToken)
- Multiple files sharing the exact same filename (distinct immutable Drive IDs)
- Independent local filesystem writes vs. remote Drive upload confirmation
- Controllable sync pause, sync delay, partial writes, and conflict injection
"""
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import os
import secrets

from .clock import ControllableClock
from .crypto_ed25519 import sha256_bytes

FOLDERS = {
    "pending": "Queue/WorkOrders/Pending",
    "outputs": "Queue/WorkOrders/Outputs",
    "engineering": "Queue/Engineering/Active",
    "status": "Queue/Status",
    "root": "",
}


@dataclass
class RemoteFileRecord:
    drive_id: str
    folder_id: str
    folder_key: str
    name: str
    content: bytes
    sha256: str
    created_utc: str
    modified_utc: str
    size: int


class SimulatedDrive:
    """Dual-view Drive simulator separating remote server truth from local mount."""

    def __init__(self, base_dir: Path, clock: ControllableClock, page_size: int = 2):
        self.base_dir = Path(base_dir)
        self.clock = clock
        self.page_size = max(1, int(page_size))
        self.local_root = self.base_dir / "local_drive_mount"
        self.local_root.mkdir(parents=True, exist_ok=True)

        self.folder_ids: Dict[str, str] = {}
        self.id_to_folder_key: Dict[str, str] = {}
        for key, rel in FOLDERS.items():
            fid = f"sim_fid_{key}_001"
            self.folder_ids[key] = fid
            self.id_to_folder_key[fid] = key
            p = self.local_folder_path(key)
            p.mkdir(parents=True, exist_ok=True)

        # Remote server file table: drive_id -> RemoteFileRecord
        self._remote_files: Dict[str, RemoteFileRecord] = {}
        self._remote_order: List[str] = []

        # Sync simulation controls
        self.sync_paused: bool = False
        self.sync_delay_sec: float = 0.0
        self.drive_desktop_running: bool = True
        self.mount_readable: bool = True
        self._local_to_remote_partial_bytes: Optional[int] = None
        self._next_upload_conflict_dup: bool = False
        self._pending_delayed_uploads: List[Tuple[float, str, str, bytes]] = []
        self.local_write_count: int = 0

    def local_folder_path(self, folder_key: str) -> Path:
        rel = FOLDERS[folder_key]
        return self.local_root / rel if rel else self.local_root

    def _new_drive_id(self) -> str:
        return "drv_" + secrets.token_hex(8)

    # --- Remote Coordinator Operations ---

    def remote_upload(self, folder_key: str, filename: str, content: bytes, sync_to_local: bool = True) -> RemoteFileRecord:
        """Coordinator writes a file to remote Drive (allows duplicate filenames with unique IDs)."""
        now_iso = self.clock.now_iso()
        rec = RemoteFileRecord(
            drive_id=self._new_drive_id(),
            folder_id=self.folder_ids[folder_key],
            folder_key=folder_key,
            name=filename,
            content=bytes(content),
            sha256=sha256_bytes(content),
            created_utc=now_iso,
            modified_utc=now_iso,
            size=len(content),
        )
        self._remote_files[rec.drive_id] = rec
        self._remote_order.append(rec.drive_id)
        if sync_to_local and not self.sync_paused:
            self._materialize_remote_to_local(rec)
        return rec

    def _materialize_remote_to_local(self, rec: RemoteFileRecord) -> Path:
        folder = self.local_folder_path(rec.folder_key)
        target = folder / rec.name
        if target.exists() and target.read_bytes() != rec.content:
            # Simulate Drive Desktop conflict copy when two remote files share a name
            stem = target.stem
            suf = target.suffix
            idx = 1
            while True:
                cand = folder / f"{stem} (conflict-{idx}){suf}"
                if not cand.exists():
                    target = cand
                    break
                idx += 1
        target.write_bytes(rec.content)
        # Set mtime to settled time (current clock - 60s) unless caller adjusts
        ts = self.clock.now_utc().timestamp() - 60.0
        os.utime(target, (ts, ts))
        return target

    def sync_remote_to_local(self) -> int:
        """Pull all remote files that haven't materialized locally yet."""
        if self.sync_paused:
            return 0
        synced = 0
        for did in self._remote_order:
            rec = self._remote_files[did]
            folder = self.local_folder_path(rec.folder_key)
            # Check if any local file already has these exact bytes & base name
            matched = False
            for p in folder.iterdir():
                if p.is_file() and p.read_bytes() == rec.content and (p.name == rec.name or p.name.startswith(Path(rec.name).stem + " (conflict-")):
                    matched = True
                    break
            if not matched:
                self._materialize_remote_to_local(rec)
                synced += 1
        return synced

    # --- Paginated Remote Listing (Mandatory Page Loop) ---

    def list_remote_page(self, folder_id: str, page_token: Optional[str] = None, page_size: Optional[int] = None) -> Tuple[List[RemoteFileRecord], Optional[str]]:
        """Return one page of remote files in folder_id + optional nextPageToken."""
        ps = page_size if page_size is not None else self.page_size
        all_items = [self._remote_files[did] for did in self._remote_order if self._remote_files[did].folder_id == folder_id]
        start = int(page_token) if page_token is not None else 0
        chunk = all_items[start : start + ps]
        next_tok = str(start + ps) if (start + ps) < len(all_items) else None
        return chunk, next_tok

    def list_remote_all_paginated(self, folder_id: str, page_size: Optional[int] = None) -> Tuple[List[RemoteFileRecord], int]:
        """Exhaustively paginate list_remote_page; returns (records, pages_fetched)."""
        out: List[RemoteFileRecord] = []
        tok: Optional[str] = None
        pages = 0
        while True:
            chunk, tok = self.list_remote_page(folder_id, page_token=tok, page_size=page_size)
            pages += 1
            out.extend(chunk)
            if tok is None:
                break
        return out, pages

    def find_remote_by_name(self, folder_key: str, filename: str) -> List[RemoteFileRecord]:
        fid = self.folder_ids[folder_key]
        items, _ = self.list_remote_all_paginated(fid)
        return [r for r in items if r.name == filename]

    # --- Mac Local Mount Operations (Same-Mount Non-Clobbering O_EXCL) ---

    def local_list_files(self, folder_key: str) -> List[Path]:
        if not self.mount_readable:
            raise PermissionError("Simulated Drive mount unreadable")
        folder = self.local_folder_path(folder_key)
        return sorted([p for p in folder.iterdir() if p.is_file()], key=lambda p: (p.name, p.stat().st_mtime))

    def local_write_excl(self, folder_key: str, filename: str, data: bytes, overwrite_snapshot: bool = False) -> Path:
        """Write to local synced mount.

        For immutable artifacts (overwrite_snapshot=False), enforces strict non-clobbering O_EXCL.
        For Mac-Health-Snapshot.json (overwrite_snapshot=True), writes atomically on same mount.
        """
        if not self.mount_readable:
            raise PermissionError("Simulated Drive mount unreadable")
        folder = self.local_folder_path(folder_key)
        target = folder / filename

        if overwrite_snapshot:
            tmp = folder / f".{filename}.{secrets.token_hex(4)}.tmp"
            tmp.write_bytes(data)
            os.replace(tmp, target)
            self.local_write_count += 1
            self._schedule_local_to_remote(folder_key, filename, data, replace_existing=True)
            return target

        # Immutable non-clobbering creation using O_CREAT | O_EXCL on same mount
        fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        self.local_write_count += 1
        self._schedule_local_to_remote(folder_key, filename, data, replace_existing=False)
        return target

    def local_write_partial_crash(self, folder_key: str, filename: str, data: bytes, keep_bytes: int) -> Path:
        """Fault-injection helper: simulate crash mid-write leaving truncated local file."""
        folder = self.local_folder_path(folder_key)
        target = folder / filename
        truncated = data[:keep_bytes]
        fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, truncated)
        finally:
            os.close(fd)
        self.local_write_count += 1
        # Do NOT sync partial crash automatically unless sync runs
        return target

    def _schedule_local_to_remote(self, folder_key: str, filename: str, data: bytes, replace_existing: bool = False) -> None:
        if self.sync_paused:
            self._pending_delayed_uploads.append((self.clock.monotonic() + self.sync_delay_sec, folder_key, filename, bytes(data)))
            return
        if self.sync_delay_sec > 0:
            self._pending_delayed_uploads.append((self.clock.monotonic() + self.sync_delay_sec, folder_key, filename, bytes(data)))
            return
        self._commit_local_to_remote(folder_key, filename, data, replace_existing=replace_existing)

    def _commit_local_to_remote(self, folder_key: str, filename: str, data: bytes, replace_existing: bool = False) -> RemoteFileRecord:
        payload = data
        if self._local_to_remote_partial_bytes is not None:
            payload = data[: self._local_to_remote_partial_bytes]
            self._local_to_remote_partial_bytes = None

        now_iso = self.clock.now_iso()
        if replace_existing:
            existing = self.find_remote_by_name(folder_key, filename)
            if existing:
                rec = existing[0]
                rec.content = bytes(payload)
                rec.sha256 = sha256_bytes(payload)
                rec.modified_utc = now_iso
                rec.size = len(payload)
                return rec

        rec = RemoteFileRecord(
            drive_id=self._new_drive_id(),
            folder_id=self.folder_ids[folder_key],
            folder_key=folder_key,
            name=filename,
            content=bytes(payload),
            sha256=sha256_bytes(payload),
            created_utc=now_iso,
            modified_utc=now_iso,
            size=len(payload),
        )
        self._remote_files[rec.drive_id] = rec
        self._remote_order.append(rec.drive_id)

        if self._next_upload_conflict_dup:
            self._next_upload_conflict_dup = False
            dup = RemoteFileRecord(
                drive_id=self._new_drive_id(),
                folder_id=self.folder_ids[folder_key],
                folder_key=folder_key,
                name=filename,
                content=bytes(payload),
                sha256=sha256_bytes(payload),
                created_utc=now_iso,
                modified_utc=now_iso,
                size=len(payload),
            )
            self._remote_files[dup.drive_id] = dup
            self._remote_order.append(dup.drive_id)
        return rec

    def flush_local_to_remote(self, force_all: bool = False) -> int:
        """Deliver queued local->remote sync uploads whose delay has elapsed."""
        if self.sync_paused and not force_all:
            return 0
        now_m = self.clock.monotonic()
        remaining = []
        flushed = 0
        for due_m, folder_key, filename, data in self._pending_delayed_uploads:
            if force_all or now_m >= due_m:
                replace = filename == "Mac-Health-Snapshot.json"
                self._commit_local_to_remote(folder_key, filename, data, replace_existing=replace)
                flushed += 1
            else:
                remaining.append((due_m, folder_key, filename, data))
        self._pending_delayed_uploads = remaining
        return flushed

    # --- Fault Injection Controls ---

    def pause_sync(self) -> None:
        self.sync_paused = True

    def resume_sync(self, flush: bool = True) -> None:
        self.sync_paused = False
        if flush:
            self.sync_remote_to_local()
            self.flush_local_to_remote()

    def set_sync_delay(self, seconds: float) -> None:
        self.sync_delay_sec = float(seconds)

    def inject_next_upload_partial(self, byte_count: int) -> None:
        self._local_to_remote_partial_bytes = int(byte_count)

    def inject_next_upload_duplicate_id(self) -> None:
        self._next_upload_conflict_dup = True

    def confirm_remote_delivery(self, folder_key: str, filename: str, expected_sha256: str) -> Tuple[str, Optional[RemoteFileRecord], str]:
        """Independently verify remote Drive delivery (separate from local write).

        Returns (status, record_or_none, detail):
          - ('CONFIRMED', rec, 'OK') iff exactly 1 remote file with exact sha256
          - ('PENDING', None, 'NOT_YET_VISIBLE_REMOTELY') if 0 remote files
          - ('CONFLICT_DUPLICATE_IDS', None, ...) if >1 remote files share filename
          - ('CORRUPT_OR_PARTIAL', rec, ...) if remote bytes differ from expected_sha256
        """
        matches = self.find_remote_by_name(folder_key, filename)
        if len(matches) == 0:
            return "PENDING", None, "NOT_YET_VISIBLE_REMOTELY"
        if len(matches) > 1:
            return "CONFLICT_DUPLICATE_IDS", None, f"DUPLICATE_REMOTE_FILES:{len(matches)}"
        rec = matches[0]
        if rec.sha256 != expected_sha256:
            return "CORRUPT_OR_PARTIAL", rec, f"REMOTE_SHA_MISMATCH:{rec.sha256}"
        return "CONFIRMED", rec, "OK"
