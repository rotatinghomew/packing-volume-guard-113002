"""受控处置的追加式台账：只记录设备实际回执和实测证据。"""
from __future__ import annotations

import json
import threading
from pathlib import Path


class Ledger:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def append(self, record: dict) -> dict:
        with self._lock:
            existing = self.path.read_text(encoding="utf-8") if self.path.exists() else ""
            seq = sum(1 for line in existing.splitlines() if line.strip()) + 1
            record = {"seq": seq, **record}
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        return record

    def records(self) -> list[dict]:
        if not self.path.exists():
            return []
        with self._lock:
            return [json.loads(line) for line in self.path.read_text(
                encoding="utf-8").splitlines() if line.strip()]

    def query_by_purpose(self, namespace: str, object_name: str,
                         prefix: str | None = None) -> list[dict]:
        """从一次用途变更（或用途条目）查到仍需处置/已处置的节点范围。"""
        out = []
        for record in self.records():
            for purpose in record.get("purposes", []):
                if purpose.get("namespace") != namespace:
                    continue
                if purpose.get("object") != object_name:
                    continue
                if prefix is not None and purpose.get("prefix") != prefix:
                    continue
                out.append(record)
                break
        return out

    def query_by_job(self, namespace: str, pod_name: str) -> list[dict]:
        """从过去确认的作业查曾经有效的节点范围和实际读写到的版本。"""
        return [r for r in self.records()
                if r.get("namespace") == namespace and r.get("pod") == pod_name]

    def latest_for_resource(self, resource: str) -> dict | None:
        match = None
        for record in self.records():
            if record.get("resource") == resource:
                match = record
        return match
