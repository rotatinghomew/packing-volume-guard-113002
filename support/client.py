"""演练设备 HTTP 客户端：所有判断只来自设备实际返回。"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

FACT_KINDS = ("pods", "claims", "volumes", "mountinfo", "purposes", "nodes")


class DeviceError(RuntimeError):
    """设备返回了调用方未预期的状态。"""


@dataclass
class Response:
    status: int
    data: object

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class DeviceClient:
    def __init__(self, base_url: str, timeout: float = 5.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _request(self, path: str, payload=None) -> Response:
        request = Request(self.base_url + path)
        if payload is not None:
            request.data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            request.add_header("Content-Type", "application/json")
        try:
            with urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
                return Response(response.status, json.loads(raw) if raw else None)
        except HTTPError as error:
            raw = error.read()
            return Response(error.code, json.loads(raw) if raw else None)

    def health(self) -> dict:
        return self._request("/health").data

    def facts(self, kind: str) -> list:
        response = self._request(f"/facts/{quote(kind, safe='')}")
        if response.status != 200:
            raise DeviceError(f"事实类别 {kind} 查询失败: {response.status}")
        return response.data

    def all_facts(self) -> dict[str, list]:
        return {kind: self.facts(kind) for kind in FACT_KINDS}

    def resource(self, key: str) -> Response:
        return self._request(f"/resources/{quote(key, safe='')}")

    def resource_bytes(self, key: str) -> bytes:
        response = self.resource(key)
        if response.status != 200:
            raise DeviceError(f"资源 {key} 不可读: {response.status}")
        return base64.b64decode(response.data["body"])

    def submit_action(
        self,
        command: str,
        action: str,
        resource: str,
        expected_revision: int,
        body: bytes | str | dict,
    ) -> Response:
        if isinstance(body, dict):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        payload = {
            "action": action,
            "resource": resource,
            "expected_revision": expected_revision,
            "body": base64.b64encode(body).decode("ascii"),
        }
        return self._request(f"/actions/{quote(command, safe='')}", payload)

    def receipt(self, command: str) -> Response:
        return self._request(f"/receipts/{quote(command, safe='')}")

    # 演练人工控制端（事实替换、动作挂起与推进），生产侧对应外部存储/节点系统。
    def replace_facts(self, kind: str, records: list) -> Response:
        return self._request(f"/control/facts/{quote(kind, safe='')}", records)

    def hold(self, action: str) -> Response:
        return self._request(f"/control/hold/{quote(action, safe='')}", {})

    def unhold(self, action: str) -> Response:
        return self._request(f"/control/unhold/{quote(action, safe='')}", {})

    def complete(self, command: str) -> Response:
        return self._request(f"/control/complete/{quote(command, safe='')}", {})

    def cancel(self, command: str) -> Response:
        return self._request(f"/control/cancel/{quote(command, safe='')}", {})
