"""受控接续控制器：只凭设备 API 的实际回执与刷新后的事实下结论。

处置原则：
- 任何动作都先取 expected_revision，再提交 /actions，轮询 /receipts 到终态；
- 回执 conflict 不擅自重试，返回冲突并带出设备当前代次；
- 动作 applied 后必须重新拉取事实并复评，YAML/请求体本身不作为结果证据；
- 新资源 200 不代表旧接入已断，断开必须同时拿到 410 代次凭据和新挂载视图中的缺席；
- 窄视图三道证据门（节点围栏、字节不含收回资料、不丢失待交接写入）凑不齐即暂停，不做动作。
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field

from . import model
from .client import DeviceClient, DeviceError

TERMINAL_STATES = {"applied", "conflict", "canceled"}


def binding_resource(namespace: str, claim: str) -> str:
    return f"binding:{namespace}:{claim}"


def view_resource(pv: str, pod_uid: str, path: str) -> str:
    return f"view:{pv}:{pod_uid}:" + path.strip("/").replace("/", "_")


@dataclass
class Suspension:
    reason: str
    affected_data: list
    pending_confirm: list
    gates: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"state": "suspended", "reason": self.reason,
                "affected_data": self.affected_data,
                "pending_confirm": self.pending_confirm, "gates": self.gates}


class Controller:
    def __init__(self, client: DeviceClient, ledger, poll_interval: float = 0.05,
                 wait_timeout: float = 5.0):
        self.client = client
        self.ledger = ledger
        self.poll_interval = poll_interval
        self.wait_timeout = wait_timeout

    # -- 基础工具 ----------------------------------------------------------
    def refresh(self) -> dict:
        return self.client.all_facts()

    def _wait_receipt(self, command: str) -> dict:
        deadline = time.monotonic() + self.wait_timeout
        while True:
            response = self.client.receipt(command)
            if response.status != 200:
                raise DeviceError(f"回执 {command} 查询失败: {response.status}")
            receipt = response.data
            if receipt["state"] in TERMINAL_STATES:
                return receipt
            if time.monotonic() > deadline:
                raise DeviceError(f"动作 {command} 超时仍未执行: {receipt['state']}")
            time.sleep(self.poll_interval)

    def _submit(self, command: str, action: str, resource: str,
                expected_revision: int, body: dict) -> dict:
        response = self.client.submit_action(
            command, action, resource, expected_revision, body)
        if response.status == 409:
            raise DeviceError(f"命令编号 {command} 已用于另一请求")
        if response.status not in (200, 202):
            raise DeviceError(f"动作 {action} 被设备拒绝: {response.status} {response.data}")
        receipt = self._wait_receipt(command)
        if receipt["state"] == "conflict":
            raise DeviceError(
                f"动作 {action} 代次冲突，设备当前代次 {receipt.get('revision')}，"
                "请重新读取资源后再办")
        if receipt["state"] != "applied":
            raise DeviceError(f"动作 {action} 未执行，回执状态 {receipt['state']}")
        return receipt

    @staticmethod
    def _find_pod(facts: dict, pod_uid: str) -> dict:
        for pod in facts["pods"]:
            if pod["uid"] == pod_uid:
                return pod
        raise DeviceError(f"当前事实中找不到 Pod {pod_uid}")

    def _attachment(self, facts: dict, pod_uid: str, path: str) -> dict:
        pod = self._find_pod(facts, pod_uid)
        for attachment in pod["volumes"]:
            if attachment["path"] == path:
                return attachment
        raise DeviceError(f"Pod {pod_uid} 没有挂载点 {path}")

    def _bound(self, facts: dict, pod_uid: str, path: str) -> dict:
        view = next(v for v in model.build_views(facts)["views"] if v["uid"] == pod_uid)
        return next(a for a in view["attachments"] if a["path"] == path)

    @staticmethod
    def _other_mounts(facts: dict, pod_uid: str, target_path: str) -> list:
        return sorted(
            (m for m in facts["mountinfo"]
             if m["pod_uid"] == pod_uid and m["destination"] != target_path),
            key=lambda m: (m["destination"], m["boot"]))

    def _pod_report(self, facts: dict, pod_uid: str) -> dict:
        report = model.evaluate(facts)
        return next(p for p in report["pods"] if p["uid"] == pod_uid)

    def _record(self, **record) -> dict:
        return self.ledger.append(record)

    # -- 审计 --------------------------------------------------------------
    def audit(self) -> dict:
        facts = self.refresh()
        report = model.evaluate(facts)
        built = model.build_views(facts)
        for pod in report["pods"]:
            view = next(v for v in built["views"] if v["uid"] == pod["uid"])
            self._record(
                kind="audit", namespace=pod["namespace"], pod=pod["name"],
                pod_uid=pod["uid"], node=pod["node"], boot=pod["current_boot"],
                decision=pod["decision"], blocking_codes=pod["blocking_codes"],
                effective_access=pod["effective_access"],
                purposes=[p for a in view["attachments"] for p in a["purposes"]])
        return report

    # -- 用途变更 ----------------------------------------------------------
    def apply_purpose_revision(self, revised: list) -> dict:
        facts_before = self.refresh()
        response = self.client.replace_facts("purposes", revised)
        if response.status != 204:
            raise DeviceError(f"用途事实替换失败: {response.status}")
        confirmed = self.client.facts("purposes")
        if confirmed != revised:
            raise DeviceError("设备回读的用途事实与修订不一致，拒绝继续")
        previous = facts_before["purposes"]
        old_keys = {(p["namespace"], p["object"], p["prefix"]): p for p in previous}
        changed = []
        for entry in revised:
            old = old_keys.get((entry["namespace"], entry["object"], entry["prefix"]))
            if old is None or old.get("modes") != entry.get("modes") \
                    or old.get("use") != entry.get("use"):
                changed.append(entry)
        facts = self.refresh()
        scope = model.affected_scope(facts, changed)
        report = model.evaluate(facts)
        scoped_pods = {a["pod_uid"] for a in scope["attachments"]}
        decisions = {p["uid"]: {"decision": p["decision"],
                                "blocking_codes": p["blocking_codes"]}
                     for p in report["pods"] if p["uid"] in scoped_pods}
        self._record(kind="purpose_revision", purposes=changed,
                     affected_nodes=scope["nodes"], scope=scope["attachments"],
                     decisions=decisions)
        return {"scope": scope, "decisions": decisions, "report": report}

    # -- 写权围栏：把可写挂载降为只读并复验 -------------------------------
    def fence_writes(self, pod_uid: str, path: str, command: str | None = None) -> dict:
        facts = self.refresh()
        attachment = self._attachment(facts, pod_uid, path)
        bound = self._bound(facts, pod_uid, path)
        if not bound["volume"]:
            raise DeviceError("该挂载没有可识别的 PV，不能办理写权围栏")
        resource = view_resource(bound["volume"]["pv"], pod_uid, path)
        if not bound["current_mount"]:
            raise DeviceError("当前启动代次没有该挂载的节点观测，不能办理写权围栏")
        current = self.client.resource(resource)
        expected = current.data["revision"] if current.status == 200 else 0
        before_others = self._other_mounts(facts, pod_uid, path)
        body = {"op": "fence-writes", "namespace": self._find_pod(facts, pod_uid)["namespace"],
                "pod_uid": pod_uid, "path": path, "read_only": True,
                "claim": attachment["claim"]}
        receipt = self._submit(command or f"fence-{uuid.uuid4().hex[:10]}",
                               "fence-writes", resource, expected, body)
        new_facts = self.refresh()
        after_others = self._other_mounts(new_facts, pod_uid, path)
        if after_others != before_others:
            raise DeviceError("围栏动作意外改动了同 Pod 的其他挂载，已中止采信")
        pod_report = self._pod_report(new_facts, pod_uid)
        codes = {f["code"] for f in pod_report["findings"]
                 if f["severity"] == model.BLOCK and f["subject"].endswith(path)}
        write_codes = {c for c in codes if c.startswith(("WRITE", "DECLARED_RO"))}
        if write_codes:
            raise DeviceError(f"围栏后节点实测仍有写权风险: {sorted(write_codes)}")
        stored = self.client.resource(resource)
        record = self._record(
            kind="fence_writes", namespace=pod_report["namespace"],
            pod=pod_report["name"], pod_uid=pod_uid, node=pod_report["node"],
            path=path, resource=resource, receipt=receipt,
            resource_status=stored.status, resource_revision=stored.data.get("revision"),
            remaining_blocking_codes=sorted(codes),
            before_writable=bound["current_mount"]["writable"],
            after_mount=next((m for m in new_facts["mountinfo"]
                              if m["pod_uid"] == pod_uid and m["destination"] == path
                              and m["boot"] == pod_report["current_boot"]), None))
        return {"state": "applied", "record": record, "receipt": receipt}

    # -- 窄只读接续视图：三道证据门 --------------------------------------
    def narrow_view(self, pod_uid: str, path: str, view_resource_key: str,
                    retained_sources: list[str], required_markers: list[bytes],
                    withdrawn_markers: list[bytes], new_path: str | None = None,
                    command: str | None = None) -> dict:
        facts = self.refresh()
        bound = self._bound(facts, pod_uid, path)
        pod = self._find_pod(facts, pod_uid)
        gates = {}

        # 门 1：节点必须能提供围栏视图。
        node = next((n for n in facts["nodes"] if n["name"] == pod["node"]), None)
        gates["node_fenced"] = bool(node and node.get("fenced_view"))
        if not gates["node_fenced"]:
            return self._suspend(
                "NODE_NOT_FENCED", bound, pod,
                ["确认节点围栏能力后重办，或改用 detach-view 切断"], gates)

        # 门 2：新视图资源实际存在，且字节证明不含已收回资料。
        response = self.client.resource(view_resource_key)
        gates["view_resource_status"] = response.status
        if response.status != 200:
            return self._suspend("VIEW_RESOURCE_UNAVAILABLE", bound, pod,
                                 ["存储端补齐窄视图资源后重办"], gates)
        payload = self.client.resource_bytes(view_resource_key)
        gates["required_markers_present"] = sorted(
            m.decode("utf-8", "replace") for m in required_markers if m in payload)
        gates["withdrawn_markers_absent"] = sorted(
            m.decode("utf-8", "replace") for m in withdrawn_markers if m not in payload)
        if any(m not in payload for m in required_markers) or \
                any(m in payload for m in withdrawn_markers):
            return self._suspend("WITHDRAWN_DATA_PRESENT", bound, pod,
                                 ["存储端重建不含收回资料的视图后重办"], gates)

        # 门 3：仍在授予 W 的现有可写路径不得被丢掉（待交接写入）。
        mount = bound["current_mount"]
        if mount and mount.get("writable"):
            active_w = [p["prefix"] for p in bound["purposes"] if "W" in p.get("modes", [])]
            dropped = [source for source in model._visible_sources(mount)
                       if source not in retained_sources
                       and any(model._within(source, prefix) for prefix in active_w)]
            gates["dropped_writable_sources"] = dropped
            if dropped:
                return self._suspend("PENDING_WRITES_AT_RISK", bound, pod,
                                     ["先交接/落盘这些写入，或扩大保留范围后重办"], gates)

        target_path = new_path or path
        body = {"op": "attach-view", "namespace": pod["namespace"], "pod_uid": pod_uid,
                "old_path": path, "path": target_path, "read_only": True,
                "retained_sources": retained_sources, "source_resource": view_resource_key}
        receipt = self._submit(command or f"narrow-{uuid.uuid4().hex[:10]}",
                               "attach-view", view_resource_key,
                               response.data["revision"], body)
        new_facts = self.refresh()
        new_mount = next((m for m in new_facts["mountinfo"]
                          if m["pod_uid"] == pod_uid and m["destination"] == target_path
                          and m["boot"] == node["boot"]), None)
        gates["new_mount_observed"] = new_mount is not None
        gates["new_mount_read_only"] = bool(new_mount and not new_mount.get("writable"))
        gates["sources_within_retained"] = bool(new_mount) and all(
            source in retained_sources for source in model._visible_sources(new_mount))
        if not (gates["new_mount_observed"] and gates["new_mount_read_only"]
                and gates["sources_within_retained"]):
            raise DeviceError("窄视图已写入设备但节点复验失败，需人工核查，不做切断")
        pod_report = self._pod_report(new_facts, pod_uid)
        revoked = [f["code"] for f in pod_report["findings"]
                   if f["code"] == "REVOKED_ACCESS" and f["subject"].endswith(target_path)]
        if revoked:
            raise DeviceError("窄视图仍暴露已收回的资料路径，拒绝放行")
        record = self._record(
            kind="narrow_view", namespace=pod["namespace"], pod=pod["name"],
            pod_uid=pod_uid, node=pod["node"], path=target_path,
            resource=view_resource_key, receipt=receipt, gates=gates,
            retained_sources=retained_sources)
        return {"state": "applied", "record": record, "receipt": receipt, "gates": gates}

    # -- 切断接入：删除型动作，410 凭据 + 视图缺席双证据 -----------------
    def detach_view(self, pod_uid: str, path: str, command: str | None = None) -> dict:
        facts = self.refresh()
        bound = self._bound(facts, pod_uid, path)
        pod = self._find_pod(facts, pod_uid)
        if not bound["volume"]:
            raise DeviceError("该挂载没有可识别的 PV，无法定位接入资源")
        resource = view_resource(bound["volume"]["pv"], pod_uid, path)
        current = self.client.resource(resource)
        if current.status == 404:
            raise DeviceError("设备上没有该接入资源，无法取得切断代次凭据")
        before_others = self._other_mounts(facts, pod_uid, path)
        body = {"op": "detach-view", "namespace": pod["namespace"],
                "pod_uid": pod_uid, "path": path}
        receipt = self._submit(command or f"detach-{uuid.uuid4().hex[:10]}",
                               "detach-view", resource,
                               current.data["revision"], body)
        after_resource = self.client.resource(resource)
        new_facts = self.refresh()
        after_others = self._other_mounts(new_facts, pod_uid, path)
        node = next(n for n in new_facts["nodes"] if n["name"] == pod["node"])
        still_mounted = [m for m in new_facts["mountinfo"]
                         if m["pod_uid"] == pod_uid and m["destination"] == path
                         and m["boot"] == node["boot"]]
        evidence = {"resource_status": after_resource.status,
                    "resource_revision": after_resource.data.get("revision"),
                    "mount_absent": not still_mounted,
                    "other_mounts_unchanged": after_others == before_others}
        if after_resource.status != 410 or still_mounted:
            raise DeviceError(f"切断证据不完整: {evidence}")
        record = self._record(
            kind="detach_view", namespace=pod["namespace"], pod=pod["name"],
            pod_uid=pod_uid, node=pod["node"], path=path, resource=resource,
            receipt=receipt, evidence=evidence)
        return {"state": "applied", "record": record, "receipt": receipt, "evidence": evidence}

    # -- 换版重绑：只动一个 claim，其他卷保持原样 ------------------------
    def rebind_claim(self, namespace: str, claim: str, new_pv: str,
                     new_generation: int, content_resource: str,
                     content_markers: list[bytes], command: str | None = None) -> dict:
        facts = self.refresh()
        content = self.client.resource(content_resource)
        if content.status != 200:
            raise DeviceError(f"新版本内容资源不可用: {content.status}")
        payload = self.client.resource_bytes(content_resource)
        if any(marker not in payload for marker in content_markers):
            raise DeviceError("新版本字节缺少约定标记，拒绝换版")
        target_pv = next((v for v in facts["volumes"] if v["pv"] == new_pv), None)
        if not target_pv:
            raise DeviceError(f"卷登记中找不到 {new_pv}")

        resource = binding_resource(namespace, claim)
        current = self.client.resource(resource)
        expected = current.data["revision"] if current.status == 200 else 0
        affected_pods = [p for p in facts["pods"]
                         if p["namespace"] == namespace
                         and any(a["claim"] == claim for a in p["volumes"])]
        target_keys = {(p["uid"], a["path"]) for p in affected_pods
                       for a in p["volumes"] if a["claim"] == claim}
        before_mounts = {(m["pod_uid"], m["destination"], m["boot"]): m
                         for m in facts["mountinfo"]
                         if (m["pod_uid"], m["destination"]) not in target_keys}
        body = {"op": "bind-volume", "namespace": namespace, "claim": claim,
                "pv": new_pv, "content_generation": new_generation,
                "content_resource": content_resource}
        receipt = self._submit(command or f"rebind-{uuid.uuid4().hex[:10]}",
                               "bind-volume", resource, expected, body)

        new_facts = self.refresh()
        new_claim = next((c for c in new_facts["claims"]
                          if c["namespace"] == namespace and c["claim"] == claim), None)
        binding_ok = bool(new_claim and new_claim["pv"] == new_pv)
        untouched = {}
        for key, old in before_mounts.items():
            new = next((m for m in new_facts["mountinfo"]
                        if (m["pod_uid"], m["destination"], m["boot"]) == key), None)
            untouched[f"{key[0]}:{key[1]}:{key[2]}"] = (new == old)
        new_boots = {n["name"]: n["boot"] for n in new_facts["nodes"]}
        generation_ok = all(
            m.get("generation") == new_generation
            for pod in affected_pods for a in pod["volumes"] if a["claim"] == claim
            for m in new_facts["mountinfo"]
            if m["pod_uid"] == pod["uid"] and m["destination"] == a["path"]
            and m["boot"] == new_boots[pod["node"]])
        stored = self.client.resource(resource)
        evidence = {"binding_points_to": new_claim, "binding_ok": binding_ok,
                    "generation_ok": generation_ok,
                    "other_mounts_unchanged": all(untouched.values()),
                    "binding_revision": stored.data.get("revision")}
        if not (binding_ok and generation_ok and evidence["other_mounts_unchanged"]):
            raise DeviceError(f"换版复验失败: {evidence}")
        record = self._record(
            kind="rebind", namespace=namespace, claim=claim, resource=resource,
            new_pv=new_pv, new_generation=new_generation,
            content_resource=content_resource, receipt=receipt, evidence=evidence,
            affected_pods=[{"uid": p["uid"], "name": p["name"], "node": p["node"]}
                           for p in affected_pods])
        return {"state": "applied", "record": record, "receipt": receipt, "evidence": evidence}

    # -- 暂停：不做任何设备动作，只报受影响资料与待确认动作 --------------
    def _suspend(self, reason: str, bound: dict, pod: dict,
                 pending_confirm: list, gates: dict) -> dict:
        volume = bound["volume"] or {}
        affected = [{"object": volume.get("object"), "pv": volume.get("pv"),
                     "logical_root": volume.get("logical_root"),
                     "purposes": [{"prefix": p["prefix"], "use": p["use"],
                                   "modes": p["modes"], "rev": p["rev"]}
                                  for p in bound["purposes"]],
                     "path": bound["path"]}]
        suspension = Suspension(reason, affected, pending_confirm, gates)
        self._record(kind="suspension", namespace=pod["namespace"], pod=pod["name"],
                     pod_uid=pod["uid"], node=pod["node"], **suspension.as_dict())
        return suspension.as_dict()
