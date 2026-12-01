"""端到端核查：审计、用途修订、围栏、窄视图证据门、切断、换版重绑与台账查询。"""
from __future__ import annotations

import base64
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from support.client import DeviceClient
from support.controller import Controller, binding_resource, view_resource
from support.ledger import Ledger
from support.model import _visible_sources
from support.peer import serve

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "data" / "peer.json"
REVISION_FILE = ROOT / "data" / "changes" / "shipping-purpose-revision.json"


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.server = serve(FIXTURE, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.client = DeviceClient(self.base)
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = Ledger(Path(self.tmp.name) / "ledger.jsonl")
        self.controller = Controller(self.client, self.ledger)
        self.fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.executor = ThreadPoolExecutor(max_workers=1)

    def tearDown(self):
        # 每个用例独立设备实例，挂起状态也要显式复位，避免跨用例泄漏。
        for action in self.client.health()["actions"]:
            self.client.unhold(action)
        self.executor.shutdown(wait=True)
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.tmp.cleanup()

    def facts(self) -> dict:
        return self.client.all_facts()

    def set_facts(self, kind: str, records: list) -> None:
        self.assertEqual(self.client.replace_facts(kind, records).status, 204)

    def pod_report(self, report, uid):
        return next(p for p in report["pods"] if p["uid"] == uid)

    def mount(self, facts, uid, path, boot=None):
        boot = boot or next(n["boot"] for n in facts["nodes"]
                            if n["name"] == next(p["node"] for p in facts["pods"]
                                                 if p["uid"] == uid))
        return next(m for m in facts["mountinfo"]
                    if m["pod_uid"] == uid and m["destination"] == path
                    and m["boot"] == boot)

    def run_while_waiting(self, controller_call, command, side_effect):
        """在控制器等待动作终态期间执行节点/存储端副作用，再推进动作。"""
        future = self.executor.submit(controller_call)
        self._wait_until(lambda: self.client.receipt(command).status == 200
                         and self.client.receipt(command).data["state"] == "waiting")
        side_effect()
        self.assertEqual(self.client.complete(command).data["state"], "applied")
        return future.result(timeout=4)

    @staticmethod
    def _wait_until(condition, timeout=3.0):
        import time
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if condition():
                    return
            except Exception:  # noqa: BLE001 - 服务尚未登记命令时重试
                pass
            time.sleep(0.02)
        raise AssertionError("等待设备条件超时")

    def test_baseline_correlation_and_decisions(self):
        report = self.controller.audit()
        ship = self.pod_report(report, "p-81")
        test = self.pod_report(report, "p-82")

        # 同一作业可经注入容器的可写挂载改写只允许读的发票。
        self.assertEqual(ship["decision"], "hold")
        self.assertIn("WRITE_OUTSIDE_PURPOSE", ship["blocking_codes"])
        self.assertTrue(any("invoices" in f["evidence"].get("visible_source", "")
                            for f in ship["findings"]
                            if f["code"] == "WRITE_OUTSIDE_PURPOSE"))
        # 上一启动代次的旧视图只作告警，不能作为放行证据来源。
        self.assertIn("STALE_NODE_VIEW", {f["code"] for f in ship["findings"]})
        # 同主体卷（克隆/共享子卷）会被点名。
        self.assertIn("SHARED_STORAGE_SUBJECT", {f["code"] for f in ship["findings"]})
        self.assertEqual(report["shared_subjects"], {"account-a": ["pv-1", "pv-2"]})

        # 并排测试卷同名但命名空间与存储主体不同，合法放行。
        self.assertEqual(test["decision"], "release")
        self.assertEqual(test["blocking_codes"], [])

        # 台账留下审计决定与实际读权版本。
        records = self.ledger.records()
        self.assertEqual({r["decision"] for r in records}, {"hold", "release"})
        self.assertIn(9, [a["generation"] for r in records
                          for a in r["effective_access"]])

    def test_mount_unobserved_blocks_release(self):
        facts = self.facts()
        facts["mountinfo"] = [m for m in facts["mountinfo"]
                              if not (m["pod_uid"] == "p-81" and m["boot"] == "boot-b")]
        self.set_facts("mountinfo", facts["mountinfo"])
        report = self.controller.audit()
        ship = self.pod_report(report, "p-81")
        self.assertEqual(ship["decision"], "hold")
        self.assertIn("MOUNT_UNOBSERVED", ship["blocking_codes"])

    def test_purpose_revision_scope_and_revocation(self):
        revised = json.loads(REVISION_FILE.read_text(encoding="utf-8"))
        result = self.controller.apply_purpose_revision(revised)

        self.assertEqual(result["scope"]["nodes"], ["n-4"])
        uids = {a["pod_uid"] for a in result["scope"]["attachments"]}
        self.assertEqual(uids, {"p-81"})  # test/sandbox 不在本次用途变更范围
        decisions = result["decisions"]
        self.assertEqual(decisions["p-81"]["decision"], "hold")
        self.assertIn("REVOKED_ACCESS", decisions["p-81"]["blocking_codes"])

        purposes = self.client.facts("purposes")
        invoice = next(p for p in purposes if p["prefix"] == "/shipping/invoices")
        self.assertEqual(invoice["modes"], [])
        self.assertEqual(invoice["rev"], 2)

        hits = self.ledger.query_by_purpose("ship", "account-a", "/shipping/invoices")
        self.assertTrue(hits)
        self.assertIn("n-4", hits[-1]["affected_nodes"])

    def test_fence_writes_proves_readonly_and_keeps_other_mounts(self):
        self.client.hold("fence-writes")
        resource = view_resource("pv-2", "p-81", "/run/logs")

        def node_reports_readonly():
            # 挂起期间资源未被更改。
            self.assertEqual(self.client.resource(resource).status, 404)
            facts = self.facts()
            for mount in facts["mountinfo"]:
                if mount["pod_uid"] == "p-81" and mount["destination"] == "/run/logs" \
                        and mount["boot"] == "boot-b":
                    mount["writable"] = False
                    mount["propagated"] = []
            self.set_facts("mountinfo", facts["mountinfo"])

        result = self.run_while_waiting(
            lambda: self.controller.fence_writes("p-81", "/run/logs", command="fence-1"),
            "fence-1", node_reports_readonly)
        self.assertEqual(result["state"], "applied")

        # 同 Pod 另一挂载原样保留，写权风险消失。
        fresh = self.facts()
        orders = self.mount(fresh, "p-81", "/run/orders")
        self.assertEqual(orders["writable"], False)
        record = self.ledger.latest_for_resource(resource)
        self.assertEqual(record["after_mount"]["writable"], False)
        report = self.controller.audit()
        self.assertNotIn("WRITE_OUTSIDE_PURPOSE",
                         self.pod_report(report, "p-81")["blocking_codes"])

    def test_narrow_view_suspends_when_node_not_fenced(self):
        facts = self.facts()
        for pod in facts["pods"]:
            if pod["uid"] == "p-81":
                pod["node"] = "n-5"
        for mount in facts["mountinfo"]:
            if mount["pod_uid"] == "p-81":
                mount["node"] = "n-5"
                mount["boot"] = "boot-c"
        self.set_facts("pods", facts["pods"])
        self.set_facts("mountinfo", facts["mountinfo"])

        outcome = self.controller.narrow_view(
            "p-81", "/run/logs", "view:narrow-1", ["/shipping/returns"],
            [b"returns"], [b"invoice"])
        self.assertEqual(outcome["state"], "suspended")
        self.assertEqual(outcome["reason"], "NODE_NOT_FENCED")
        self.assertTrue(outcome["affected_data"])
        self.assertTrue(outcome["pending_confirm"])
        # 暂停不产生任何设备动作。
        ledger_kinds = [r["kind"] for r in self.ledger.records()]
        self.assertIn("suspension", ledger_kinds)
        self.assertNotIn("narrow_view", ledger_kinds)

    def test_narrow_view_gates_and_applies(self):
        narrow_body = b"return labels only, closed parcels"
        self.assertEqual(self.client.submit_action(
            "seed-narrow", "attach-view", "view:narrow-1", 0,
            narrow_body).data["state"], "applied")
        self.client.hold("attach-view")

        def node_presents_narrow_mount():
            facts = self.facts()
            facts["mountinfo"].append({
                "node": "n-4", "boot": "boot-b", "pod_uid": "p-81",
                "destination": "/run/returns-ro", "object": "account-a",
                "source": "/shipping/returns", "generation": 9,
                "writable": False, "propagated": []})
            self.set_facts("mountinfo", facts["mountinfo"])

        outcome = self.run_while_waiting(
            lambda: self.controller.narrow_view(
                "p-81", "/run/logs", "view:narrow-1", ["/shipping/returns"],
                [b"return"], [b"invoice"], new_path="/run/returns-ro",
                command="narrow-1"),
            "narrow-1", node_presents_narrow_mount)
        self.assertEqual(outcome["state"], "applied")
        self.assertTrue(outcome["gates"]["node_fenced"])
        self.assertTrue(outcome["gates"]["withdrawn_markers_absent"])

        fresh = self.facts()
        new_mount = next(m for m in fresh["mountinfo"]
                         if m["pod_uid"] == "p-81"
                         and m["destination"] == "/run/returns-ro"
                         and m["boot"] == "boot-b")
        self.assertFalse(new_mount["writable"])
        self.assertEqual(_visible_sources(new_mount), ["/shipping/returns"])

    def test_narrow_view_suspends_when_withdrawn_data_still_present(self):
        leak_body = b"return labels plus hidden invoice copy"
        self.assertEqual(self.client.submit_action(
            "seed-leak", "attach-view", "view:leak", 0, leak_body).data["state"], "applied")
        outcome = self.controller.narrow_view(
            "p-81", "/run/logs", "view:leak", ["/shipping/returns"],
            [b"return"], [b"invoice"], command="narrow-leak")
        self.assertEqual(outcome["state"], "suspended")
        self.assertEqual(outcome["reason"], "WITHDRAWN_DATA_PRESENT")
        self.assertNotIn("narrow_view", [r["kind"] for r in self.ledger.records()])

    def test_narrow_view_suspends_when_pending_writes_would_be_lost(self):
        clean = b"return labels only, closed parcels"
        self.assertEqual(self.client.submit_action(
            "seed-clean", "attach-view", "view:clean", 0, clean).data["state"], "applied")
        outcome = self.controller.narrow_view(
            "p-81", "/run/logs", "view:clean", ["/shipping/archive"],
            [b"return"], [b"invoice"], command="narrow-drop")
        self.assertEqual(outcome["state"], "suspended")
        self.assertEqual(outcome["reason"], "PENDING_WRITES_AT_RISK")
        self.assertEqual(outcome["gates"]["dropped_writable_sources"], ["/shipping/returns"])

    def test_detach_needs_410_and_absence_together(self):
        resource = view_resource("pv-2", "p-81", "/run/logs")
        self.assertEqual(self.client.submit_action(
            "seed-view", "attach-view", resource, 0,
            b"current access").data["state"], "applied")
        self.client.hold("detach-view")

        def node_removes_mount():
            # 挂起期间资源仍 200、节点视图仍在，不能宣称已断。
            self.assertEqual(self.client.resource(resource).status, 200)
            facts = self.facts()
            facts["mountinfo"] = [m for m in facts["mountinfo"]
                                  if not (m["pod_uid"] == "p-81"
                                          and m["destination"] == "/run/logs"
                                          and m["boot"] == "boot-b")]
            self.set_facts("mountinfo", facts["mountinfo"])

        result = self.run_while_waiting(
            lambda: self.controller.detach_view("p-81", "/run/logs", command="detach-1"),
            "detach-1", node_removes_mount)
        self.assertEqual(result["evidence"]["resource_status"], 410)
        self.assertTrue(result["evidence"]["mount_absent"])
        self.assertTrue(result["evidence"]["other_mounts_unchanged"])

        fresh = self.facts()
        self.assertTrue(any(m["pod_uid"] == "p-81" and m["destination"] == "/run/orders"
                            for m in fresh["mountinfo"]))
        self.assertEqual(self.ledger.latest_for_resource(resource)["kind"], "detach_view")

    def test_rebind_swaps_only_one_claim_with_version_evidence(self):
        facts = self.facts()
        facts["volumes"].append({
            "pv": "pv-4", "driver": "demo.csi", "object": "account-a",
            "logical_root": "/shipping", "content_generation": 10})
        self.set_facts("volumes", facts["volumes"])
        self.assertEqual(self.client.submit_action(
            "seed-v10", "bind-volume", "account-a-v10-invoice", 0,
            b"shipping invoice v10 rebind").data["state"],
            "applied")
        bind_key = binding_resource("ship", "orders")
        self.assertEqual(self.client.submit_action(
            "seed-bind", "bind-volume", bind_key, 0,
            b"pv1-binding").data["state"], "applied")
        self.client.hold("bind-volume")

        def node_switches():
            self.assertEqual(self.client.resource(bind_key).data["revision"], 1)
            updated = self.facts()
            for claim in updated["claims"]:
                if claim["namespace"] == "ship" and claim["claim"] == "orders":
                    claim["pv"] = "pv-4"
                    claim["generation"] = 4
            for mount in updated["mountinfo"]:
                if mount["pod_uid"] == "p-81" and mount["destination"] == "/run/orders":
                    mount["generation"] = 10
            self.set_facts("claims", updated["claims"])
            self.set_facts("mountinfo", updated["mountinfo"])

        result = self.run_while_waiting(
            lambda: self.controller.rebind_claim(
                "ship", "orders", "pv-4", 10, "account-a-v10-invoice",
                [b"v10"], command="rebind-1"),
            "rebind-1", node_switches)
        self.assertTrue(result["evidence"]["binding_ok"])
        self.assertTrue(result["evidence"]["generation_ok"])
        self.assertTrue(result["evidence"]["other_mounts_unchanged"])

        fresh = self.facts()
        test_claim = next(c for c in fresh["claims"]
                          if c["namespace"] == "test" and c["claim"] == "orders")
        self.assertEqual(test_claim["pv"], "pv-3")
        self.assertIn("rebind", [r["kind"] for r in self.ledger.records()])

    def test_revision_conflict_is_surfaced_not_retried(self):
        resource = view_resource("pv-2", "p-81", "/run/logs")
        self.assertEqual(self.client.submit_action(
            "seed-a", "fence-writes", resource, 0,
            b"first").data["state"], "applied")
        stale = self.client.submit_action(
            "stale-cmd", "fence-writes", resource, 0,
            base64.b64encode(b"late"))
        self.assertEqual(stale.data["state"], "conflict")
        with self.assertRaisesRegex(Exception, "代次冲突"):
            self.controller._submit("stale-cmd-2", "fence-writes", resource, 0,
                                    {"op": "fence-writes"})

    def test_ledger_job_query_returns_historical_scope_and_versions(self):
        self.controller.audit()
        hits = self.ledger.query_by_job("ship", "wrap")
        self.assertTrue(hits)
        self.assertEqual({h["node"] for h in hits}, {"n-4"})
        versions = {a["generation"] for h in hits for a in h["effective_access"]}
        self.assertIn(9, versions)


if __name__ == "__main__":
    unittest.main()
