"""把设备事实关联成有效挂载视图，并按资料用途做只读/读写评估。

模块内全是纯函数：输入设备返回的事实字典，输出可 JSON 序列化的评估结果。
判断原则：
- 节点事实必须与当前 Pod 实例（UID）和节点当前启动代次（boot）同时对应；
- 声明的 read_only 只能作为线索，以节点实测的 writable 与 propagated 为准；
- 同一 Pod 的全部挂载合并计算有效读写面，防止借另一挂载改写只读资料；
- 无法建立节点观测对应时，相关卷一律不给放行。
"""
from __future__ import annotations

from collections import defaultdict

# 阻断性发现：存在任一阻断项，相关卷不得放行。
BLOCK = "block"
# 提示性发现：不阻断当前放行，但必须留痕（例如历史启动代次的旧视图）。
WARN = "warn"


def _within(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def _index(records, key):
    return {record[key]: record for record in records}


def _purpose_index(purposes):
    grouped = defaultdict(list)
    for purpose in purposes:
        grouped[(purpose["namespace"], purpose["object"])].append(purpose)
    return grouped


def _granted(purpose_entries, source: str):
    """返回与某个存储内路径相交的用途条目及其授予的模式。"""
    hits = [entry for entry in purpose_entries
            if _within(source, entry["prefix"]) or _within(entry["prefix"], source)]
    return hits


def _visible_sources(mount):
    """挂载点实际可见的存储侧路径：挂载根 + 传播进来的共享子挂载。"""
    sources = [mount["source"]]
    sources.extend(mount.get("propagated", []))
    # 去重保序。
    seen = set()
    result = []
    for source in sources:
        if source not in seen:
            seen.add(source)
            result.append(source)
    return result


def build_views(facts: dict) -> dict:
    """关联 Pod、PVC、PV 与节点挂载事实，输出每个 Pod 的有效视图。"""
    nodes = _index(facts["nodes"], "name")
    claims = {(c["namespace"], c["claim"]): c for c in facts["claims"]}
    volumes = _index(facts["volumes"], "pv")
    purposes = _purpose_index(facts["purposes"])

    mounts_by_pod = defaultdict(list)
    for record in facts["mountinfo"]:
        mounts_by_pod[record["pod_uid"]].append(record)

    shared_subjects = defaultdict(set)
    for volume in facts["volumes"]:
        shared_subjects[volume["object"]].add(volume["pv"])

    views = []
    for pod in facts["pods"]:
        node = nodes.get(pod["node"])
        current_boot = node["boot"] if node else None
        pod_mounts = mounts_by_pod.get(pod["uid"], [])
        bound = []
        for attachment in pod["volumes"]:
            claim = claims.get((pod["namespace"], attachment["claim"]))
            volume = volumes.get(claim["pv"]) if claim else None
            records = [m for m in pod_mounts if m["destination"] == attachment["path"]]
            current = [m for m in records if node and m["boot"] == current_boot
                       and m["node"] == pod["node"]]
            stale = [m for m in records if m not in current]
            bound.append({
                "container": attachment["container"],
                "claim": attachment["claim"],
                "path": attachment["path"],
                "declared_read_only": attachment["read_only"],
                "claim_record": claim,
                "volume": volume,
                "shared_subject": sorted(shared_subjects.get(volume["object"], set()))
                if volume else [],
                "current_mount": current[0] if current else None,
                "stale_mounts": stale,
                "purposes": sorted(
                    purposes.get((pod["namespace"], volume["object"]), []),
                    key=lambda item: (item["prefix"], item["rev"]),
                ) if volume else [],
            })
        views.append({
            "cluster": pod["cluster"],
            "namespace": pod["namespace"],
            "name": pod["name"],
            "uid": pod["uid"],
            "node": pod["node"],
            "current_boot": current_boot,
            "node_fenced": bool(node and node.get("fenced_view")),
            "node_known": node is not None,
            "attachments": bound,
        })
    return {"views": views, "shared_subjects": {
        obj: sorted(pvs) for obj, pvs in shared_subjects.items() if len(pvs) > 1
    }}


def _finding(code, severity, subject, message, **evidence):
    item = {"code": code, "severity": severity, "subject": subject, "message": message}
    item["evidence"] = evidence
    return item


def _evaluate_attachment(view, attachment):
    findings = []
    subject = f"{view['namespace']}/{view['name']}:{attachment['path']}"
    pod_uid = view["uid"]

    if not view["node_known"]:
        findings.append(_finding(
            "NODE_UNKNOWN", BLOCK, subject,
            "节点未在节点事实中登记，无法建立节点观测对应",
            node=view["node"], pod_uid=pod_uid))
        return findings

    claim = attachment["claim_record"]
    if not claim:
        findings.append(_finding(
            "CLAIM_UNBOUND", BLOCK, subject,
            "Pod 引用的 PVC 没有绑定记录", pod_uid=pod_uid,
            claim=attachment["claim"]))
        return findings
    volume = attachment["volume"]
    if not volume:
        findings.append(_finding(
            "PV_MISSING", BLOCK, subject,
            "PVC 绑定的 PV 没有卷记录", pv=claim.get("pv"), pod_uid=pod_uid))
        return findings

    mount = attachment["current_mount"]
    if mount is None:
        findings.append(_finding(
            "MOUNT_UNOBSERVED", BLOCK, subject,
            "当前启动代次下没有与该 Pod 实例对应的节点挂载记录，无法证明实际接入",
            pod_uid=pod_uid, node=view["node"], boot=view["current_boot"],
            stale_boots=sorted({m["boot"] for m in attachment["stale_mounts"]})))
        return findings

    # 旧代次记录只能作为历史，不能作为本次放行证据。
    for stale in attachment["stale_mounts"]:
        findings.append(_finding(
            "STALE_NODE_VIEW", WARN, subject,
            "存在上一启动代次的挂载记录，仅作历史，不参与当前判断",
            pod_uid=pod_uid, boot=stale["boot"], generation=stale["generation"],
            current_boot=view["current_boot"]))

    if mount.get("object") != volume["object"] or mount.get("source") != volume["logical_root"]:
        findings.append(_finding(
            "BACKING_MISMATCH", BLOCK, subject,
            "节点实测的存储主体或边界与 PV 声明不一致",
            observed_object=mount.get("object"), observed_source=mount.get("source"),
            expected_object=volume["object"], expected_source=volume["logical_root"]))

    if mount.get("generation") != volume["content_generation"]:
        findings.append(_finding(
            "GENERATION_DRIFT", BLOCK, subject,
            "节点读到的内容代次与卷登记不一致，读取视图无法确认",
            observed_generation=mount.get("generation"),
            expected_generation=volume["content_generation"]))

    effective_writable = bool(mount.get("writable"))
    if effective_writable and attachment["declared_read_only"]:
        findings.append(_finding(
            "DECLARED_RO_BUT_WRITABLE", BLOCK, subject,
            "Pod 声明只读，但节点实测具备有效写权",
            pod_uid=pod_uid, destination=attachment["path"]))

    if len(attachment["shared_subject"]) > 1:
        findings.append(_finding(
            "SHARED_STORAGE_SUBJECT", WARN, subject,
            "该卷与其他卷共用同一存储主体，可能继承同主体数据，需逐用途核对",
            object=volume["object"], peer_pvs=attachment["shared_subject"]))

    entries = attachment["purposes"]
    for source in _visible_sources(mount):
        hits = _granted(entries, source)
        if not hits:
            # 挂载根在所有用途之外但罩住了某些用途前缀：边界超出资料用途。
            encloses = [e["prefix"] for e in entries if _within(e["prefix"], source)]
            code = "SCOPE_BROADER_THAN_PURPOSE" if encloses else "UNPURPOSED_ACCESS"
            findings.append(_finding(
                code, BLOCK, subject,
                f"实际可见路径 {source} 没有匹配的资料用途",
                object=volume["object"], visible_source=source,
                enclosed_purposes=encloses, writable=effective_writable))
            continue
        for entry in hits:
            modes = entry.get("modes", [])
            if not modes:
                findings.append(_finding(
                    "REVOKED_ACCESS", BLOCK, subject,
                    f"用途 {entry['use']}（{entry['prefix']}）已撤回，但作业仍可见 {source}",
                    purpose_rev=entry["rev"], visible_source=source,
                    writable=effective_writable))
                continue
            if "R" not in modes:
                findings.append(_finding(
                    "READ_NOT_GRANTED", BLOCK, subject,
                    f"用途 {entry['use']} 未授予读取，却可见 {source}",
                    purpose_rev=entry["rev"]))
            if effective_writable and "W" not in modes:
                findings.append(_finding(
                    "WRITE_OUTSIDE_PURPOSE", BLOCK, subject,
                    f"用途 {entry['use']} 仅允许 {modes}，但作业对 {source} 有有效写权",
                    purpose_rev=entry["rev"], visible_source=source,
                    via_container=attachment["container"]))
    return findings


def evaluate(facts: dict) -> dict:
    """全量评估：返回每个 Pod/卷的发现、放行决定与有效读写面。"""
    built = build_views(facts)
    views = built["views"]
    report = {"pods": [], "shared_subjects": built["shared_subjects"]}
    for view in views:
        findings = []
        effective_access = []
        for attachment in view["attachments"]:
            findings.extend(_evaluate_attachment(view, attachment))
            mount = attachment["current_mount"]
            if mount:
                effective_access.append({
                    "path": attachment["path"],
                    "container": attachment["container"],
                    "object": mount.get("object"),
                    "visible_sources": _visible_sources(mount),
                    "writable": bool(mount.get("writable")),
                    "generation": mount.get("generation"),
                    "pv": attachment["volume"]["pv"] if attachment["volume"] else None,
                })
        blocked = [f for f in findings if f["severity"] == BLOCK]
        report["pods"].append({
            "namespace": view["namespace"],
            "name": view["name"],
            "uid": view["uid"],
            "node": view["node"],
            "current_boot": view["current_boot"],
            "node_fenced": view["node_fenced"],
            "decision": "hold" if blocked else "release",
            "blocking_codes": sorted({f["code"] for f in blocked}),
            "findings": findings,
            "effective_access": effective_access,
        })
    return report


def affected_scope(facts: dict, changed_purposes: list) -> dict:
    """从一份用途变更（仅含确实发生变化的条目）反推仍需处置的节点范围。"""
    volumes = _index(facts["volumes"], "pv")
    claims = {(c["namespace"], c["claim"]): c for c in facts["claims"]}
    by_ns_object = defaultdict(list)
    for purpose in changed_purposes:
        by_ns_object[(purpose["namespace"], purpose["object"])].append(purpose)
    result = []
    for pod in facts["pods"]:
        for attachment in pod["volumes"]:
            claim = claims.get((pod["namespace"], attachment["claim"]))
            if not claim:
                continue
            volume = volumes.get(claim["pv"])
            if not volume:
                continue
            matched = by_ns_object.get((pod["namespace"], volume["object"]))
            if not matched:
                continue
            result.append({
                "node": pod["node"],
                "pod_uid": pod["uid"],
                "namespace": pod["namespace"],
                "claim": attachment["claim"],
                "pv": volume["pv"],
                "object": volume["object"],
                "path": attachment["path"],
                "changed_purposes": [
                    {"prefix": p["prefix"], "use": p["use"],
                     "modes": p["modes"], "rev": p["rev"]} for p in matched],
            })
    nodes = sorted({item["node"] for item in result})
    return {"nodes": nodes, "attachments": result}
