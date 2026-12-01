"""值班台命令行：调用本地设备 API 办理审计、用途变更与受控接续。"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .client import DeviceClient
from .controller import Controller
from .ledger import Ledger

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LEDGER = ROOT / "state" / "ledger.jsonl"


def _print(value) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def _controller(args) -> Controller:
    return Controller(DeviceClient(args.base), Ledger(args.ledger))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="http://127.0.0.1:8765",
                        help="本地演练设备地址")
    parser.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER,
                        help="处置台账路径")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("audit", help="拉取当前事实并输出放行/暂停决定")

    revise = sub.add_parser("revise-purposes", help="提交用途修订并回读确认")
    revise.add_argument("file", type=Path, help="替换后的用途 JSON 数组")

    fence = sub.add_parser("fence-writes", help="把指定挂载降为只读并复验")
    fence.add_argument("pod_uid")
    fence.add_argument("path")

    narrow = sub.add_parser("narrow-view", help="办理更窄的只读接续视图（带证据门）")
    narrow.add_argument("pod_uid")
    narrow.add_argument("path")
    narrow.add_argument("--view-resource", required=True)
    narrow.add_argument("--retained", nargs="+", required=True)
    narrow.add_argument("--required-marker", nargs="*", default=[])
    narrow.add_argument("--withdrawn-marker", nargs="*", default=[])
    narrow.add_argument("--new-path")

    detach = sub.add_parser("detach-view", help="切断指定挂载并取 410 凭据")
    detach.add_argument("pod_uid")
    detach.add_argument("path")

    rebind = sub.add_parser("rebind", help="为单个 claim 换版重绑")
    rebind.add_argument("namespace")
    rebind.add_argument("claim")
    rebind.add_argument("new_pv")
    rebind.add_argument("new_generation", type=int)
    rebind.add_argument("--content-resource", required=True)
    rebind.add_argument("--marker", nargs="*", default=[])

    q_purpose = sub.add_parser("query-purpose", help="按用途查处置节点范围")
    q_purpose.add_argument("namespace")
    q_purpose.add_argument("object")
    q_purpose.add_argument("--prefix")

    q_job = sub.add_parser("query-job", help="按作业查历史有效范围与版本")
    q_job.add_argument("namespace")
    q_job.add_argument("pod")

    args = parser.parse_args(argv)
    controller = _controller(args)
    try:
        if args.command == "audit":
            _print(controller.audit())
        elif args.command == "revise-purposes":
            revised = json.loads(args.file.read_text(encoding="utf-8"))
            result = controller.apply_purpose_revision(revised)
            _print({"affected_nodes": result["scope"]["nodes"],
                    "decisions": result["decisions"]})
        elif args.command == "fence-writes":
            _print(controller.fence_writes(args.pod_uid, args.path))
        elif args.command == "narrow-view":
            _print(controller.narrow_view(
                args.pod_uid, args.path, args.view_resource, args.retained,
                [m.encode() for m in args.required_marker],
                [m.encode() for m in args.withdrawn_marker], args.new_path))
        elif args.command == "detach-view":
            _print(controller.detach_view(args.pod_uid, args.path))
        elif args.command == "rebind":
            _print(controller.rebind_claim(
                args.namespace, args.claim, args.new_pv, args.new_generation,
                args.content_resource, [m.encode() for m in args.marker]))
        elif args.command == "query-purpose":
            _print(controller.ledger.query_by_purpose(
                args.namespace, args.object, args.prefix))
        elif args.command == "query-job":
            _print(controller.ledger.query_by_job(args.namespace, args.pod))
    except Exception as error:  # noqa: BLE001 - CLI 统一把失败显式报出
        print(f"处置失败: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
