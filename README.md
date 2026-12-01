# 容器持久卷的有效挂载隔离与受控接续

订单卷的 Kubernetes 资源文件和节点实际挂载视图。标签笔记与订单盘从不同命名空间绑定，底层可有共享子卷。 所有数据、机构、编号和角色均为合成。

## 运行

环境为 Linux、Python 3.11，无第三方 Python 包。启动回环设备服务和检查已有设备协议可分别执行以下命令。

```sh
python3 -m support.peer --port 8765
python3 -m unittest discover -s tests -v
```

`data/peer.json` 保存初始来源事实、设备动作和既有资源。`data/changes/` 保存来源方可独立发来的替换资料。`docs/device-api.md` 说明设备接口和人工控制。测试会在本机临时端口启动独立设备服务。

## 受控接续模块

- `support/client.py`：设备 HTTP 客户端，所有事实、资源和回执都经本地 API 取得，不读取 YAML。
- `support/model.py`：纯函数，把 Pod、PVC、PV 与节点 `mountinfo` 关联成有效挂载视图，再按资料用途评估读写级别，输出 `release`/`hold` 决定与逐条发现。
- `support/controller.py`：处置控制器。审计、用途修订、写权围栏、窄只读视图、切断和换版重绑都先提交设备动作、轮询真实回执，再重新拉取事实复验，最后把证据写入台账。
- `support/ledger.py`：追加式 JSONL 台账，支持按用途条目反查节点范围、按作业查历史有效范围和实际读写版本。
- `support/cli.py`：值班台命令行。

判定与处置规则：

- 节点事实必须与当前 Pod UID 和节点当前启动代次同时对应；旧代次记录仅作历史告警（`STALE_NODE_VIEW`），无法建立对应时为 `MOUNT_UNOBSERVED`，相关卷不放行。
- 以节点实测的 `writable` 和 `propagated` 为准，声明只读但实测可写即阻断；同一 Pod 的全部挂载合并计算，借另一挂载改写只读资料报 `WRITE_OUTSIDE_PURPOSE`。
- 并排测试卷按命名空间区分，同名 claim 合法；共用存储主体的卷报 `SHARED_STORAGE_SUBJECT` 提示逐用途核对。
- 用途 `modes` 为空数组代表撤回，作业仍可见该前缀报 `REVOKED_ACCESS`。
- 窄只读视图必须同时满足三道证据门：节点具备围栏能力、视图字节不含收回资料标记且含保留标记、仍授予写权的路径不被丢弃；任一不满足即 `suspended`，报出受影响资料和待确认动作，不提交设备动作。
- 切断以删除型动作的 410 代次凭据加节点当前视图缺席为双证据，资源仍可访问不代表挂载已断；同时核对同 Pod 其他挂载未被一并掐掉。
- 换版重绑只针对单个命名空间下的单个 claim，复验绑定指向、内容代次和其他挂载不变；代次冲突直接报出，不擅自重试。

CLI 示例（设备先按上文启动）：

```sh
python3 -m support.cli audit
python3 -m support.cli revise-purposes data/changes/shipping-purpose-revision.json
python3 -m support.cli fence-writes p-81 /run/logs
python3 -m support.cli narrow-view p-81 /run/logs \
  --view-resource view:narrow-1 --retained /shipping/returns \
  --required-marker return --withdrawn-marker invoice --new-path /run/returns-ro
python3 -m support.cli detach-view p-81 /run/logs
python3 -m support.cli rebind ship orders pv-4 10 \
  --content-resource account-a-v10-invoice --marker v10
python3 -m support.cli query-purpose ship account-a --prefix /shipping/invoices
python3 -m support.cli query-job ship wrap
```

## 资料约定

`pods` 为准入后实际对象的缩减表示。卷按命名空间和 claim 名绑定，`volumes` 的 object 和 logical_root 共同指出存储主体和边界。节点事实按启动代次和 Pod UID 关联，`mountinfo` 的 propagated 是该目的路径实际可见的额外子挂载，writable 表示观测到的有效写权。用途按租户命名空间和数据子树声明，modes 空数组代表撤回。准备接续视图可调用存储端并核验相应资源记录和字节，节点端报告实际附着关系。资源为本地演练字节及设备处理回执。
