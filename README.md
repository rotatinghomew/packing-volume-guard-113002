# 容器持久卷的有效挂载隔离与受控接续

订单卷的 Kubernetes 资源文件和节点实际挂载视图。标签笔记与订单盘从不同命名空间绑定，底层可有共享子卷。 所有数据、机构、编号和角色均为合成。

## 运行

环境为 Linux、Python 3.11，无第三方 Python 包。启动回环设备服务和检查已有设备协议可分别执行以下命令。

```sh
python3 -m support.peer --port 8765
python3 -m unittest discover -s tests -v
```

`data/peer.json` 保存初始来源事实、设备动作和既有资源。`data/changes/` 保存来源方可独立发来的替换资料。`docs/device-api.md` 说明设备接口和人工控制。测试会在本机临时端口启动独立设备服务。

## 资料约定

`pods` 为准入后实际对象的缩减表示。卷按命名空间和 claim 名绑定，`volumes` 的 object 和 logical_root 共同指出存储主体和边界。节点事实按启动代次和 Pod UID 关联，`mountinfo` 的 propagated 是该目的路径实际可见的额外子挂载，writable 表示观测到的有效写权。用途按租户命名空间和数据子树声明，modes 空数组代表撤回。准备接续视图可调用存储端并核验相应资源记录和字节，节点端报告实际附着关系。资源为本地演练字节及设备处理回执。
