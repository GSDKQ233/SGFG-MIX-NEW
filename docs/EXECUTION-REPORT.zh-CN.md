# SGFG Windows TUN：执行报告

## 交付定位

这是供复核的源码候选，不是已验收的 Alpha。上游 SGFG-VUE 基线为 `4d6bde5ce929bc555b4eb5aab7832804e328ea86`，OMHY 来源锁为 v1.4.0 的 `a532ac9acb19b06ff6e7d729686841f7d314ac0b`。只同步到 `GSDKQ233/SGFG-MIX-NEW` 的 `feature/windows-tun-routing`，不修改上游或 fork 的 `main`。不在用户的日常 Windows 或生产网络上运行。

| 阶段 | 交付 | 不应推断 |
| --- | --- | --- |
| 1 传输 | 校验固定上游同一提交的 core、extras、QUIC fork，补齐公开仓库原本忽略的本地依赖；仍保持 Go 库集成，分开控制 PQC 密钥交换和 ML‑DSA 证书策略。 | 本机合成握手不证明任何真实节点已经部署兼容。 |
| 2 TUN、DNS、恢复 | 独立受限助手与外置且固定版本的 sing-box；仅一张 TUN，回环专用 SOCKS 认证；启动先准备出站阻断，正常停机先收回放行、再停后端并检查残留；非正常中止尝试保留隔离。旧公共 SOCKS5 的 UDP 源端口限制没改。新路径用回环认证及 UoT v2，不放宽旧接口。 | WFP 能否跨系统或 BFE 重启保持阻断、退出竞态以及真实网卡恢复，均待实机。 |
| 3 分流 | 验证自定义配置，支持首条命中、域名/后缀、CIDR、端口/协议和本地规则集；固定路由默认、显式直连/代理/拒绝；反复检查 DNS 与未识别目的不应降级直连。 | 进程识别、任意订阅格式和节点策略组不视为本候选已交付；范围依界面和实际支持。 |
| 4 GUI 与发布 | 在 Wails + Vue 增加 TUN 面板及预检状态。普通构建锁住 TUN 激活；需显式 Windows x64 实验构建才可进入统一验收。仅同步源码与文档，未发 Release。 | 未把编译通过当成 GUI 真机、路由、防漏、安装或卸载验收。 |

## 防漏审查与放行

- 防护不承诺 Windows 启动前、BFE 重启、其他提权软件修改系统或人工解除隔离后仍能生效。正式放行至少需要覆盖已连接 TCP、单向 UDP、IPv6-only、网卡换线/休眠、GUI/核心/助手强停、BFE/重启和精确恢复。
- DNS 53/853 的显式拒绝需生效；未明确允许的解析不得在故障时换成本地 DNS。任意已明确放行的 HTTPS 443 连接可能承载 DoH，不能靠端口识别所有加密 DNS。内核使用 gVisor 栈，关闭引擎的 `auto_route`；助手只在按接口身份核实的自有 TUN 上布置四条覆盖路由。现有更具体的 LAN/VPN 路由可能造成流量被阻断而非按预演直连，需核实防漏与可用性。
- 需同时观测实际物理出口和受控远端，不能只看 GUI 状态、规则命中日志或网页显示的出口 IP。23 项验证步骤见 [Windows 集成验收指南](WINDOWS-ACCEPTANCE.zh-CN.md)。
- 不随包提供 sing-box、Wintun、完整 OMHY CLI、NetFilter SDK、真实节点、证书私钥、抓包或生成的 Windows 二进制。保留二次分发须遵守的上游许可与通知；外置安装也不等同整套分发审计通过。详见 [传输构建说明](../build/TRANSPORT.md) 与 [第三方声明](../THIRD_PARTY_LICENSES.md)。

## 验证记录

| 检查 | 实际结果 |
| --- | --- |
| 固定 v1.4.0 源、本机合成 OMHY | Go 1.27.4；依赖校验退出 0；回环 TCP/UDP 及六个 PQC/证书正反例通过。无实网节点。 |
| 代理／权限边界 | Linux 可执行子集 `go test -race -count=1 ./internal/core ./internal/tunpolicy ./internal/filterhelper ./internal/sockfilter` 退出 0。随后补上非 Windows 拒绝桩，Linux 的 `internal/proxy` 和 `internal/tunrun` 竞态用例也通过，包括安全状态坏文件不回退、配置回滚及残留隔离。 |
| 后端配置 | 官方 sing-box 1.14.7 的 `check` 通过候选三份生成配置。用该版本锁定的 SagerNet/sing SDK 完成三轮带竞态检测的回环认证、TCP 和 UoT v2（单／多目的地，IPv4、IPv6、域名）互操作。SDK 没有进入交付构建。Linux 沙盒真实 sidecar 试验仍遇 netlink/EPERM，不计为真实后端运行通过。 |
| 前端 | Bun 冻结锁文件、类型检查和 Vite 生产构建通过。 |
| Windows | `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet -tags sgfg_tun_lab ./...` 通过；普通与实验构建的 GUI、助手均可交叉编译。真实 Wails CLI 构建入口也生成 Windows x64 GUI（2 个服务、29 个方法、11 个模型）；没有在 Windows 上执行二进制。 |
| 合并后的实机用例 | **未执行**。没有操作用户电脑，也没有启用真实 TUN、WFP、驱动或路由。不开正式 Release。 |

## 验收环境安装入口

仅在有控制台和快照的独立 Windows 11 x64 测试机使用，保留管理操作和网络变更前后的快照。不在远程唯一管理链路上尝试。先按 [构建说明](../build/TRANSPORT.md) 使用固定依赖，再通过 `wails3 build GOOS=windows EXTRA_TAGS=sgfg_tun_lab` 构建实验候选。GUI 和 helper 必须都含实验标签；必要时单独用 `powershell -NoProfile -File build/windows/build-driver-helper.ps1 -OutputDirectory bin -Architecture amd64 -TunLab` 构建提权助手。普通产品构建不使用实验标签。

将同一版本 `sgfg-ng.exe` 与 `sgfg-driver-helper.exe` 安装到受管理员保护的 `%ProgramFiles%\SGFG\SGFG-NG\`，前者通常以普通用户启动。由管理员另行取得 [sing-box 1.14.7 官方非 legacy Windows x64 ZIP](https://github.com/SagerNet/sing-box/releases/tag/v1.14.7)，归档 SHA-256 `61b1041bf371c8c275fca15987419110a1a4f4fae3221d89b40c6b4b84cb9924`；只在受保护的 `%ProgramFiles%\SGFG\sing-box-1.14.7\` 放原包 `sing-box.exe`（SHA-256 `314ef85ceff7a847c8c44d99cbfabfb906b1c00e227655ad38b1dbbb2aa563a3`）及原包可选 `LICENSE`、`libcronet.dll`。不放其他文件或自定义后端执行脚本。不降低 Windows 驱动签名、Secure Boot 或安全策略。

从 GUI 选项 → TUN 分流 → 节点与运行发起。正常退出用「正常停止并恢复」。异常后只在确认 SGFG 自有后端和网卡无残留时，依指南显式选择「仅恢复 SGFG 自有状态」；不要一键重置网络或移除无关防火墙设置。

## 剩余差距与下一步

- 正式放行前逐项填写验收表，实机失败或受阻不得签为通过。不支持把旧代理、NetFilter 或别的 VPN 用作故障自动回退。
- 报告中的本机和交叉构建检查限于源码候选；检测差异时用 [功能分支提交记录](https://github.com/GSDKQ233/SGFG-MIX-NEW/commits/feature/windows-tun-routing/) 和实际构建 SHA 对照环境。源码候选可审阅，但没有安装包、正式签名或实机验证结论。
