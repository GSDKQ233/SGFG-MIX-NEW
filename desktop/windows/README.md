# Windows 桌面管理

SGFG Desktop 1.3 的管理页内置在原 Vue/Wails 主窗口中。首页和偏好设置的“桌面管理”、托盘的“打开管理窗口”都进入同一个页面。

| 要修改的部分 | 源码 |
| --- | --- |
| 连接、规则、节点、分流诊断和 Geo 更新页面 | [DesktopManager.vue](../../frontend/src/views/DesktopManager.vue) |
| 原首页、偏好设置入口和页面切换 | [MainView.vue](../../frontend/src/views/MainView.vue) · [OptionsView.vue](../../frontend/src/views/OptionsView.vue) · [App.vue](../../frontend/src/App.vue) |
| Vue 与 Go 的管理调用 | [desktopBridge.ts](../../frontend/src/desktopBridge.ts) · [desktop_service.go](../../desktop_service.go) |
| 分流预演、规则和节点管理、Geo 多源更新 | [management.py](management.py) |
| 回环代理、受保护 TUN、故障处理和节点检测 | [sgfg.py](sgfg.py) · [guard_client.py](guard_client.py) · [node_health.py](node_health.py) |
| Windows 托盘、安装器与守护服务 | [desktop-src](desktop-src) |

## 构建和调试 GUI

在 Windows x64 的仓库根目录运行以下命令。构建脚本会核对固定版本的 OMHY 源码，安装 Bun 锁文件中的依赖，执行 Vue 类型检查，并编译带原 Windows 资源的 Wails 客户端。工具版本见[仓库构建要求](../../README.md#build-requirements)。

```powershell
.\build-managed.ps1
.\bin\sgfg-ng.exe --manage
```

管理页调用本机已安装的 SGFG Desktop 1.3 后台。调试新版 GUI 前先关闭已打开的 Vue 窗口，托盘和现有桌面回环会话可继续运行。

## 同时构建桌面组件

```powershell
.\build-managed.ps1 -Output .\desktop\windows\SGFG-Vue.exe
.\desktop\windows\desktop-src\Build.ps1
```

第二条命令生成 SGFG-Desktop.exe 和 desktop-release.json。安装器还使用本地部署中的 sing-box.json、tun.json、rulesets 目录和 runtime/python-3.12.10-embed-amd64.zip，并核对已有 sing-box 1.14.7 与 OMHY 1.4.0。个人节点由当前 Windows 账户的 DPAPI 保存。
