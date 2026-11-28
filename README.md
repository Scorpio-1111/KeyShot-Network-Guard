# KeyShot Network Guard

Windows 上的 KeyShot Studio 联网控制工具，支持简体中文和 English。从 [GitHub Releases](https://github.com/Scorpio-1111/KeyShot-Network-Guard/releases/latest) 下载 `KeyShot-Network-Guard.exe`，双击即可查看本机状态。

## 本机使用

1. 启动后等待环境检查完成。程序会从已保存的位置、正在运行的 KeyShot 进程和常用安装目录查找主程序。自定义安装可点击「选择程序」定位本地 `keyshot.exe`。
2. 点击「检查详情」查看当前安装路径、目标文件和读取错误。目标包括主程序及同目录下名称为 `keyshot_*.exe` 的辅助程序。
3. 点击「开启网络屏蔽」并通过 Windows 管理员授权。每个目标程序安装四个持久 WFP 过滤器，分别处理 IPv4、IPv6 的出站连接和入站接收。过滤条件为 Windows 返回的应用标识，覆盖所有远端地址和端口，包括本地代理使用的回环地址。若检测到 6 个目标，完整配置显示 24/24。
4. 点击「关闭网络屏蔽」移除本工具的过滤器，并清理旧版创建的 Windows Defender 防火墙规则，包括旧安装路径的规则。过滤器随 Windows 筛选引擎持久保存，删除本工具前可先关闭屏蔽。

## 如何阅读检查结果

「防火墙配置」显示 Windows Defender 防火墙配置文件的开关。「IP 阻断（WFP）」显示本工具在 Windows 基本筛选引擎（BFE）中读回的过滤器。应用的开关操作只管理本工具的过滤器和旧版规则。

- **代理设置**显示当前用户的手动代理、自动检测、PAC、WinHTTP 静态代理和进程代理环境变量的配置情况。
- **防火墙配置与规则**列出三个配置文件的状态、本地规则合并策略、旧版规则数和已有的指定远程地址出站阻断规则数。
- **IP 阻断（WFP）**根据应用标识、连接方向、IP 协议族、阻断动作和启用标志核对过滤器。相同安装可重复开启，所有 WFP 变更在一个事务中提交。
- **hosts 域名映射**从系统 hosts 中读取 `keyshot.com`、`luxion.com`、对应的 `.net` 域及其子域，显示每个实际域名和对应 IPv4 / IPv6 地址。完整清单可在「检查详情」和日志中查看。

KeyShot 自己连接 HTTP / SOCKS 代理时，连接代理的第一跳就受过滤。通过命名管道、COM 等非 IP 通道委托其他程序联网时，实际发起连接的是另一个进程，超出所选路径范围。更新或移动 KeyShot 后，请重新检查目标文件。屏蔽可能影响登录、云资源和网络许可。实现使用 Windows 的连接授权层。[Microsoft WFP ALE 文档](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers)

## 日志、更新与关于

「日志」打开本次运行的时间线，记录环境检查结果、屏蔽操作和更新检查结果。使用「保存为 TXT」可将当前内容导出为带 UTF-8 BOM 的文本文件。

「检查更新」按需查询 `Scorpio-1111/KeyShot-Network-Guard` 的最新 GitHub 正式发布版本。支持 `v1.2.3` 等数字版本标签。发现新版时可以打开发布页；仓库或 Release 尚未公开时会显示尚无可访问的正式版本。「关于」通过默认浏览器打开作者的 [GitHub 主页](https://github.com/Scorpio-1111)。

## 从源代码构建

在 Windows 10/11 上使用 .NET Framework 4.8、Windows PowerShell 5.1 和系统自带的 NetSecurity 模块。运行以下命令会在 `dist` 下生成单文件 EXE 并输出 SHA-256。

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
~~~

程序在当前用户的 `HKCU\Software\KeyShotNetworkGuard` 中保存语言和手选路径。代理和 hosts 仅用于读取。防火墙操作使用 Windows 自带模块。此工具为独立项目。
