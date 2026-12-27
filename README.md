# vshell

VShell 4.9.3 服务端重建（Go 实现）：**服务端 + Web 管理端 + 载荷模板源码**。

- **纯 Go、无 cgo**：唯一第三方依赖是纯 Go 实现的 SQLite 驱动 `modernc.org/sqlite`；编译产物为单个可执行文件，内嵌 Web 管理端与协议资源
- **接口完整**：61 个 API 路由全部实现（无桩代码），覆盖登录/认证、Dashboard、Client、Listener、Tunnel、File、Terminal、Screenshot/Screen、Plugin Runner、Install、Setting 与载荷下载
- **多传输 Listener**：`tcp`、`ws`、`kcp`（KCP + AES-256 + FEC 150/3）、`dns` / `doh` / `dot`（KCP over DNS）、`oss`（对象存储轮询 + KCP）
- **数据面**：`Client.Add` 正向拨号（tcp / ws / kcp，HTTP CONNECT 与 SOCKS5 代理，eBPF 敲门）、`tcp` / `udp` / `socks5` / `http` 隧道代理、`LocalProxy` / `secret` / `p2p`、`ip_limit`
- **载荷生成**：stageless、Stage、Shellcode、DLL、一键脚本，支持配置区填充、UPX 压缩与输出逐项对齐原版
- **载荷模板源码 `agent/`**：零第三方依赖，可生成 91 个类别的全平台模板（stageless / Stage / Shellcode / DLL / eBPF / 脚本），协议与原版 4.9.3 互通

> **⚠️ 使用声明**：本项目仅用于**已获授权的安全研究、靶场复现与防御检测**。严禁用于任何未获授权的系统或网络。使用者应自行确认所在地区的法律法规并承担全部责任。

---

## 界面预览

| 仪表盘 | 客户端管理 |
|---|---|
| ![仪表盘](docs/screenshots/01-dashboard.png) | ![客户端管理](docs/screenshots/02-clients.png) |
| **命令控制（交互式终端）** | **监听管理** |
| ![命令控制](docs/screenshots/03-terminal.png) | ![监听管理](docs/screenshots/04-listeners.png) |
| **客户端生成** | **隧道代理** |
| ![客户端生成](docs/screenshots/05-payload.png) | ![隧道代理](docs/screenshots/06-tunnels.png) |
| **插件运行** | |
| ![插件运行](docs/screenshots/07-plugins.png) | |

---

## 目录

- [界面预览](#界面预览)
- [快速开始](#快速开始)
- [命令行参数](#命令行参数)
- [配置项（conf/setting.conf）](#配置项confsettingconf)
- [运行时目录](#运行时目录)
- [功能说明](#功能说明)
- [载荷模板机制](#载荷模板机制)
- [载荷源码 agent/](#载荷源码-agent)
- [目录结构](#目录结构)
- [与原版的差异](#与原版的差异)
- [已知限制与验证范围](#已知限制与验证范围)
- [开发与测试](#开发与测试)
- [相关文档](#相关文档)
- [致谢与第三方代码](#致谢与第三方代码)
- [许可](#许可)
- [免责声明](#免责声明)

---

## 快速开始

### 1. 环境要求

- Go 1.22 及以上（已在 Go 1.27.3 上验证）；无需 cgo
- 运行环境：Linux / Windows / macOS

### 2. 构建服务端

```bash
# 当前平台
go build -o vshell-rebuild ./cmd/vshell

# 交叉编译 Linux amd64 单文件
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o vshell-rebuild ./cmd/vshell

# 或使用 Makefile
make build          # 当前平台可执行文件
make build-linux    # 交叉编译 Linux amd64
make test           # 单元测试
```

### 3. 准备载荷模板

载荷下载与 Stage 生成接口依赖**模板目录**。服务端按以下顺序定位模板：

1. 命令行 `-assets <dir>` 显式指定；
2. 工作目录下存在 `own_assets/stageless/` 时使用 `own_assets/`；
3. 否则使用 `assets/embed_fs/`。

仓库**不分发** 442 MB 的预编译载荷资源包，首次使用任选一种方式准备模板：

**方式 A：从源码一键构建（推荐，在 Linux 构建机执行）**

```bash
python3 agent/scripts/build_own_assets.py \
  --agent-dir agent \
  --out own_assets \
  --work /tmp/own_assets_work
```

- 依赖：Go 1.22+、Python3、nasm、clang（BPF 目标）、mingw-w64、gcc 交叉工具链、`apt-get`/`dpkg-deb`（用于提取上游 UPX 二进制，不改系统包状态）
- 产物：与原版模板清单同名的 91 个模板 + `manifest.json`（含 size/sha256），所有模板均不复制任何原版二进制
- 详细说明与各载荷机制见 [OWN_PAYLOAD.md](OWN_PAYLOAD.md)

**方式 B：使用自己的模板目录**

按原版模板布局准备 `stageless/`、`stage/`、`shellcode/`、`dll/`、`script/`、`bin/`，放入 `assets/embed_fs/` 或通过 `-assets` 指定。

> 未准备模板时，服务端仍可正常启动、登录并访问管理面板；只有载荷下载 / Stage 接口会返回 `open <name>: file does not exist`。

### 4. 运行

**必须在项目根目录运行**（`conf/setting.conf`、模板目录、`plugins` 等相对路径均按工作目录解析）：

```bash
./vshell-rebuild                                             # 读取 conf/setting.conf，监听 web_ip:web_port
./vshell-rebuild -addr 127.0.0.1:8082                        # 覆盖监听地址
./vshell-rebuild -conf /path/setting.conf -data /path/db/data.db -assets /path/to/own_assets
```

启动后访问 `http://<web_ip>:<web_port>/`（默认 `0.0.0.0:8082`）。

默认账号取自 `conf/setting.conf`：`admin` / `qwe123qwe`，**首次部署请立即修改**。

---

## 命令行参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `-addr` | 配置中的 `web_ip:web_port`（默认 `0.0.0.0:8082`） | 覆盖 Web 监听地址，如 `127.0.0.1:8082` |
| `-conf` | `conf/setting.conf` | 配置文件路径（不存在时使用内置默认值） |
| `-data` | `db/data.db` | 状态库路径（SQLite）；传 `*.json` 时走旧版 JSON 存储模式 |
| `-assets` | 自动：`own_assets` → `assets/embed_fs` | 载荷模板目录 |
| `-web` | 空（使用内嵌前端） | 开发时改用磁盘上的前端目录 |

---

## 配置项（conf/setting.conf）

| 键 | 默认 | 说明 |
|---|---|---|
| `master_type` | `web` | 控制端模式（`web`/`gui`/`all`，仅保留字段） |
| `web_ip` / `web_port` | `0.0.0.0` / `8082` | Web 监听地址与端口 |
| `web_title` | `管理平台` | 页面标题（写入 `/app.config.js`） |
| `web_username` / `web_password` | `admin` / `qwe123qwe` | 面板登录与 Basic 认证凭据 |
| `web_jwt_secret` | 空 | JWT 密钥；留空则每次启动随机生成 32 字节（重启后旧 token 失效） |
| `web_basic_auth` | `false` | 开启后对 `/`、`/index.html`、`/favicon.ico`、`/logo.png`、`/app.config.js` 要求 HTTP Basic；真值：`true/1/yes/on/y/t`（忽略大小写），其余为假 |
| `web_open_ssl` | `false` | 仅严格等于小写 `true` 时启用 HTTPS |
| `web_cert_file` / `web_key_file` | 空 | 证书 / 私钥路径（相对工作目录）；开启 SSL 但文件缺失时启动失败 |
| `log_level` / `log_path` | `3` / 空 | 原版字段保留，仅用于 Dashboard 回显（本版本不落盘日志文件） |
| `client_limit` | `0` | 客户端数量上限（0 = 不限） |
| `vip` | `true` | 授权开关（控制 oss 相关下载分支） |
| `ip_limit` | `false` | 开启后隧道/数据面校验来源 IP 是否已在 `rgst` 登记且未过期 |
| `p2p_ip` / `p2p_port` | 空 | `p2pm` 命令下发给客户端的 P2P 地址 |
| `dingding_access_token` / `dingding_key_word` / `wx_key` | 空 | 钉钉 / 企业微信通知配置，可在面板 Setting 页在线修改 |

> `web_basic_auth` 与 `web_open_ssl` 在启动时读取，修改后需重启生效。

---

## 运行时目录

首次启动会在工作目录下自动创建：

| 路径 | 说明 |
|---|---|
| `db/data.db` | SQLite 状态库（`clients` / `listeners` / `tunnels` / `hosts` 四张表，WAL 模式）；首次启动若存在旧 `data/state.json` 会自动迁移 |
| `download/<clientID>/` | `DownloadToServer` 等下载到服务端的文件 |
| `screenshot/<clientID>/` | 截图 RPC 落盘目录 |
| `plugins/` | 插件目录（`Runner.List` / `Upload` / `RunPlugin` 读取 `./plugins`，**需手动创建**） |

---

## 功能说明

### 认证与 Web 服务

- JWT 认证：`Token` 请求头或 `?token=` 查询参数（同时存在时请求头优先）
- 前端静态路由、缓存头、`If-Modified-Since` 304、404 行为与 `/app.config.js` 动态标题按原版行为实现
- 可选 HTTP Basic（保护 `/` 与 4 个顶层文件，`/assets`、`/resource`、`/api` 不受保护）
- 可选 HTTPS（`web_open_ssl` + 证书配置）
- 内嵌前端含扩展补丁 `assets/own_patch.js`：隧道新建/编辑抽屉补充「流量配额限制」「客户端限速」「客户端最大连接数」字段（联动 `/api/client/setlimit`），p2p / secret 隧道行提供「接入提示」浮层与命令模板一键复制

### Listener 传输层

| Mode | 说明 |
|---|---|
| `tcp` | 原始 TCP + AES-256-GCM 加密流 |
| `ws` | HTTP Upgrade 后走加密流；含探针诱饵与下载响应 |
| `kcp` | UDP + KCP + AES-256 + FEC 150/3 |
| `dns` / `doh` / `dot` | KCP over DNS（UDP / HTTPS DoH / TLS DoT），同一端口应答 |
| `oss` | 通过对象存储轮询模拟 PacketConn，再走 KCP |

Listener HTTP 端点支持：`GET /?key=` 加密配置下发、`GET /?a=&h=&t=&p=&encode=&stage=` 下载载荷、一键脚本 `/slt /slw /slk /swt /sww /swk`、WebSocket 升级与探针诱饵响应、`/?key=` 等。

### 客户端管理

- 上线注册（`conf` / `main` / `chan` 握手与 mux 多路复用）、心跳、在线状态、备注、流量统计与限速
- `Client.Add`：服务端主动拨号正向 listen 载荷，支持 `tp=tcp/ws/kcp`、`wss`（跳过证书校验）、HTTP CONNECT / SOCKS5（含 RFC 1929 账号密码）代理、eBPF 5 字节敲门探针

### 远程操作

- **文件管理**：磁盘列表、`ls` / `cat` / `edit` / `mv` / `rm` / `rmlist` / `mkdir` / `touch` / `modifytime` / `wget` / `upload` / 上传下载与对象存储上传（OSS）
- **终端**：非交互 Shell（`Terminal.Shell`）、交互式终端（`Terminal.Ws`，Windows ConPTY / Linux PTY，GBK↔UTF-8 自适应）
- **屏幕**：`Screenshot.Get` 单帧截图、`Screen.Ws` 实时屏幕流（gzip-JPEG 逐帧）与鼠标键盘控制注入
- **插件**：`Runner.List / Upload / RunPlugin`（Linux ELF / `.so` 预加载，Windows Donut 注入宿主进程）
- **服务管理**：`Install.Install / Remove`（Linux systemd / Windows 服务）
- 客户端下载到服务端 / 服务端下载到客户端 / 浏览器下载，实时进度查询

### 隧道与代理

- `tcp` / `udp` / `socks5` / `http` 本地监听，经 chan mux 转发
- 支持 `LocalProxy` 直连、`secret` 数据面、`p2p` 协调、`ip_limit` 来源 IP 校验

### 载荷生成（DownloadController）

| 接口 | 产物 |
|---|---|
| `Stageless` | 独立可执行/二进制载荷（tcp/ws/kcp/dns/oss × 8 平台） |
| `Stage` | 小体积加载器 + Stage 模板（Windows PIC / Linux memfd / Darwin） |
| `Shellcode` | `.bin` / `.c` / `.raw.txt` / 双模式 `.exe` |
| `Dll` / `ListenDll` | Windows c-shared DLL 及加载器 `script/dllLoader.go` |
| `Listen` | 正向 listen 模式载荷，可附加 eBPF 敲门模板 |

支持 `upx=true` 压缩与特征擦除、`encode` 编码开关、配置区填充（`vkey` / `salt` / `d` / `h` / `proxy` 等）与一键上线脚本。

---

## 载荷模板机制

- **模板命名**：`stageless/{mode}_{platform}`、`dll/{mode}_{platform}`、`stage/{mode}_{platform}`、`shellcode/{mode}_{arch}`、`script/linux.sh`、`script/windows.bat`、`script/dllLoader.go`、`bin/upx_linux_amd64`
- **平台**：`linux_amd64`、`linux_i386`、`linux_arm`、`linux_arm64`、`darwin_amd64`、`darwin_arm64`、`windows_amd64`、`windows_i386`
- **配置区**：每个模板内含且仅含一处 20480 字节的 `0x19` 占位区；下载或 Stage 生成时由服务端替换为 `16 字节 MD5(vkey) + AES-128-CBC(JSON)`（`MD5(vkey)` 同时作为 key 与 IV，右侧 `\0` 补齐），客户端启动时解密：

  ```json
  {"server":"host:port","type":"tcp","vkey":"...","proxy":"","salt":"...","l":false,"e":false,"d":30,"h":10}
  ```

- **Stage 占位**：32 字节主机占位（`01*4, 09*4, 03*4, 04*4 … 08*4` 共 8 组）+ 2 字节端口占位 `d9 03`（大端端口），编译产物中各恰好出现 1 次
- **编码流**：Stage / Shellcode 下发的载荷整体按字节 `XOR 0x99`

---

## 载荷源码 agent/

`agent/` 是独立 Go 模块（`module core`，Go 1.20，**零第三方依赖**），源码即模板生成器：编译出的二进制内嵌 20480 字节配置占位区，由服务端填配置后直接下发。

**已实现能力**

- 传输：`tcp` / `ws`（wss）/ `kcp`（FEC + 兼容原版 padding 策略）/ `dns` / `doh` / `dot` / `oss`；HTTP CONNECT / SOCKS5 代理
- 反向接入与正向 listen 模式（`l=true`，含 eBPF XDP 敲门 `ebpf_{tcp,ws}_linux_{amd64,arm64}`）
- 文件管理全套 RPC、非交互 Shell、交互式终端（Linux PTY / Windows ConPTY）、截图（Windows GDI / Linux X11）、屏幕监控与键鼠控制注入、插件运行、服务安装/卸载、OSS 上传
- 模板形态：stageless、Stage（Linux memfd 内存执行 / Windows PIC / Darwin PIC）、Windows Shellcode、Windows DLL、双模式 RDI `.exe`

**构建**

```bash
cd agent
make linux-amd64        # dist/stageless/{tcp,ws,kcp,dns,doh,dot,oss}_linux_amd64
make windows-amd64      # dist/stageless/*_windows_amd64.exe
make windows-386        # dist/stageless/*_windows_i386.exe
make stage              # 需 gcc + mingw-w64
make dll                # 需 CGO + mingw-w64
make shellcode          # 需 nasm + python3
make test
```

**全量模板一键构建**（91 个模板 + manifest，与原版模板清单 1:1 对应）：

```bash
python3 agent/scripts/build_own_assets.py --agent-dir agent --out own_assets --work /tmp/own_assets_work
```

> 默认构建会启用 AST 字符串字面量加密（`scripts/strcrypt`）、符号擦除与 buildinfo 清理，可通过 `--no-strcrypt` 关闭（仅调试用）。
>
> 关于 `doh` / `dot` 模板：构建脚本产出的 91 个模板沿用原版清单（`tcp/ws/kcp/dns/oss`）；如需 `doh` / `dot` 监听器下载模板，可额外把对应平台的 `dns_*`（或重新以 `-tags proto_dns` 构建的二进制）复制命名为 `stageless/doh_{platform}`、`stageless/dot_{platform}` 放入模板目录。

更多细节（协议字段、各载荷机制还原、验收矩阵、已知边界）见 [OWN_PAYLOAD.md](OWN_PAYLOAD.md) 与 [agent/README.md](agent/README.md)。

---

## 目录结构

```
.
├── cmd/
│   └── vshell/                # 服务端入口
├── internal/
│   ├── server/                # 服务端实现：路由/handler、传输层、隧道、载荷、认证等（含 *_test.go）
│   └── resources/             # 内嵌资源
│       ├── web/               # Web 管理端静态资源（222 个文件，含扩展补丁 assets/own_patch.js）
│       ├── menu_gen.json      # 菜单数据
│       ├── beego_404.html     # 404 页面
│       ├── gbk_table.bin      # GBK↔UTF-8 映射表
│       └── plugin_loader_*.bin# 插件 Donut loader 模板
├── conf/
│   └── setting.conf           # 默认配置
├── agent/                     # 载荷模板源码（独立 Go 模块，详见 agent/README.md）
│   ├── cmd/                   # 入口：vshell-agent / vshell-agent-dll / corebin / corebin-dll
│   ├── internal/agent/        # 传输、mux、RPC、截屏、屏幕控制、插件、服务等实现
│   ├── stage/                 # C 语言 Stage 加载器（Linux memfd / Windows）
│   ├── shellcode/             # NASM PIC 加载器与模板生成脚本
│   ├── loader/                # RDI 双模式 PE 加载器
│   ├── ebpf/                  # XDP 敲门 BPF 源码
│   ├── scripts/               # build_own_assets.py / make_dual_pe.py / strcrypt 等
│   └── tools/                 # checktmpl / fillcfg 开发工具
├── assets/
│   └── .gitkeep               # 模板目录占位（assets/embed_fs/ 或 own_assets/ 被 .gitignore 忽略）
├── docs/screenshots/          # README 界面截图
├── OWN_PAYLOAD.md             # 全载荷模板构建与说明
├── LICENSE                    # MIT License（覆盖本项目自有代码）
├── NOTICE.md                  # 许可范围说明（第三方代码 / 原版衍生素材）
├── Makefile
├── go.mod / go.sum
└── README.md
```

---

## 与原版的差异

整体行为与原版 4.9.3 逐项对齐（认证/路由/接口响应/模板输出/传输协议），仅有以下**有意差异**（均为修复或更安全的处理）：

1. **Listener `GET /?key=` 且 `encode=true`、`xor_byte=""`**：原版写完响应头后数组越界导致进程崩溃；重建版仅发送响应头后断开连接，进程保持存活。
2. **`Client.Add` 空参数 / 不支持的 `tp`**：原版直接 panic 返回 HTTP 500；重建版返回错误包络或明确错误信息。
3. **KCP FEC 丢包恢复**：原版 encoder 不清 `shardCache` 尾部残留，变长分片丢包时 RS 恢复必错；重建版清零 padding，并在 decoder 侧兼容原版 agent 的残留模型。该修复使 server→agent 方向的 parity 字节与原版不再逐字节一致。

> 协议层与原版 4.9.3 保持互通：原版客户端可接入重建版服务端，模板也可接入原版服务端。

---

## 已知限制与验证范围

- **模板资源包不随仓库分发**：原版预编译载荷包（约 442 MB）已被 `.gitignore` 忽略；请使用 `own_assets/`（构建）或自备 `assets/embed_fs/`。
- **前端静态资源来源**：`internal/resources/web/` 为原版 4.9.3 内嵌的管理端静态资源（222 个文件，约 5.1 MB；额外包含扩展补丁 `assets/own_patch.js`），仅用于保持管理界面与接口行为一致；如涉及第三方版权，请自行替换或删除。其余服务端 Go 代码、 agent 源码与脚本均为本仓库独立实现。
- **验证覆盖**：
  - Linux（amd64 / i386 / arm / arm64）与 Windows（amd64 / i386）：stageless、Stage、Shellcode、DLL、listen、eBPF、dns/doh/dot/oss、终端、截屏、屏幕控制、插件等均已真机/模拟环境验证；
  - **Darwin 模板**：交叉编译与结构/占位校验通过，无 macOS 真机，未做运行验证；
  - **Windows 的 doh/dot 模板**：需导入自签根证书或公网 DoH/DoT 拓扑，未做真机验证；
  - **Windows 服务安装成功路径**：需管理员权限，未实测成功路径（错误文案已对齐）；
  - **.NET 插件**：走与普通插件相同的 Donut 注入路径，未单独真机验证。
- **`p2p` 隧道**：服务端 `p2pm` / P2P 协调与 `secret` 数据面已实现；客户端侧 P2P 打洞仅做基础探测/转发，未完整复刻原版 NAT 状态机。

---

## 开发与测试

```bash
# 服务端
go test ./...          # 全部通过

#  agent 源码
cd agent
go test ./...          # 注：TestWindowsInputCursor 依赖显示器 DPI（100% 缩放下通过；150% 等非整数缩放下测试取到的逻辑分辨率与实现切换 DPI-aware 后的物理分辨率不一致，会误报）
```

- 服务端单元测试位于 `internal/server/*_test.go`，覆盖 SQLite 存储、KCP FEC / 端到端、GBK 流、Donut 载荷生成等。
- agent 单元测试位于 `agent/internal/agent/*_test.go`，覆盖配置解密、mux、DNS/OSS 传输、listen 状态机、终端 PTY、键鼠映射与坐标缩放、隧道等。

---

## 相关文档

- [OWN_PAYLOAD.md](OWN_PAYLOAD.md)：全载荷模板（`own_assets/`）的构建方式、各载荷底层机制还原与验证矩阵
- [agent/README.md](agent/README.md)：载荷源码的协议细节、模块说明与验证记录

---

## 致谢与第三方代码

本项目在保持「纯 Go、无 cgo」的前提下移植了少量上游开源代码，并在文件头保留了原始许可证声明：

- [xtaci/kcp-go](https://github.com/xtaci/kcp-go)（MIT License）：`internal/server/kcp_core.go`、`kcp_fec.go`、`kcp_autotune.go` 及 `agent/` 下对应的 KCP 客户端实现，按上游 v5.6.16 / v5.6.30 行为移植
- [Binject/go-donut](https://github.com/Binject/go-donut)（BSD-3-Clause）：`internal/server/donut.go` 中 Donut 插件载荷的结构与加密算法
- 其余 Go 代码、 agent 源码、C/汇编 Stage 与构建脚本均为本仓库独立实现

---

## 许可

- 本项目**自有代码**（服务端 Go 实现、`agent/` 载荷源码、构建脚本与文档）采用 [MIT License](LICENSE)
- 仓库内移植的第三方开源代码保留原许可（见上方「致谢与第三方代码」）
- 仓库内引用的**原版衍生素材**（前端静态资源、测试样本等）不适用 MIT，著作权归原权利人，仅作兼容性研究引用 —— 详见 [NOTICE.md](NOTICE.md)

---

## 免责声明

本项目按「现状」提供，不附带任何明示或暗示的担保。项目仅面向**已获得明确授权的安全测试、教学研究、靶场复现与防御检测**场景。任何未获授权的使用、传播或攻击行为均与本项目作者无关，使用者需自行承担全部法律责任。部署前请务必修改默认口令、开启 HTTPS 与 Basic 认证，并置于可信网络边界内。