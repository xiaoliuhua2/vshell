# 许可范围说明（NOTICE）

本项目是对闭源软件 VShell 4.9.3 服务端行为的独立重写实现，非官方版本，与原作者无关，
仅用于已获授权的安全研究、教学与防御检测。

## 1. 本项目自有代码

除下方列出的内容外，本仓库中的 Go 源码（`internal/`、`cmd/`）、`agent/` 载荷源码、
构建脚本与文档由 xiaoliuhua2 编写，采用 MIT License（见 [LICENSE](LICENSE)）。

## 2. 第三方开源代码（保留原许可）

- **xtaci/kcp-go**（MIT License, Copyright (c) 2015 xtaci）：
  `internal/server/kcp_core.go`、`kcp_fec.go`、`kcp_autotune.go` 及 `agent/` 下对应的 KCP 客户端实现
- **Binject/go-donut**（BSD-3-Clause）：`internal/server/donut.go` 参考实现

以上文件头均保留了原始许可证声明。

## 3. 原版软件衍生素材（不适用 MIT）

为保持管理端界面与协议行为一致，仓库包含以下来自原版 VShell 4.9.3 的静态资源 / 测试样本，
其著作权归原权利人所有，本仓库仅出于兼容性研究目的引用，不随 MIT 许可授予：

- `internal/resources/web/`（原版 Web 管理端静态资源；自研扩展补丁 `assets/own_patch.js` 除外）
- `internal/resources/menu_gen.json`
- `internal/resources/beego_404.html`
- `internal/resources/gbk_table.bin`
- `internal/resources/plugin_loader_amd64.bin`
- `internal/resources/plugin_loader_386.bin`
- `internal/server/testdata/wincap/`

如权利人认为引用不当，可联系删除；使用者也应自行准备合法来源的对应素材。