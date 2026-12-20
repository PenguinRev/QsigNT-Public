# QsigNT Public

<div align="center">
  <img width="250" height="250" alt="The Little Notary" src="https://github.com/user-attachments/assets/e9060432-6d9e-4fd5-a5a1-a42ffe9fcf48" />

  [![Build Status](https://github.com/PenguinRev/QsigNT-Public/actions/workflows/build.yml/badge.svg)](https://github.com/PenguinRev/QsigNT-Public/actions/workflows/build.yml)
  [![Release](https://img.shields.io/github/v/release/PenguinRev/QsigNT-Public?color=blue)](https://github.com/PenguinRev/QsigNT-Public/releases)
  [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
  [![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows%20%7C%20x86__64%20%7C%20aarch64-lightgrey)](https://github.com/PenguinRev/QsigNT-Public)
</div>

---

*Every letter deserves its own seal.*

在某个繁忙的数字邮局里，有一位负责盖章的小企鹅。

它不负责收信，也不负责送信。它只做一件事：

**为每一份经过的信件，留下正确的印记。**

QsigNT 是这个小邮局的独立印章服务。它通过加载指定的原生组件，在独立进程中调用内部签名例程，并通过 HTTP 提供服务。

无需启动完整的桌面客户端，也无需建立交互式登录会话。

## A Note Before Departure

本项目不附带任何版本对应的地址清单。

每位邮差需要自行准备与目标版本匹配的 `manifest.json`。

## The Native Core

内核已抽为独立子模块 `qsigntcore`，位于 `third_party/qsigntcore`。
本仓库只保留命令行、HTTP 服务与日志；内核失败通过 C ABI 返回错误文本。

首次克隆后初始化子模块：

```bash
git submodule update --init --recursive
```

CMake 以 `add_subdirectory` 方式链接内核（目标 `qsigntcore`，别名 `qsignt::core`）。
如需指向别处的内核源码，可传 `-DQSIGNTCORE_SOURCE_DIR=<path>`。

见[`https://github.com/PenguinRev/QsigNTCore`](https://github.com/PenguinRev/QsigNTCore)

## Building the Post Office

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

产物位于 `build/qsignt`。

另一张柜台：

```bash
cmake -B build-win -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-mingw64.cmake
cmake --build build-win -j
```

产物位于 `build-win/qsignt.exe`。

构建环境要求：

- GCC 9+ / Clang 10+
- CMake 3.16+
- Runtime: `libdl`、`libpthread`

## The Archive

每个版本都有自己的档案柜：

```text
versions/<build>/
  wrapper.node
  manifest.json
```

其中：

- `wrapper.node`：对应版本的原生组件。
- `manifest.json`：该版本的内部地址与运行参数记录。

原生组件可从目标桌面客户端的资源目录取得。Linux 环境下通常位于：

```text
<client-install-dir>/resources/app/
```

Windows 下柜门开在同一处；有些同伴并不住在同一格。

### Manifest

| Field | Required | Description |
|---|---|---|
| `name` | No | 档案标识，仅用于日志 |
| `platform` | No | 响应中的平台标识，`Linux` 或 `Windows`，默认 `Linux` |
| `version` | No | 版本标识，例如 `3.2.35-54395` |
| `wrapper` | No | 原生组件文件名，默认 `wrapper.node` |
| `offset` | **Yes** | 签名函数 VA，不能为 0 |
| `init` | No | 上下文初始化函数 VA |
| `sign_bytes` | No | 预期签名长度，仅作参考 |
| `qua` | No | 版本标识，启用 `send-extra` 时注入 init |
| `extra` | No | 兜底用的 extra 十六进制串 |
| `verified` | No | 是否经过实际验证 |

**关于地址：**

这里记录的是虚拟地址（VA），而不是文件偏移或调用点地址。

同一份原生组件可以使用相同的地址记录；更换 build 后必须重新定位。

`qua` 的平台段与档案所在平台一致。

## Opening the Service

```bash
./build/qsignt --version-dir versions/54395 --port 8080
```

服务启动时会先执行一次签名自检。如果得到的签名长度为 0，程序将直接退出。

### Command Line

| Argument | Default | Description |
|---|---|---|
| `--version-dir` | `versions/example` | 档案目录 |
| `--host` | `0.0.0.0` | 监听地址 |
| `--port` | `8080` | 监听端口 |
| `--token` | Empty | 设置后要求 Bearer Authorization，只作用于 V2 |
| `--send-extra` | Disabled | 控制初始化阶段的额外上下文注入 |
| `--compat-v1` | Disabled | 启用 Lagrange V1 的 `/api/sign` 接口 |
| `--strict-v1` | Disabled | V1 的 `/api/sign/<版本>` 要求 build 号命中，需配合 `--compat-v1` |

建议启用 `--send-extra`。如果不清楚其用途，请保持默认建议配置。

### Runtime Dependencies

如果启动时提示缺少 `libbugly.so`、`libvips-cpp.so.42` 等动态库，请将原生组件的资源目录加入库搜索路径：

```bash
export LD_LIBRARY_PATH=<client-resource-dir>/sharp-lib:<client-resource-dir>:$LD_LIBRARY_PATH
```

Windows 下不必设置这一条，同伴由服务自己去找。

## The Stamp Interface

### POST `/api/sign/sec-sign`（Milky / V2）

Content-Type: `application/json`

```json
{
  "uin": 10001,
  "command": "wtlogin.trans_emp",
  "seq": 1,
  "body": "00",
  "guid": "aabbccdd",
  "qua": "V1_LNX_NQ_3.2.35_54395_GW_B"
}
```

响应示例：

```json
{
  "code": 0,
  "message": "",
  "value": {
    "sec_sign": "DA62FF92...",
    "sec_token": "",
    "sec_extra": "..."
  }
}
```

字段说明：

- `body`：待签数据的十六进制字符串。
- `uin`：账号 uin，数字或字符串都收；缺省或空串时内核按 `"0"` 处理。
- `qua`：请求中的版本标识。
- 当请求中的 `qua` 与 manifest 不一致时，响应会附带 `warning`，但仍会正常返回签名。

如果启用了 `--token`，请求必须携带：

```http
Authorization: Bearer <token>
```

### POST `/api/sign`（Lagrange V1）

需 `--compat-v1` 才注册，默认不开。

```json
{"cmd": "wtlogin.trans_emp", "seq": 1, "src": "00"}
```

```json
{"value": {"sign": "DA62FF92...", "token": "", "extra": "..."}}
```

- `src`：十六进制串，大小写都收；`seq` 超出 `int` 范围截到上限。
- 没有 `qua` 与 `uin`：分别由 manifest 与内核兜底。
- 失败用状态码表达：400 参数问题，500 签名失败。

`POST /api/sign/<版本>` 默认宽松，版本段不参与校验；加 `--strict-v1` 才要求命中 build 号，`<build>`、`<version>-<build>`、整串 QUA 均可，只给 `<version>` 直接 400。

V1 客户端不带 `Authorization`，这条路由不校验 token，`--token` 只作用于 V2。默认关闭，打开即无鉴权入口，别直接暴露公网。

### Integration

本服务可作为外部消息适配层的签名后端使用。

V2（Milky）填写服务的基础 URL 即可，无需附加接口路径：

```text
http://127.0.0.1:8080
```

具体接口路径由调用方负责处理。

V1 填的是完整地址，要带上 `/api/sign`：

```text
http://127.0.0.1:8080/api/sign
```

### GET `/health`

用于查看服务运行状态与累计调用次数。

## A Few Notes About the Seal

### `extra`

`extra` 由 `sign` 在初始化上下文后产生。

当 `--send-extra` 关闭时，`init` 收到的是空字符串。对于支持该机制的新版本，建议启用此选项。

### `token`

`token` 通常由登录态派生。

由于本服务运行于独立进程，不持有交互式登录态，因此该字段始终为空。

## Disclaimer

本项目面向协议研究、互操作性验证及自有服务集成。

使用者应自行确认目标二进制组件的使用权限，并遵守适用法律、相关服务条款及第三方知识产权要求。

The post office takes no responsibility for letters sent without permission.

---

**MIT License**

点击[这里(1132696493)](https://qm.qq.com/q/5cbRx7kQ6c)加入邮局
