# 选择浏览器 preset

用户应通过 `lkrequest::preset` 中的完整 `ClientPreset` 选择浏览器，而不是分别拼接 TLS、H2 和 H3 profile。完整 preset 同时携带协议 profile、header order、协议选择策略和会话缓存分区策略；浏览器请求头的值由应用显式设置。

`Cookie` 头的顺序不来自 preset：内置 preset 的 `cookie_order` 都是 `None`，顺序由 Session 的 cookie jar 按 Chrome 规则决定（path 长的在前，长度相同则先创建的在前）。需要固定某几个 cookie 的位置时，用 `Client`、`Session` 或请求级的 `cookie_order()` 显式指定，未列出的 cookie 仍按上述规则排在其后。详见[请求配置](requests/#cookie)。

## 当前公共 preset 名称

外部 JSON preset 的加载、导出、校验及 FFI 入口见 [Loading Profile Bundles](loading-profiles.md)。完整文件使用 v2 格式；旧配置快照需要显式补齐运行策略后迁移。

默认浏览器版本为 Chrome 155。Rust 默认客户端提供 TLS/H2，完整
`chrome_155()` preset 在启用 `quic-h3` 时附带 QUIC/H3。FFI 默认构造器、
未指定 preset 的 builder 和 `default` alias 均选择完整 `chrome_155` preset。
需要维持旧版本时显式指定 `chrome_144`。

0.3.1 提供 22 个完整 preset；各系列最新版本分别为 Chrome 159、Firefox 156 和 Safari 26.2：

- Chrome：`chrome_131`、`chrome_144`–`chrome_159`；
- Firefox：`firefox_133`、`firefox_147`、`firefox_156`；
- Safari：`safari_18`、`safari_26`。

该列表表示 API 中可以构造完整 preset，不等同于每个平台、每一协议层都具有同等级的最新抓包证据。逐层证据见 [Preset 支持与验证矩阵](../reference/presets.md)。

| 需求 | 选择 | 协议范围 |
|---|---|---|
| Chrome 154 | `chrome_154` | TLS/H2；启用 `quic-h3` 后可用 QUIC/H3，H3 SETTINGS 继承 Chrome 153 |
| Chrome 155 | `chrome_155` | Windows 155.0.8059.40 的 TLS/H2 与 QUIC/H3 均有直接公网抓包证据 |
| Chrome 156 | `chrome_156` | Windows 156.0.8078.48 的新连接 TLS/H2/QUIC/H3 已抓包；传输及响应边界策略继承 155 |
| Chrome 157 | `chrome_157` | Windows 157.0.8103.39 的新连接 TLS/H2/QUIC/H3 已抓包；稳定字段与 156 一致，行为边界策略继承 156 |
| Chrome 158 | `chrome_158` | Windows 158.0.8127.37 的公网 TLS/H2/QUIC/H3 已抓包并返回 200；稳定字段与 157 一致，行为边界策略继承 157 |
| Chrome 159 | `chrome_159` | Windows 159.0.8154.59 的新连接 TLS/H2/QUIC/H3 已抓包，导航稳定字段与 157 一致 |
| Firefox 156 | `firefox_156` | TLS/H2；不提供 QUIC/H3 profile |
| Safari 26.2 | `safari_26` | TLS/H2；TLS 有 BrowserLeaks 校准证据，H2 为 fixture 覆盖，不提供 QUIC/H3 profile |

Chrome 154.0.8037.58 与 Firefox 156.0.1 的采集平台均为 Windows。启用 `quic-h3` 不会为 Firefox 或 Safari preset 增加缺失的 QUIC/H3 配置。

## 显式固定版本

```rust
use lkrequest::Client;

let client = Client::builder()
    .preset(lkrequest::preset::chrome_159())
    .build();
```

这会显式选择 Chrome 159；省略 `.preset(...)` 时仍使用 Chrome 155。Chrome 156、157 已在 0.2.5 中提供。

不要使用“最新 Chrome”作为不可审计的运行时概念。升级 preset 时应作为显式代码改动，并重新验证目标平台、TLS、H2，以及启用 H3 时的 QUIC/H3 层。

Firefox 156 示例：

```rust
use lkrequest::Client;

let client = Client::builder()
    .preset(lkrequest::preset::firefox_156())
    .default_header(
        "user-agent",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:156.0) Gecko/20100101 Firefox/156.0",
    )
    .build();
let session = client.session().http2_only().build();
```

这里显式要求 H2；不设置 `http2_only()` 时仍可按该 preset 的协议策略使用 H1/H2。

Safari 26.2 使用 `lkrequest::preset::safari_26()`。函数名中的 `26` 对应当前校准的 26.2；Rust 不提供 `safari_26_2()`。Firefox 与 Safari 的完整 preset 都没有 QUIC/H3 profile，启用 `quic-h3` feature 不会补出对应浏览器的 H3 指纹。

## FFI 名称

`lk_client_builder_set_preset(builder, "chrome_158")`、
`lk_client_builder_set_preset(builder, "chrome_159")`、
`lk_client_builder_set_preset(builder, "firefox_156")` 和
`lk_client_builder_set_preset(builder, "safari_26")` 使用与 Rust 函数相同的规范名称。
FFI 另外接受 `default`（Chrome 155）和 `safari_26_2`（Safari 26.2）alias。
`lk_preset_list_json` 列出加载的库实际提供的 preset；`lk_preset_get_detail_json` 返回指定规范名称的配置。
已发布的旧版本不一定包含本页的新 preset，绑定调用方应按实际库版本查询。

## User-Agent 与 preset

preset 不会自动填充 `User-Agent`、Client Hints 或 `Accept-Language`。通过 `default_header()` 或请求级 headers 设置这些值时，应与浏览器版本、平台和请求上下文保持一致。只设置 TLS profile 或 User-Agent 都不等于完整浏览器指纹。

Chrome 155.0.8059.40 的 Windows 导航抓包使用 `Chrome/155.0.0.0`，
`sec-ch-ua` 为 `"Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24"`。
其导航 `Accept` 为
`text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7`。
这些值来自该构建的导航上下文；升级已显式配置的应用请求头时，应同时核对它们。

Chrome 156.0.8078.48 的 Windows 导航抓包使用 `Chrome/156.0.0.0`，
`sec-ch-ua` 为 `"Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156"`，
导航 `Accept` 与上述 155 样本相同。使用 `chrome_156()` 时仍需显式设置这些请求头；默认 preset 继续使用 155。

Chrome 157.0.8103.39 的 Windows 导航使用 `Chrome/157.0.0.0`，
`sec-ch-ua` 为 `"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"`。
导航 `Accept` 与 156 样本相同。`chrome_157()` 的请求头值仍由调用方显式设置。

Chrome 158.0.8127.37 的 Windows 导航使用 `Chrome/158.0.0.0`，
`sec-ch-ua` 为 `"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"`。
导航 `Accept` 与 157 样本相同。`chrome_158()` 仍不自动注入这些请求头值。

Chrome 159.0.8154.59 的 Windows 导航使用 `Chrome/159.0.0.0`。本次 H2 和
H3 采集的 `sec-ch-ua` 为 `"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"`。
`chrome_159()` 的请求头值由调用方设置。

如果目标要求自定义 User-Agent，应把它视为一个新的组合配置，并记录：

- 使用的 preset；
- 覆盖的 headers；
- header 发送顺序；
- 目标平台与浏览器版本；
- 实际抓包或回显验证结果。

## 真实 preset 与 randomization

- 不启用 randomization：保持 preset 定义的浏览器身份。
- extension-order jitter：仍基于真实 preset，但 JA3 等顺序敏感摘要可能变化。
- `synthetic-fp` 的 recombine/full：生成不对应任何真实浏览器的组合，仅适用于合成指纹研究。

合成模式不能用来宣称“模拟某个 Chrome 版本”，也不应对依赖 allowlist 的目标默认启用。

## 升级检查清单

1. 确认新 preset 在 `lkrequest::preset` 中存在。
2. 确认应用所需 feature，尤其是 `quic-h3`。
3. 对固定公开目标进行请求级验证。
4. 对 TLS/H2/H3 有序字段或 packet bytes 做离线比较。
5. 检查 headers 与协议选择是否同步变化；如果应用显式设置过 `cookie_order()`，确认它仍与目标站点的 cookie 名一致。
6. 保留旧版本回退路径，不要在同一部署中静默替换全部身份。
