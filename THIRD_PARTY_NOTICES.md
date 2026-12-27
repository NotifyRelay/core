# 第三方作品与许可证

`notify-relay-core` 的 NotifyRelay 自有源码以 `AGPL-3.0-only` 发布。

## 嵌套子模块

 - `third_party/MiPlayOut`（仓库 `MiPlayOut`）：`GPL-3.0-only`，许可证见该目录 `LICENSE`。
 - `third_party/MiPlayOn`（仓库 `MiPlayOn`）：`AGPL-3.0-only`，许可证见该目录 `LICENSE`，第三方声明见该目录 `THIRD_PARTY_NOTICES.md`。

AGPL-3.0-only 与 GPL-3.0-only 组件按 AGPLv3 第 13 条与 GPLv3 的兼容组合分发，子模块源码保留各自许可证。

## Rust 依赖

`rusty_aac` 2.3.1 按 Apache-2.0 分发。其余依赖以 `Cargo.lock` 和各 crate 元数据为准。
