# FastPassword（花密）

一个 **可推导、不存储** 的密码生成器，Windows 桌面版（当前为 **Rust + CPUI** 实现）。

你只需要记住一个「记忆密码」；每个站点用「区分代号 + 账号 + 参数」推导出各自的密码。
程序不联网、不上传、不保存任何站点密码——它只保存可选的账号清单参数，密码每次现算。

> 思路源自 [kenmick/FlowerPassword](https://github.com/kenmick/FlowerPassword)（花密），
> 但**算法完全不同、不兼容**：本项目用 Argon2id 重做了派生，并增加了加密清单、备份密钥恢复等能力。

---

## 目录结构

| 路径 | 说明 |
|---|---|
| `_rust/` | Rust 工作区：`fp-core`（算法/加密）、`fp-storage`（SQLite 保险库）、`fp-cli`（命令行 `fp.exe`）、`fp-app`（桌面版 `FastPassword.exe`） |
| `_cpui-src/` | 本地 CPUI 框架源码（`fp-app` 通过相对路径依赖） |
| `docs/` | 跨语言通用的算法规范、稳定性契约与使用说明 |
| `reference/` | 早期第三方参考实现（本地对照用，不参与构建） |
| `启动.bat` | 一键启动桌面版（若尚未编译会自动执行 release 构建） |

## 算法与安全要点

| 环节 | 做法 |
|---|---|
| 密码派生 | **Argon2id**（64 MiB / t=3 / p=1 / v0x13，32 字节输出） |
| 派生 salt | `SHA256("FastPassword/v2" ‖ 代号 ‖ 账号 ‖ 长度 ‖ 字符集 ‖ 严格标志)`，文本先做 NFC 规范化，拒绝 NUL |
| 编码 | 32 字节大整数 → Base-62 或 Base-70；严格模式保证大小写与数字（70 档含符号），最多重试 17 次 |
| 保险库解锁密钥 | Argon2id 同参数 → 经 HKDF-SHA256 分离「校验钥匙」与「清单钥匙」 |
| 清单加密 | AES-256-GCM（随机 12 字节 nonce），AAD 绑定数据库行 `Guid` |
| 备份密钥 | 160 bit CSPRNG 随机数（Crockford Base32，8×4 位）→ HKDF 派生 KEK 包裹记忆密码；支持重新生成，旧密钥立即对当前库失效 |

桌面端防护：复制秘密时写入 Win+V 历史 / 云剪贴板排除格式、倒计时自动清除、防截屏（`WDA_EXCLUDEFROMCAPTURE`）、失焦自动隐藏、隐藏后自动锁定、启动与自检失败时阻断派生、单实例运行。

## 构建、测试与运行

需要 Rust 工具链（cargo）。在仓库根目录执行：

```bat
cd _rust
cargo test --workspace
cargo build --release -p fp-app -p fp-cli
```

产物位置：

- 桌面版：`_rust\target\release\FastPassword.exe`
- 命令行：`_rust\target\release\fp.exe`

也可以直接双击根目录的 **`启动.bat`** 启动桌面版。运行数据保存在可执行文件旁的 `<exe目录>\data\`（`fastpassword.db`、`settings.json` 等）。

## 历史说明

早期 .NET 10 + WinUI 3（C#）版本已从工作区移除（Git 初始提交 `cc4511d` 中仍有历史存档）。旧 C# 版创建的保险库文件格式与 Rust 版保持一致，可直接打开。
