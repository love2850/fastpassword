# FastPassword · Rust 工作区

项目的当前主实现（Rust + CPUI），保险库文件格式与早期 .NET 版 `fastpassword.db` 保持兼容。

| crate | 说明 |
|---|---|
| `fp-core` | 派生算法 / 保险库加密 / 恢复密钥 / 强度 / 自检（冻结向量验收） |
| `fp-storage` | SQLite 保险库（rusqlite）：WAL、逐行 AES-GCM、坏行计数告警、NFC 查重 |
| `fp-cli` | 命令行 `fp`：`derive` / `strength` / `selfcheck` / `vault create|list`（秘密推荐 `--master -` 从标准输入传入） |
| `fp-app` | 桌面版（CPUI 0.4，CPU 渲染，无 WebView / 无 .NET 运行时），产物 `target/release/FastPassword.exe` |

## 构建与运行

```bat
cd /d "E:\AI Data\Project\fastpassword\_rust"
cargo test --workspace
cargo build --release -p fp-app
cargo run --release -p fp-app
```

也可直接在仓库根目录双击 `启动.bat`（未编译时会先自动构建）。

数据目录是 `<exe 目录>\data\`：`fastpassword.db`、`settings.json`、`selfcheck.json`、`logs\app.log`。

## 开发辅助目录

- `_app_test\`：CPUI 版界面冒烟测试脚本与截图工具（`uihelper.py` / `act.py` / `cap.py`）
- `_interop\`、`_vault_cs\`、`_vault_rs\`：早期跨语言互通验证留下的测试向量与测试库样本（仅作黄金参照，不参与构建和测试）

## 已知简化（相对早期桌面版）

- 设置 / 使用须知 / 关于 / 新增账号 / 提示与确认是窗口内页面，不是独立窗口。
- 备份密钥页只提供「复制」，没有「保存为文本文件…」（CPUI 文件对话框未接）。
- 无 Mica 毛玻璃（CPUI 不支持），纯色主题；跟随系统 / 浅色 / 深色可切。
