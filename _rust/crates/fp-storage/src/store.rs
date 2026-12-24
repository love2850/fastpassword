//! 保险库：账号清单的加密存储与解锁会话（SQLite）。
//!
//! 对应 C# 版 `FastPassword.Storage.VaultStore`。表结构、PRAGMA、meta 键名与错别字级文案
//! 全部与 C# 版保持兼容，同一份 `fastpassword.db` 两个版本可以互开。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use fp_core::vault_crypto::{self as vc, SealedBox, VaultKeys};
use fp_core::{FpError, FpParams, Uuid, recovery, text, validation};
use rusqlite::{Connection, OpenFlags, params};
use zeroize::Zeroizing;

use crate::entry::{self, AccountEntry};

/// schema 版本。改动表结构必须 +1 并在 `initialize_schema` 里写迁移分支。
pub const SCHEMA_VERSION: i64 = 1;

pub const DATABASE_FILE_NAME: &str = "fastpassword.db";

const META_SALT: &str = "kdf_salt";
const META_CHECK_NONCE: &str = "check_nonce";
const META_CHECK_CIPHER: &str = "check_cipher";
const META_RECOVERY_SALT: &str = "recovery_salt";
const META_RECOVERY_NONCE: &str = "recovery_nonce";
const META_RECOVERY_CIPHER: &str = "recovery_cipher";

const LOCKED_MESSAGE: &str = "保险库已锁定。";

/// `create` / `try_reset` 这类"抛异常"接口的错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// 业务性失败（如目录里已有库、内存不足之外的 IO 错误），文案可直接展示。
    Message(String),
    /// 调用方误用（对应 C# `InvalidOperationException` / `ArgumentException`）。
    InvalidOperation(String),
}

impl StoreError {
    pub fn message(&self) -> &str {
        match self {
            Self::Message(m) | Self::InvalidOperation(m) => m,
        }
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for StoreError {}

/// `try_add` / `try_update` / `try_overwrite` 的失败原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// 同「代号 + 账号」冲突：`existing` 是已存在的那条记录，供调用方询问是否覆盖。
    Conflict {
        existing: AccountEntry,
        message: String,
    },
    /// 其他失败（已锁定、记录不存在、写库失败）。
    Failed(String),
}

impl WriteError {
    pub fn message(&self) -> &str {
        match self {
            Self::Conflict { message, .. } | Self::Failed(message) => message,
        }
    }

    /// 冲突时返回已存在的那条记录。
    pub fn conflict(&self) -> Option<&AccountEntry> {
        match self {
            Self::Conflict { existing, .. } => Some(existing),
            Self::Failed(_) => None,
        }
    }
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for WriteError {}

impl From<String> for WriteError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

struct Inner {
    db: Option<Connection>,
    items: Vec<AccountEntry>,
    keys: VaultKeys,
}

/// 保险库会话。
pub struct VaultStore {
    inner: Mutex<Inner>,
    directory: PathBuf,
    damaged_row_count: usize,
    load_warning: Option<String>,
}

impl VaultStore {
    // ---------------------------------------------------------------- 静态入口

    /// 目录下的库文件是否存在（= 不是首次启动）。
    pub fn exists_in(directory: &Path) -> bool {
        database_path(directory).exists()
    }

    /// 首次启动：建库、写校验段、**生成备份密钥**并用它包裹记忆密码。
    ///
    /// 返回 `(store, recovery_key)`；`recovery_key` 形如 `ABCD-EFGH-…`（8 组 × 4 位），
    /// 只在这里出现一次，调用方必须让用户抄写。
    ///
    /// 目标目录里已经有库时返回 [`StoreError::InvalidOperation`]——绝不覆盖。
    pub fn create(directory: &Path, master: &str) -> Result<(Self, String), StoreError> {
        if directory.as_os_str().is_empty() {
            return Err(StoreError::InvalidOperation(
                "保险库目录不能为空。".to_string(),
            ));
        }

        // 先验证主密码合法性，不合法时不碰磁盘（不建目录、不残留半个库文件）。
        validation::validate_vault_master(master)
            .map_err(|e| StoreError::Message(e.message().to_string()))?;

        if let Err(e) = fs::create_dir_all(directory) {
            return Err(StoreError::Message(format!(
                "无法在程序目录创建数据文件夹：{}\n请把程序解压到有写权限的位置（例如 D:\\FastPassword、桌面或用户文档）后重试。（{e}）",
                directory.display()
            )));
        }

        // 全部密钥与备份包裹先在内存里备好，确保任何输入错误都发生在建文件之前。
        let salt = vc::new_salt();
        let keys = vc::derive_keys(master, &salt).map_err(|e| match e {
            FpError::Input(m) | FpError::Argument(m) => StoreError::Message(m),
        })?;
        let check = vc::seal_check(keys.check_key());

        let recovery_key = recovery::generate();
        let recovery_bytes = recovery::parse(&recovery_key).ok_or_else(|| {
            StoreError::InvalidOperation("生成的备份密钥无法解析。".to_string())
        })?;
        let recovery_salt = vc::new_salt();
        let kek = vc::derive_recovery_kek(&recovery_bytes, &recovery_salt)
            .map_err(|e| StoreError::InvalidOperation(e.message().to_string()))?;
        let recovery_box = vc::seal_recovery(&kek, master.as_bytes());

        // 用 create_new(true) 原子占位主库文件：并发 Create 只有一个能占位成功，杜绝检查后竞争（TOCTOU）。
        let db_path = database_path(directory);
        let reserved = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&db_path);
        match reserved {
            Ok(file) => drop(file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(StoreError::InvalidOperation(format!(
                    "目录里已经有保险库（{}），已拒绝覆盖。",
                    db_path.display()
                )));
            }
            Err(e) => return Err(StoreError::Message(format!("无法创建保险库文件：{e}"))),
        }

        // 占位成功后再清理旧残留 sidecar，随后正常打开建表；任何一步失败都清理掉自己刚建的文件。
        delete_sidecar_files(&db_path);
        let built = (|| -> Result<Connection, String> {
            let db = open_existing_connection(directory)
                .map_err(|e| format!("保险库无法打开：{}", describe_error(&e)))?;
            initialize_schema(&db).map_err(|e| match e {
                SchemaError::VersionTooNew(cur) => version_too_new_message(cur),
                SchemaError::Sqlite(err) => describe_error(&err),
            })?;
            write_initial_meta(
                &db,
                &salt,
                &check,
                &recovery_salt,
                &recovery_box,
            )
            .map_err(|e| describe_error(&e))?;
            Ok(db)
        })();

        let db = match built {
            Ok(db) => db,
            Err(msg) => {
                delete_sidecar_files(&db_path);
                let _ = fs::remove_file(&db_path);
                return Err(StoreError::Message(msg));
            }
        };

        Ok((
            Self {
                inner: Mutex::new(Inner {
                    db: Some(db),
                    items: Vec::new(),
                    keys,
                }),
                directory: directory.to_path_buf(),
                damaged_row_count: 0,
                load_warning: None,
            },
            recovery_key,
        ))
    }

    /// 解锁保险库。失败时返回可直接展示给用户的错误文案。
    ///
    /// **认证通过前绝不写库**：只读校验表结构、版本号和校验段，确认口令正确后才打开 WAL/写事务。
    pub fn try_unlock(directory: &Path, master: &str) -> Result<Self, String> {
        if !Self::exists_in(directory) {
            return Err("尚未创建保险库。".to_string());
        }

        let db = open_existing_connection(directory)
            .map_err(|e| format!("保险库无法打开：{}", describe_error(&e)))?;
        verify_existing_schema(&db).map_err(|e| format!("保险库无法打开：{e}"))?;

        let meta = read_meta(&db).map_err(|e| format!("保险库无法打开：{}", describe_error(&e)))?;

        let (Some(salt), Some(check_nonce), Some(check_cipher)) = (
            meta.get(META_SALT),
            meta.get(META_CHECK_NONCE),
            meta.get(META_CHECK_CIPHER),
        ) else {
            return Err("保险库缺少校验信息，无法解锁。".to_string());
        };

        let salt: [u8; vc::SALT_BYTES] = salt.as_slice().try_into().map_err(|_| {
            format!(
                "保险库无法打开：salt 必须是 {} 字节。",
                vc::SALT_BYTES
            )
        })?;

        let keys = vc::derive_keys(master, &salt).map_err(|e| match e {
            FpError::Input(m) => m,
            FpError::Argument(m) => format!("保险库无法打开：{m}"),
        })?;

        let check_box = as_sealed_box(check_nonce, check_cipher);
        let check_ok = check_box
            .as_ref()
            .is_some_and(|boxed| vc::verify_check(keys.check_key(), boxed));
        if !check_ok {
            // 密码不对和密文被改在这里是同一件事：AEAD 分不出来，也不该分。
            return Err("记忆密码不正确。".to_string());
        }

        // 校验通过后才确保 WAL 模式等运行参数就位（schema 已验证为 v1，不会创建未知表）。
        initialize_schema(&db).map_err(|e| match e {
            SchemaError::VersionTooNew(cur) => version_too_new_message(cur),
            SchemaError::Sqlite(err) => format!("保险库无法打开：{}", describe_error(&err)),
        })?;

        let mut loaded = Self {
            inner: Mutex::new(Inner {
                db: Some(db),
                items: Vec::new(),
                keys,
            }),
            directory: directory.to_path_buf(),
            damaged_row_count: 0,
            load_warning: None,
        };

        let damaged = loaded
            .load_accounts()
            .map_err(|e| format!("保险库读取账号清单失败：{e}"))?;
        if damaged > 0 {
            loaded.damaged_row_count = damaged;
            loaded.load_warning = Some(format!(
                "有 {damaged} 条账号记录读取或校验失败，已跳过（其余记录正常）。常见原因是库文件被外部修改或写入中断——建议尽快用备份恢复，不要当作空库重新录入。"
            ));
        }
        Ok(loaded)
    }

    /// 用备份密钥解锁：解出记忆密码，再用它走正常的解锁路径。
    pub fn try_recover(
        directory: &Path,
        recovery_key_input: &str,
    ) -> Result<(String, Self), String> {
        let Some(recovery_bytes) = recovery::parse(recovery_key_input) else {
            return Err("备份密钥格式不正确（应为 8 组 × 4 位）。".to_string());
        };

        if !Self::exists_in(directory) {
            return Err("尚未创建保险库。".to_string());
        }

        let db = open_existing_connection(directory)
            .map_err(|e| format!("保险库无法打开：{}", describe_error(&e)))?;
        verify_existing_schema(&db).map_err(|e| format!("保险库无法打开：{e}"))?;

        let meta = read_meta(&db).map_err(|e| format!("保险库无法打开：{}", describe_error(&e)))?;

        let (Some(salt), Some(nonce), Some(cipher)) = (
            meta.get(META_RECOVERY_SALT),
            meta.get(META_RECOVERY_NONCE),
            meta.get(META_RECOVERY_CIPHER),
        ) else {
            return Err("这个保险库没有设置备份密钥。".to_string());
        };

        let kek = vc::derive_recovery_kek(&recovery_bytes, salt).map_err(|e| match e {
            FpError::Input(m) => m,
            FpError::Argument(m) => format!("保险库无法打开：{m}"),
        })?;

        let plain = as_sealed_box(nonce, cipher).and_then(|boxed| vc::open_recovery(&kek, &boxed));
        let Some(plain) = plain else {
            return Err("备份密钥不正确。".to_string());
        };
        let plain = Zeroizing::new(plain);

        // 与 C# 的 Encoding.UTF8.GetString 一致：非法 UTF-8 用替换字符而不是报错
        let recovered = Zeroizing::new(String::from_utf8_lossy(&plain).into_owned());
        drop(db);

        let store = Self::try_unlock(directory, &recovered)
            .map_err(|e| format!("备份密钥正确，但保险库打不开：{e}"))?;
        Ok((recovered.to_string(), store))
    }

    /// 删除整份保险库。不可恢复，调用方必须先取得用户明确同意。
    pub fn try_reset(directory: &Path) -> Result<(), String> {
        let db_path = database_path(directory);
        let result = (|| -> std::io::Result<()> {
            if db_path.exists() {
                fs::remove_file(&db_path)?;
            }
            delete_sidecar_files(&db_path);
            Ok(())
        })();
        result.map_err(|e| format!("无法删除保险库数据库：{e}"))
    }

    // ---------------------------------------------------------------- 访问器

    /// 保险库所在目录（不含文件名）。
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn database_path(&self) -> PathBuf {
        database_path(&self.directory)
    }

    /// 当前清单（按 代号、账号 忽略大小写排序）。
    pub fn items(&self) -> Vec<AccountEntry> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.items.clone()
    }

    /// 加载时被跳过的损坏行数。
    pub fn damaged_row_count(&self) -> usize {
        self.damaged_row_count
    }

    /// 加载阶段的非致命问题（目前只有"有记录校验失败被跳过"）。`None` 表示一切正常。
    pub fn load_warning(&self) -> Option<&str> {
        self.load_warning.as_deref()
    }

    /// 取出并清除加载警告（**一次性**）。
    pub fn take_load_warning(&mut self) -> Option<String> {
        self.load_warning.take()
    }

    // ---------------------------------------------------------------- 记录操作

    /// 新增一条记录。**绝不在「代号 + 账号」冲突时静默覆盖已有记录。**
    ///
    /// 冲突时返回 [`WriteError::Conflict`]，里面带着已存在的那条记录。
    pub fn try_add(&self, entry: AccountEntry) -> Result<(), WriteError> {
        validate_entry(&entry)?;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.db.is_none() {
            return Err(WriteError::Failed(LOCKED_MESSAGE.to_string()));
        }

        // "查重 → 写入"是一个原子步骤（整个方法持有 inner 锁）
        if let Some(index) = index_of(&inner.items, &entry.site, &entry.account, entry.id) {
            return Err(WriteError::Conflict {
                existing: inner.items[index].clone(),
                message: "同「代号 + 账号」的记录已存在（含规范化后等价的写法）。".to_string(),
            });
        }

        persist(&mut inner, entry)
    }

    /// 更新一条记录。**以 Id 为准**：改代号/账号绝不会把内容写到别的记录上。
    pub fn try_update(&self, entry: AccountEntry) -> Result<(), WriteError> {
        validate_entry(&entry)?;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.db.is_none() {
            return Err(WriteError::Failed(LOCKED_MESSAGE.to_string()));
        }

        if !inner.items.iter().any(|x| x.id == entry.id) {
            return Err(WriteError::Failed(
                "这条记录已不存在（可能已被删除），请重新选择。".to_string(),
            ));
        }

        if let Some(index) = index_of(&inner.items, &entry.site, &entry.account, entry.id) {
            return Err(WriteError::Conflict {
                existing: inner.items[index].clone(),
                message: "另一条记录已经在用这个「代号 + 账号」。".to_string(),
            });
        }

        persist(&mut inner, entry)
    }

    /// 覆盖指定 Id 的现有记录（仅在用户明确确认后调用）。
    ///
    /// **仍然要查「代号 + 账号」冲突**：用户确认覆盖的是"这一条"，不是"允许我制造重复"。
    pub fn try_overwrite(&self, entry: AccountEntry) -> Result<(), WriteError> {
        validate_entry(&entry)?;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.db.is_none() {
            return Err(WriteError::Failed(LOCKED_MESSAGE.to_string()));
        }

        if !inner.items.iter().any(|x| x.id == entry.id) {
            return Err(WriteError::Failed(
                "这条记录已不存在（可能已被删除），请重新选择。".to_string(),
            ));
        }

        if let Some(index) = index_of(&inner.items, &entry.site, &entry.account, entry.id) {
            return Err(WriteError::Conflict {
                existing: inner.items[index].clone(),
                message: "另一条记录已经在用这个「代号 + 账号」。".to_string(),
            });
        }

        persist(&mut inner, entry)
    }

    /// 删除一条记录。**删除不存在的记录返回 Err**：调用方需要区分"删掉了"和"本来就没有"。
    pub fn try_remove(&self, id: Uuid) -> Result<(), String> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(db) = inner.db.as_ref() else {
            return Err(LOCKED_MESSAGE.to_string());
        };
        if !inner.items.iter().any(|x| x.id == id) {
            return Err("这条记录已不存在（可能已被删除）。".to_string());
        }

        db.execute(
            "DELETE FROM accounts WHERE id = ?1;",
            params![id.simple().to_string()],
        )
        .map_err(|e| format!("删除失败：{e}"))?;

        inner.items.retain(|x| x.id != id);
        Ok(())
    }

    /// 解锁状态下重新生成备份密钥（旧密钥立即失效）。返回新密钥供用户抄写。
    ///
    /// **必须先验证记忆密码**：传错口令就原样返回，旧密钥保持可用。
    pub fn try_regenerate_recovery_key(&self, master: &str) -> Result<String, String> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(db) = inner.db.as_ref() else {
            return Err(LOCKED_MESSAGE.to_string());
        };

        if !verify_master(db, master) {
            return Err("记忆密码不正确，备份密钥未更新。".to_string());
        }

        let recovery_key = recovery::generate();
        let recovery_bytes = recovery::parse(&recovery_key)
            .ok_or_else(|| "备份密钥更新失败：生成的备份密钥无法解析。".to_string())?;
        let salt = vc::new_salt();
        let kek = vc::derive_recovery_kek(&recovery_bytes, &salt)
            .map_err(|e| format!("备份密钥更新失败：{}", e.message()))?;
        let boxed = vc::seal_recovery(&kek, master.as_bytes());

        let result = (|| -> rusqlite::Result<()> {
            let tx = db.unchecked_transaction()?;
            write_meta(&tx, META_RECOVERY_SALT, &salt)?;
            write_meta(&tx, META_RECOVERY_NONCE, &boxed.nonce)?;
            write_meta(&tx, META_RECOVERY_CIPHER, &boxed.cipher)?;
            tx.commit()
        })();
        result.map_err(|e| format!("备份密钥更新失败：{e}"))?;
        Ok(recovery_key)
    }

    /// 关闭保险库：断开连接、清空清单、清零钥匙（对应 C# 的 `Dispose`）。
    ///
    /// 通过内部锁关闭，支持 `&self`：即使后台任务仍持有同一个 `Arc<VaultStore>`，
    /// 调用后所有共享方都会立即看到"已锁定"并失去数据库连接与可用钥匙。
    pub fn close(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // 先断连接再清钥匙：连接还活着时清钥匙没意义
        inner.db = None;
        inner.items.clear();
        inner.keys.wipe();
    }

    // ---------------------------------------------------------------- 内部

    /// 加载全部记录。**坏行跳过并计数**（包括列类型异常行）；整体查询失败返回 `Err`，绝不当作空库。
    fn load_accounts(&self) -> Result<usize, String> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.items.clear();
        let Some(db) = inner.db.as_ref() else {
            return Err(LOCKED_MESSAGE.to_string());
        };

        let mut rows: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();
        let mut damaged = 0usize;
        {
            let mut stmt = db
                .prepare("SELECT id, nonce, cipher FROM accounts;")
                .map_err(|e| describe_error(&e))?;
            let mapped = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .map_err(|e| describe_error(&e))?;
            for r in mapped {
                match r {
                    Ok(row) => rows.push(row),
                    Err(_) => damaged += 1,
                }
            }
        }

        for (id_text, nonce, cipher) in rows {
            let Some(id) = parse_guid_n(&id_text) else {
                damaged += 1;
                continue;
            };
            let Some(boxed) = as_sealed_box(&nonce, &cipher) else {
                damaged += 1;
                continue;
            };
            let Some(json) = vc::open_account(inner.keys.items_key(), id, &boxed) else {
                damaged += 1;
                continue;
            };
            let json = Zeroizing::new(json);
            match entry::from_json(&json) {
                Ok(mut parsed) => {
                    // 外层行 id 是密文 AAD 的身份来源；强制对齐，避免内部 id 异常导致后续编辑插成新行
                    parsed.id = id;
                    inner.items.push(parsed);
                }
                Err(_) => damaged += 1,
            }
        }

        sort_items(&mut inner.items);
        Ok(damaged)
    }
}

impl std::fmt::Debug for VaultStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultStore")
            .field("directory", &self.directory)
            .field("damaged_row_count", &self.damaged_row_count)
            .finish_non_exhaustive()
    }
}

impl Drop for VaultStore {
    fn drop(&mut self) {
        self.close();
    }
}

// ---------------------------------------------------------------- 自由函数

fn database_path(directory: &Path) -> PathBuf {
    directory.join(DATABASE_FILE_NAME)
}

fn delete_sidecar_files(db_path: &Path) {
    let base = db_path.as_os_str().to_string_lossy().into_owned();
    for suffix in ["-wal", "-shm", "-journal"] {
        let path = PathBuf::from(format!("{base}{suffix}"));
        if path.exists() {
            // 删不掉不是致命问题：SQLite 会用主库的 salt 校验 WAL，无效的直接忽略。
            let _ = fs::remove_file(path);
        }
    }
}

/// 打开已存在的库文件。**不带 `SQLITE_OPEN_CREATE`**：解锁/恢复绝不意外新建数据库文件。
fn open_existing_connection(directory: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open_with_flags(
        database_path(directory),
        OpenFlags::SQLITE_OPEN_READ_WRITE,
    )?;
    db.busy_timeout(Duration::from_secs(30))?;
    Ok(db)
}

enum SchemaError {
    VersionTooNew(i64),
    Sqlite(rusqlite::Error),
}

impl From<rusqlite::Error> for SchemaError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

fn version_too_new_message(current: i64) -> String {
    format!(
        "数据库版本（{current}）高于本程序支持的版本（{SCHEMA_VERSION}），请使用更新版本的 FastPassword 打开，避免损坏数据。"
    )
}

/// 建表 + 版本检查。**先读版本再决定要不要写**（否则防降级检查形同虚设）。
fn initialize_schema(db: &Connection) -> Result<(), SchemaError> {
    let current: i64 = db.query_row("PRAGMA user_version;", [], |row| row.get(0))?;

    if current > SCHEMA_VERSION {
        return Err(SchemaError::VersionTooNew(current));
    }

    // journal_mode 是结构性写操作，单独处理、失败不致命（并发解锁时抢锁会报 readonly）
    try_enable_wal(db);

    // temp_store=MEMORY / WAL / secure_delete：三个 PRAGMA 落盘的都是密文
    db.execute_batch(
        "PRAGMA temp_store = MEMORY;
         PRAGMA synchronous = FULL;
         PRAGMA secure_delete = ON;",
    )?;

    // 建表用 IF NOT EXISTS；并发时抢不到锁不致命（表要么已经建好，要么稍后重试）
    let _ = db.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (
             key   TEXT PRIMARY KEY NOT NULL,
             value BLOB NOT NULL
         );
         CREATE TABLE IF NOT EXISTS accounts (
             id     TEXT PRIMARY KEY NOT NULL,
             nonce  BLOB NOT NULL,
             cipher BLOB NOT NULL
         );",
    );

    // 版本号只在不一致时才写：值一致还写会开写事务，并发解锁时互相抢锁
    if current != SCHEMA_VERSION {
        db.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
    }
    Ok(())
}

fn try_enable_wal(db: &Connection) {
    let Ok(mode) = db.query_row("PRAGMA journal_mode;", [], |row| row.get::<_, String>(0)) else {
        // 读不到就往下试切换。
        let _ = db.execute_batch("PRAGMA journal_mode = WAL;");
        return;
    };
    if mode.eq_ignore_ascii_case("wal") {
        return;
    }
    // 抢不到锁（并发切换）或不支持：继续用原模式，不影响正确性
    let _ = db.execute_batch("PRAGMA journal_mode = WAL;");
}

fn read_meta(db: &Connection) -> rusqlite::Result<HashMap<String, Vec<u8>>> {
    let mut stmt = db.prepare("SELECT key, value FROM meta;")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    let mut meta = HashMap::new();
    for row in rows {
        let (k, v) = row?;
        meta.insert(k, v);
    }
    Ok(meta)
}

/// 建库时首次写入 meta：要求表为空，且绝不使用 UPSERT 合并到别的库上。
fn write_initial_meta(
    db: &Connection,
    salt: &[u8],
    check: &SealedBox,
    recovery_salt: &[u8],
    recovery_box: &SealedBox,
) -> rusqlite::Result<()> {
    let tx = db.unchecked_transaction()?;
    let existing: i64 = tx.query_row("SELECT COUNT(*) FROM meta;", [], |r| r.get(0))?;
    if existing != 0 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let insert = |key: &str, value: &[u8]| -> rusqlite::Result<()> {
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2);",
            params![key, value],
        )?;
        Ok(())
    };
    insert(META_SALT, salt)?;
    insert(META_CHECK_NONCE, &check.nonce)?;
    insert(META_CHECK_CIPHER, &check.cipher)?;
    insert(META_RECOVERY_SALT, recovery_salt)?;
    insert(META_RECOVERY_NONCE, &recovery_box.nonce)?;
    insert(META_RECOVERY_CIPHER, &recovery_box.cipher)?;
    tx.commit()
}

/// 认证前只读校验：确认版本正好是当前 schema 版本、两张表都已存在，不做任何建表或改版本动作。
fn verify_existing_schema(db: &Connection) -> Result<(), String> {
    let current: i64 = db
        .query_row("PRAGMA user_version;", [], |row| row.get(0))
        .map_err(|e| describe_error(&e))?;
    if current > SCHEMA_VERSION {
        return Err(version_too_new_message(current));
    }
    if current != SCHEMA_VERSION {
        return Err(format!(
            "数据库不是已初始化的保险库（user_version={current}），已拒绝修改文件。"
        ));
    }
    for table in ["meta", "accounts"] {
        let found: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1);",
                params![table],
                |r| r.get(0),
            )
            .map_err(|e| describe_error(&e))?;
        if !found {
            return Err(format!("数据库缺少 {table} 表，不是完整的保险库文件，未做任何修改。"));
        }
    }
    Ok(())
}

fn write_meta(db: &Connection, key: &str, value: &[u8]) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        params![key, value],
    )?;
    Ok(())
}

fn as_sealed_box(nonce: &[u8], cipher: &[u8]) -> Option<SealedBox> {
    let nonce: [u8; vc::NONCE_BYTES] = nonce.try_into().ok()?;
    Some(SealedBox::new(nonce, cipher.to_vec()))
}

/// C# 的 `Guid.TryParseExact(text, "N")`：只接受 32 位十六进制（无连字符）。
fn parse_guid_n(text: &str) -> Option<Uuid> {
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Uuid::parse_str(text).ok()
}

fn index_of(items: &[AccountEntry], site: &str, account: &str, exclude_id: Uuid) -> Option<usize> {
    // 派生前会先做 NFC 归一化：码点序列不同但 NFC 相同的代号/账号会映射到同一个密码，
    // 因此查重也必须按 NFC 后的值比较，不能只做原始字符串相等比较。
    let site_nfc = text::normalize_nfc(site);
    let account_nfc = text::normalize_nfc(account);
    items.iter().position(|item| {
        item.id != exclude_id
            && text::normalize_nfc(&item.site) == site_nfc
            && text::normalize_nfc(&item.account) == account_nfc
    })
}

/// 写入前校验派生参数合法性：杜绝保存 NUL、超长代号或超出 12–32 的长度后无法派生。
fn validate_entry(entry: &AccountEntry) -> Result<(), WriteError> {
    if entry.site.trim().is_empty() {
        return Err(WriteError::Failed("区分代号不能为空。".to_string()));
    }
    if entry.site.contains('\0') || entry.account.contains('\0') {
        return Err(WriteError::Failed(
            "区分代号或账号不能包含 U+0000（空字符），否则派生层会拒绝计算。".to_string(),
        ));
    }
    let site_len = entry.site.encode_utf16().count();
    if site_len > validation::MAX_SITE_CHARS {
        return Err(WriteError::Failed(format!(
            "区分代号过长（{site_len} 字符，上限 {}）。",
            validation::MAX_SITE_CHARS
        )));
    }
    let account_len = entry.account.encode_utf16().count();
    if account_len > validation::MAX_ACCOUNT_CHARS {
        return Err(WriteError::Failed(format!(
            "账号过长（{account_len} 字符，上限 {}）。",
            validation::MAX_ACCOUNT_CHARS
        )));
    }
    if !(FpParams::MIN_LENGTH..=FpParams::MAX_LENGTH).contains(&entry.length) {
        return Err(WriteError::Failed(format!(
            "密码长度必须在 {}–{} 之间，当前为 {}。",
            FpParams::MIN_LENGTH,
            FpParams::MAX_LENGTH,
            entry.length
        )));
    }
    Ok(())
}

fn ci_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.to_uppercase().cmp(&b.to_uppercase())
}

/// 按 代号、账号 忽略大小写排序（与 C# `Sort` 一致）。
fn sort_items(items: &mut [AccountEntry]) {
    items.sort_by(|a, b| {
        let by_site = ci_cmp(&a.site, &b.site);
        if by_site != std::cmp::Ordering::Equal {
            by_site
        } else {
            ci_cmp(&a.account, &b.account)
        }
    });
}

/// 加密并落盘一条记录，然后同步内存列表。
fn persist(inner: &mut Inner, entry: AccountEntry) -> Result<(), WriteError> {
    let Some(db) = inner.db.as_ref() else {
        return Err(WriteError::Failed(LOCKED_MESSAGE.to_string()));
    };

    let json = Zeroizing::new(
        entry::to_json(&entry).map_err(|e| WriteError::Failed(format!("写入失败：{e}")))?,
    );
    let boxed = vc::seal_account(inner.keys.items_key(), entry.id, &json);

    let id_text = entry.id.simple().to_string();
    db.execute(
        "INSERT INTO accounts (id, nonce, cipher) VALUES (?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET nonce = excluded.nonce, cipher = excluded.cipher;",
        params![id_text, &boxed.nonce, &boxed.cipher],
    )
    .map_err(|e| WriteError::Failed(format!("写入失败：{e}")))?;

    if let Some(existing) = inner.items.iter_mut().find(|x| x.id == entry.id) {
        *existing = entry;
    } else {
        inner.items.push(entry);
    }
    sort_items(&mut inner.items);
    Ok(())
}

/// 用传入的口令重新派生钥匙并校验 check 段。**不能拿库自己的 `_keys.CheckKey` 去验**。
fn verify_master(db: &Connection, master: &str) -> bool {
    if master.is_empty() {
        return false;
    }
    let Ok(meta) = read_meta(db) else {
        return false;
    };
    let (Some(salt), Some(check_nonce), Some(check_cipher)) = (
        meta.get(META_SALT),
        meta.get(META_CHECK_NONCE),
        meta.get(META_CHECK_CIPHER),
    ) else {
        return false;
    };
    let Ok(salt) = <[u8; vc::SALT_BYTES]>::try_from(salt.as_slice()) else {
        return false;
    };
    let Ok(candidate) = vc::derive_keys(master, &salt) else {
        return false;
    };
    as_sealed_box(check_nonce, check_cipher)
        .is_some_and(|boxed| vc::verify_check(candidate.check_key(), &boxed))
}

/// 把底层异常翻译成给用户看的中文说明（SQLite 原始错误是英文的）。
fn describe_error(err: &rusqlite::Error) -> String {
    match err {
        rusqlite::Error::SqliteFailure(e, _) => {
            let code = e.extended_code.get() & 0xFF;
            let hint = match code {
                11 => "数据库文件已损坏（可能是同步盘写坏或磁盘异常）。",
                26 => "这个文件不是有效的数据库，可能被其他程序覆盖过。",
                8 => "数据库当前不可写（可能被另一个进程占用）。",
                5 => "数据库正被占用，请稍后重试。",
                14 => "无法打开数据库文件（路径不存在或没有访问权限）。",
                _ => "数据库操作失败。",
            };
            let msg = match err {
                rusqlite::Error::SqliteFailure(_, Some(m)) => m.as_str(),
                _ => "",
            };
            format!("{hint}（{code}: {msg}）")
        }
        other => other.to_string(),
    }
}
