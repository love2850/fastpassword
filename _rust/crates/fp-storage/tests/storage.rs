//! 保险库落盘层（对应 `VaultStoreTests.cs` 与 `VaultStoreRegressionTests.cs`）。
//!
//! 覆盖的都是「会丢数据」而不是「会算错密码」的路径。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;

use fp_core::{Charset, Uuid, recovery};
use fp_storage::{AccountEntry, StoreError, VaultStore, WriteError};
use rusqlite::{Connection, OpenFlags};

const MASTER: &str = "正确的记忆密码-2026";
const WRONG_MASTER: &str = "正确的记忆密码-2027";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let mut p = std::env::temp_dir();
        p.push("FastPasswordTests");
        p.push(Uuid::new_v4().simple().to_string());
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn entry(site: &str, account: &str, length: i32) -> AccountEntry {
    AccountEntry {
        name: format!("{site} 记录"),
        site: site.to_string(),
        account: account.to_string(),
        length,
        charset: Charset::AlnumSym70,
        ..Default::default()
    }
}

fn default_entry(site: &str) -> AccountEntry {
    entry(site, "me@example.com", 16)
}

fn db_file(dir: &Path) -> PathBuf {
    dir.join("fastpassword.db")
}

fn open_raw(path: &Path) -> Connection {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap()
}

fn corrupt_cipher(dir: &Path, id: Uuid) {
    let db = open_raw(&db_file(dir));
    let id_text = id.simple().to_string();
    let mut cipher: Vec<u8> = db
        .query_row(
            "SELECT cipher FROM accounts WHERE id = ?1;",
            [&id_text],
            |row| row.get(0),
        )
        .unwrap();
    cipher[0] ^= 0x01;
    db.execute(
        "UPDATE accounts SET cipher = ?1 WHERE id = ?2;",
        rusqlite::params![cipher, id_text],
    )
    .unwrap();
}

fn set_user_version(dir: &Path, version: i64) {
    let db = open_raw(&db_file(dir));
    db.execute_batch(&format!("PRAGMA user_version = {version};"))
        .unwrap();
}

fn read_user_version(dir: &Path) -> i64 {
    let db = open_raw(&db_file(dir));
    db.query_row("PRAGMA user_version;", [], |row| row.get(0))
        .unwrap()
}

// ---------------------------------------------------------------- 基本路径

#[test]
fn create_then_unlock_roundtrip() {
    let dir = TempDir::new();
    let recovery_key;
    {
        let (store, key) = VaultStore::create(dir.path(), MASTER).unwrap();
        recovery_key = key;
        store.try_add(default_entry("github.com")).unwrap();
    }

    assert!(VaultStore::exists_in(dir.path()));
    let unlocked = VaultStore::try_unlock(dir.path(), MASTER).unwrap();
    let items = unlocked.items();
    assert_eq!(1, items.len());
    assert_eq!("github.com", items[0].site);
    assert!(unlocked.load_warning().is_none());
    assert_eq!(0, unlocked.damaged_row_count());
    assert!(recovery::parse(&recovery_key).is_some());
}

#[test]
fn create_refuses_to_overwrite_existing_vault() {
    let dir = TempDir::new();
    {
        let _ = VaultStore::create(dir.path(), MASTER).unwrap();
    }
    let err = VaultStore::create(dir.path(), "另一个密码").unwrap_err();
    assert!(matches!(err, StoreError::InvalidOperation(_)), "{err:?}");
}

#[test]
fn wrong_password_releases_the_database_handle() {
    let dir = TempDir::new();
    {
        let _ = VaultStore::create(dir.path(), MASTER).unwrap();
    }
    for _ in 0..10 {
        let err = VaultStore::try_unlock(dir.path(), WRONG_MASTER).unwrap_err();
        assert!(err.contains("不正确"), "{err}");
    }
    // 句柄泄漏的可见后果：文件被占用，删不掉。
    VaultStore::try_reset(dir.path()).unwrap();
    assert!(!db_file(dir.path()).exists());
}

#[test]
fn update_is_keyed_by_id_and_never_overwrites_another_record() {
    let dir = TempDir::new();
    let (id_a, id_b);
    {
        let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
        let a = default_entry("a.com");
        let b = default_entry("b.com");
        id_a = a.id;
        id_b = b.id;
        store.try_add(a.clone()).unwrap();
        store.try_add(b.clone()).unwrap();

        // A 改成 B 的「代号 + 账号」：必须被拒绝，并指出撞车的是哪一条。
        let mut changed = a.clone();
        changed.site = "b.com".to_string();
        changed.name = "被改过的 A".to_string();
        let err = store.try_update(changed).unwrap_err();
        assert_eq!(Some(id_b), err.conflict().map(|c| c.id));
        assert!(err.message().contains("已经在用"), "{}", err.message());
    }

    // 重新从磁盘读：两条记录都必须原样还在，谁的内容都没被吃掉。
    let reopened = VaultStore::try_unlock(dir.path(), MASTER).unwrap();
    let items = reopened.items();
    assert_eq!(2, items.len());
    let a = items.iter().find(|x| x.id == id_a).unwrap();
    let b = items.iter().find(|x| x.id == id_b).unwrap();
    assert_eq!((a.site.as_str(), a.name.as_str()), ("a.com", "a.com 记录"));
    assert_eq!((b.site.as_str(), b.name.as_str()), ("b.com", "b.com 记录"));
}

#[test]
fn add_detects_duplicate_site_and_account_without_consuming_it() {
    let dir = TempDir::new();
    let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
    let first = default_entry("github.com");
    store.try_add(first.clone()).unwrap();

    // 同「代号 + 账号」但参数不同：不覆盖，交给界面去问用户。
    let err = store.try_add(entry("github.com", "me@example.com", 32)).unwrap_err();
    assert_eq!(Some(first.id), err.conflict().map(|c| c.id));
    assert_eq!(16, store.items()[0].length);
    assert_eq!(1, store.items().len());
}

#[test]
fn overwrite_replaces_only_the_confirmed_record() {
    let dir = TempDir::new();
    let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
    let target = default_entry("github.com");
    let other = default_entry("gitlab.com");
    store.try_add(target.clone()).unwrap();
    store.try_add(other.clone()).unwrap();

    let mut replacement = entry("github.com", "me@example.com", 24);
    replacement.id = target.id;
    replacement.name = "覆盖后".to_string();
    store.try_overwrite(replacement).unwrap();

    let items = store.items();
    assert_eq!(2, items.len());
    let t = items.iter().find(|x| x.id == target.id).unwrap();
    assert_eq!((24, "覆盖后"), (t.length, t.name.as_str()));
    let o = items.iter().find(|x| x.id == other.id).unwrap();
    assert_eq!(16, o.length);
    assert_eq!(1, items.iter().filter(|x| x.id == other.id).count());
}

#[test]
fn update_on_missing_record_reports_instead_of_recreating() {
    let dir = TempDir::new();
    let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
    let err = store.try_update(default_entry("github.com")).unwrap_err();
    assert!(err.message().contains("已不存在"), "{err}");
    assert!(store.items().is_empty());
}

#[test]
fn damaged_row_is_skipped_and_reported() {
    let dir = TempDir::new();
    let (id_good, id_bad);
    {
        let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
        let good = default_entry("good.com");
        let bad = default_entry("bad.com");
        id_good = good.id;
        id_bad = bad.id;
        store.try_add(good).unwrap();
        store.try_add(bad).unwrap();
    }
    corrupt_cipher(dir.path(), id_bad);

    let mut reopened = VaultStore::try_unlock(dir.path(), MASTER).unwrap();
    assert_eq!(1, reopened.damaged_row_count());
    let warning = reopened.take_load_warning().expect("必须给出警告");
    assert!(warning.contains("1 条"));
    assert_eq!(1, reopened.items().len());
    assert_eq!(id_good, reopened.items()[0].id);
}

#[test]
fn future_schema_version_is_refused_instead_of_downgraded() {
    let dir = TempDir::new();
    {
        let _ = VaultStore::create(dir.path(), MASTER).unwrap();
    }
    set_user_version(dir.path(), 2);

    let err = VaultStore::try_unlock(dir.path(), MASTER).unwrap_err();
    assert!(err.contains("版本"), "{err}");
    // 关键：被拒绝之后版本号不能被改写回 1
    assert_eq!(2, read_user_version(dir.path()));
}

#[test]
fn regenerating_backup_key_invalidates_the_old_one() {
    let dir = TempDir::new();
    let old_key;
    let new_key;
    {
        let (store, key) = VaultStore::create(dir.path(), MASTER).unwrap();
        old_key = key;
        new_key = store.try_regenerate_recovery_key(MASTER).unwrap();
        assert_ne!(old_key, new_key);
    }
    let (recovered, store) = VaultStore::try_recover(dir.path(), &new_key).unwrap();
    assert_eq!(MASTER, recovered);
    drop(store);
    assert!(VaultStore::try_recover(dir.path(), &old_key).is_err());
}

#[test]
fn remove_deletes_only_the_requested_record() {
    let dir = TempDir::new();
    let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
    let keep = default_entry("keep.com");
    let drop_entry = default_entry("drop.com");
    store.try_add(keep.clone()).unwrap();
    store.try_add(drop_entry.clone()).unwrap();

    store.try_remove(drop_entry.id).unwrap();
    let items = store.items();
    assert_eq!(1, items.len());
    assert_eq!(keep.id, items[0].id);
}

#[test]
fn remove_of_missing_record_reports_failure() {
    let dir = TempDir::new();
    let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
    let keep = default_entry("keep.com");
    store.try_add(keep.clone()).unwrap();

    let err = store.try_remove(Uuid::new_v4()).unwrap_err();
    assert!(!err.is_empty());
    assert_eq!(1, store.items().len());
    assert_eq!(keep.id, store.items()[0].id);
}

#[test]
fn locked_store_refuses_writes() {
    let dir = TempDir::new();
    let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
    store.close();

    let err = store.try_add(default_entry("github.com")).unwrap_err();
    assert!(err.message().contains("已锁定"), "{err}");
    assert!(matches!(err, WriteError::Failed(_)));
}

// ---------------------------------------------------------------- 回归用例

#[test]
fn regenerate_with_wrong_master_keeps_the_old_key_usable() {
    let dir = TempDir::new();
    let old_key;
    {
        let (store, key) = VaultStore::create(dir.path(), MASTER).unwrap();
        old_key = key;
        store.try_add(default_entry("github.com")).unwrap();

        // 传错记忆密码：必须被拒绝，而且不能顺手吐出一个新密钥。
        let err = store.try_regenerate_recovery_key(WRONG_MASTER).unwrap_err();
        assert!(err.contains("不正确"), "{err}");
    }
    let (recovered, store) = VaultStore::try_recover(dir.path(), &old_key).unwrap();
    assert_eq!(MASTER, recovered);
    assert_eq!(1, store.items().len());
}

#[test]
fn regenerate_with_empty_master_is_rejected_and_keeps_the_old_key() {
    let dir = TempDir::new();
    let old_key;
    {
        let (store, key) = VaultStore::create(dir.path(), MASTER).unwrap();
        old_key = key;
        store.try_add(default_entry("github.com")).unwrap();
        assert!(store.try_regenerate_recovery_key("").is_err());
    }
    let (recovered, store) = VaultStore::try_recover(dir.path(), &old_key).unwrap();
    assert_eq!(MASTER, recovered);
    assert_eq!(1, store.items().len());
}

#[test]
fn regenerate_with_correct_master_returns_a_usable_new_key() {
    let dir = TempDir::new();
    let (store, old_key) = VaultStore::create(dir.path(), MASTER).unwrap();
    let new_key = store.try_regenerate_recovery_key(MASTER).unwrap();
    assert_ne!(old_key, new_key);
    assert!(recovery::parse(&new_key).is_some());
    drop(store);

    let (recovered, reopened) = VaultStore::try_recover(dir.path(), &new_key).unwrap();
    assert_eq!(MASTER, recovered);
    drop(reopened);
    assert!(VaultStore::try_recover(dir.path(), &old_key).is_err());
}

#[test]
fn unlock_with_empty_master_fails_gracefully() {
    let dir = TempDir::new();
    {
        let _ = VaultStore::create(dir.path(), MASTER).unwrap();
    }
    let err = VaultStore::try_unlock(dir.path(), "").unwrap_err();
    assert!(!err.is_empty());
}

#[test]
fn overwrite_rejects_a_change_that_collides_with_another_record() {
    let dir = TempDir::new();
    let (id_a, id_b);
    {
        let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
        let a = default_entry("a.com");
        let b = default_entry("b.com");
        id_a = a.id;
        id_b = b.id;
        store.try_add(a.clone()).unwrap();
        store.try_add(b).unwrap();

        let mut collided = a.clone();
        collided.site = "b.com".to_string();
        collided.name = "被改过的 A".to_string();
        let err = store.try_overwrite(collided).unwrap_err();
        assert!(!err.message().is_empty());

        let items = store.items();
        assert_eq!(2, items.len());
        assert_eq!("a.com", items.iter().find(|x| x.id == id_a).unwrap().site);
        assert_eq!("b.com", items.iter().find(|x| x.id == id_b).unwrap().site);
    }

    let reopened = VaultStore::try_unlock(dir.path(), MASTER).unwrap();
    let items = reopened.items();
    assert_eq!(2, items.len());
    assert_eq!("a.com", items.iter().find(|x| x.id == id_a).unwrap().site);
    assert_eq!("b.com", items.iter().find(|x| x.id == id_b).unwrap().site);
}

#[test]
fn load_warning_can_be_taken_only_once() {
    let dir = TempDir::new();
    let (id_good, id_bad);
    {
        let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
        let good = default_entry("good.com");
        let bad = default_entry("bad.com");
        id_good = good.id;
        id_bad = bad.id;
        store.try_add(good).unwrap();
        store.try_add(bad).unwrap();
    }
    corrupt_cipher(dir.path(), id_bad);

    let mut reopened = VaultStore::try_unlock(dir.path(), MASTER).unwrap();
    assert_eq!(1, reopened.damaged_row_count());
    assert!(reopened.take_load_warning().is_some());
    assert!(reopened.take_load_warning().is_none());
    assert_eq!(id_good, reopened.items()[0].id);
}

#[test]
fn unlock_of_a_corrupted_database_file_fails_gracefully() {
    let dir = TempDir::new();
    std::fs::write(db_file(dir.path()), "not a database").unwrap();
    let err = VaultStore::try_unlock(dir.path(), MASTER).unwrap_err();
    assert!(!err.is_empty());
}

#[test]
fn unlock_of_missing_vault_reports_clearly() {
    let dir = TempDir::new();
    assert_eq!("尚未创建保险库。", VaultStore::try_unlock(dir.path(), MASTER).unwrap_err());
    assert_eq!(
        "备份密钥格式不正确（应为 8 组 × 4 位）。",
        VaultStore::try_recover(dir.path(), "bad").unwrap_err()
    );
}

#[test]
fn concurrent_add_with_same_site_and_account_keeps_single_record() {
    const WORKERS: usize = 8;
    let dir = TempDir::new();
    let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
    let store = Arc::new(store);
    let barrier = Arc::new(Barrier::new(WORKERS));

    let mut handles = Vec::new();
    for i in 0..WORKERS {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut e = entry("race.com", "same@example.com", 16);
            e.name = format!("并发记录 {i}");
            barrier.wait();
            store.try_add(e)
        }));
    }
    let results: Vec<Result<(), WriteError>> =
        handles.into_iter().map(|h| h.join().unwrap()).collect();

    let succeeded = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(1, succeeded);
    for r in &results {
        if let Err(e) = r {
            assert!(!e.message().is_empty());
            assert!(e.conflict().is_some());
        }
    }
    let items = store.items();
    assert_eq!(1, items.len());
    let winner = items[0].id;
    drop(store);

    // 落盘后也必须只有一条
    let reopened = VaultStore::try_unlock(dir.path(), MASTER).unwrap();
    assert_eq!(1, reopened.items().len());
    assert_eq!(winner, reopened.items()[0].id);
}

#[test]
fn concurrent_unlocks_of_the_same_vault_all_succeed() {
    const COUNT: usize = 4;
    let dir = TempDir::new();
    {
        let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
        store.try_add(default_entry("github.com")).unwrap();
    }

    let barrier = Arc::new(Barrier::new(COUNT));
    let mut handles = Vec::new();
    for _ in 0..COUNT {
        let barrier = Arc::clone(&barrier);
        let dir = dir.path().to_path_buf();
        handles.push(thread::spawn(move || {
            barrier.wait();
            VaultStore::try_unlock(&dir, MASTER).map(|_| ())
        }));
    }
    let results: Vec<Result<(), String>> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let failures: Vec<&String> = results.iter().filter_map(|r| r.as_ref().err()).collect();
    assert!(failures.is_empty(), "{failures:?}");
}

// ---------------------------------------------------------------- 安全加固回归

#[test]
fn create_rejects_invalid_master_without_leaving_files() {
    let dir = TempDir::new();
    let too_long = "a".repeat(1025);
    for bad in ["", "ab\0cd", too_long.as_str()] {
        let err = VaultStore::create(dir.path(), bad).unwrap_err();
        assert!(!err.message().is_empty());
        assert!(!db_file(dir.path()).exists(), "失败建库不得留下库文件");
    }
}

#[test]
fn unlock_never_initializes_or_stamps_unknown_sqlite_files() {
    let dir = TempDir::new();
    std::fs::write(db_file(dir.path()), b"").unwrap();
    {
        let raw = open_raw(&db_file(dir.path()));
        raw.execute_batch(
            "CREATE TABLE other_data (x TEXT);
             INSERT INTO other_data VALUES ('keep me');
             PRAGMA user_version = 0;",
        )
        .unwrap();
    }
    let before = std::fs::read(db_file(dir.path())).unwrap();

    let err = VaultStore::try_unlock(dir.path(), MASTER).unwrap_err();
    assert!(err.contains("user_version=0"), "{err}");
    assert_eq!(0, read_user_version(dir.path()));
    {
        let raw = open_raw(&db_file(dir.path()));
        let has_meta: bool = raw
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'meta')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!has_meta, "未认证通过前绝不能在库里建 meta 表");
    }
    let after = std::fs::read(db_file(dir.path())).unwrap();
    assert_eq!(before, after, "认证前文件字节不得被改写");
}

#[test]
fn unlock_fails_instead_of_recreating_missing_accounts_table() {
    let dir = TempDir::new();
    {
        let _ = VaultStore::create(dir.path(), MASTER).unwrap();
    }
    {
        let raw = open_raw(&db_file(dir.path()));
        raw.execute_batch("DROP TABLE accounts;").unwrap();
    }
    let err = VaultStore::try_unlock(dir.path(), MASTER).unwrap_err();
    assert!(err.contains("accounts"), "{err}");
}

#[test]
fn nfc_equivalent_site_and_account_are_treated_as_duplicates() {
    let dir = TempDir::new();
    let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
    store.try_add(default_entry("caf\u{00e9}")).unwrap();
    // e + 组合重音符，NFC 后与预组合 é 完全相同 → 派生出同一密码，必须判为重复
    let err = store.try_add(default_entry("cafe\u{0301}")).unwrap_err();
    assert!(err.conflict().is_some(), "NFC 等价代号必须判冲突：{err:?}");
}

#[test]
fn invalid_entry_parameters_are_rejected_at_write_time() {
    let dir = TempDir::new();
    let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();

    let mut bad_nul = default_entry("nul.com");
    bad_nul.site = "nul\0.com".to_string();
    assert!(store.try_add(bad_nul).is_err());

    let mut bad_acc = default_entry("ok.com");
    bad_acc.account = "a\0b".to_string();
    assert!(store.try_add(bad_acc).is_err());

    assert!(store.try_add(entry("len11.com", "a", 11)).is_err());
    assert!(store.try_add(entry("len33.com", "a", 33)).is_err());
    assert!(store.try_add(default_entry("   ")).is_err());
    assert!(store.try_add(default_entry(&"长".repeat(257))).is_err());

    // Core 支持但 UI 无下拉的 18 位必须允许落库（由 UI 明确提示而不是算错密码）
    assert!(store.try_add(entry("len18.com", "a", 18)).is_ok());
    assert_eq!(1, store.items().len());
}

#[test]
fn row_type_mismatch_is_counted_damaged_not_silently_dropped() {
    let dir = TempDir::new();
    {
        let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
        store.try_add(default_entry("good.com")).unwrap();
    }
    {
        let raw = open_raw(&db_file(dir.path()));
        raw.execute(
            "INSERT INTO accounts (id, nonce, cipher) VALUES (?1, 'not-a-blob', 'bad');",
            rusqlite::params![Uuid::new_v4().simple().to_string()],
        )
        .unwrap();
    }
    let reopened = VaultStore::try_unlock(dir.path(), MASTER).unwrap();
    assert_eq!(1, reopened.damaged_row_count());
    assert!(reopened.load_warning().is_some(), "必须给出读取异常警告");
    assert_eq!(1, reopened.items().len());
    assert_eq!(Some("good.com"), reopened.items().first().map(|e| e.site.as_str()));
}

#[test]
fn concurrent_create_only_one_wins() {
    const N: usize = 4;
    let dir = TempDir::new();
    let barrier = Arc::new(Barrier::new(N));
    let mut handles = Vec::new();
    for _ in 0..N {
        let dir = dir.path().to_path_buf();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            VaultStore::create(&dir, MASTER)
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(1, results.iter().filter(|r| r.is_ok()).count());
    for r in results.into_iter().flatten() {
        drop(r);
    }
    assert!(VaultStore::try_unlock(dir.path(), MASTER).is_ok());
}

#[test]
fn close_via_one_arc_immediately_locks_out_other_clones() {
    let dir = TempDir::new();
    let (store, _) = VaultStore::create(dir.path(), MASTER).unwrap();
    let shared = Arc::new(store);
    let background = Arc::clone(&shared);

    shared.close();
    let err = background.try_add(default_entry("after-lock.com")).unwrap_err();
    assert!(err.message().contains("已锁定"), "{err}");
    assert!(background.items().is_empty());
    drop(background);
    drop(shared);

    // 磁盘上的库未受影响，重新解锁仍在
    assert!(VaultStore::try_unlock(dir.path(), MASTER).is_ok());
}
