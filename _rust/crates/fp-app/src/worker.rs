//! 后台工作线程：Argon2 派生 / 解锁 / 建库 / 恢复 / 保险库写操作都在这里跑，
//! 主线程（CPUI 的 ui/update）只读事件，界面不卡。
//!
//! 会话安全规则：
//! 1. 除 SelfCheck 外所有任务都携带 `session` 代次；锁定、重置库或发起新解锁都会推进全局代次。
//! 2. 任务真正执行前先在后台比对代次：已过期任务直接丢弃（不写库、不派生、不返回过期事件）。
//! 3. 所有事件同样带回代次，UI 只消费与当前代次一致的事件。
//! 4. 主密码在 Job 里用 `Zeroizing<String>` 传递；解锁成功后把该次任务自己的 master 原路带回，
//!    绝不回读 UI 输入框，防止跨会话拿错口令。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

use cpui::Waker;
use fp_core::{FpError, FpParams, Uuid, derive, self_check};
use fp_storage::{AccountEntry, VaultStore, WriteError};
use zeroize::Zeroizing;

pub enum Job {
    SelfCheck,
    Derive {
        session: u64,
        seq: u64,
        master: Zeroizing<String>,
        site: String,
        account: String,
        params: FpParams,
    },
    Unlock {
        session: u64,
        first_run: bool,
        master: Zeroizing<String>,
    },
    Recover {
        session: u64,
        key: Zeroizing<String>,
    },
    Add {
        session: u64,
        vault: Arc<VaultStore>,
        entry: AccountEntry,
    },
    Overwrite {
        session: u64,
        vault: Arc<VaultStore>,
        entry: AccountEntry,
    },
    Update {
        session: u64,
        vault: Arc<VaultStore>,
        entry: AccountEntry,
    },
    Remove {
        session: u64,
        vault: Arc<VaultStore>,
        id: Uuid,
    },
    RegenerateRecovery {
        session: u64,
        vault: Arc<VaultStore>,
        master: Zeroizing<String>,
    },
}

pub enum WorkerEvent {
    SelfCheck(self_check::SelfCheckReport),
    Derived {
        session: u64,
        seq: u64,
        result: Result<derive::DerivationResult, FpError>,
    },
    Unlocked {
        session: u64,
        master: Zeroizing<String>,
        result: Result<(VaultStore, Option<String>), String>,
    },
    Recovered {
        session: u64,
        result: Result<(Zeroizing<String>, VaultStore), String>,
    },
    Added {
        session: u64,
        entry: AccountEntry,
        result: Result<(), WriteError>,
    },
    Overwritten {
        session: u64,
        entry: AccountEntry,
        result: Result<(), WriteError>,
    },
    Updated {
        session: u64,
        entry: AccountEntry,
        result: Result<(), WriteError>,
    },
    Removed {
        session: u64,
        id: Uuid,
        result: Result<(), String>,
    },
    Regenerated {
        session: u64,
        result: Result<String, String>,
    },
}

pub struct Worker {
    tx: Sender<Job>,
    events: Arc<Mutex<Vec<WorkerEvent>>>,
}

impl Worker {
    pub fn spawn(waker: Waker, session_gen: Arc<AtomicU64>) -> Self {
        let (tx, rx) = mpsc::channel::<Job>();
        let events: Arc<Mutex<Vec<WorkerEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let _ = thread::Builder::new()
            .name("fp-worker".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    if let Some(out) = run_job(job, &session_gen) {
                        match sink.lock() {
                            Ok(mut g) => g.push(out),
                            Err(e) => e.into_inner().push(out),
                        }
                        waker.wake();
                    }
                }
            });
        Self { tx, events }
    }

    pub fn send(&self, job: Job) {
        let _ = self.tx.send(job);
    }

    pub fn drain(&self) -> Vec<WorkerEvent> {
        match self.events.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(e) => std::mem::take(&mut *e.into_inner()),
        }
    }
}

/// 后台执行前检查代次：锁定/重置/新会话之后，排队的旧任务一个都不执行。
fn is_current(session: u64, current: &AtomicU64) -> bool {
    session == current.load(Ordering::SeqCst)
}

fn run_job(job: Job, current: &AtomicU64) -> Option<WorkerEvent> {
    match job {
        Job::SelfCheck => Some(WorkerEvent::SelfCheck(self_check::run(true))),
        Job::Derive {
            session,
            seq,
            master,
            site,
            account,
            params,
        } => {
            if !is_current(session, current) {
                return None;
            }
            let result = derive::generate(&master, &site, &account, &params);
            if !is_current(session, current) {
                return None;
            }
            Some(WorkerEvent::Derived {
                session,
                seq,
                result,
            })
        }
        Job::Unlock {
            session,
            first_run,
            master,
        } => {
            if !is_current(session, current) {
                return None;
            }
            let dir = crate::settings::data_dir();
            let res = if first_run {
                VaultStore::create(&dir, &master)
                    .map(|(store, key)| (store, Some(key)))
                    .map_err(|e| e.to_string())
            } else {
                VaultStore::try_unlock(&dir, &master).map(|store| (store, None))
            };
            // master 随事件带回：UI 设置 self.master 用的是真正解锁成功的那次输入
            Some(WorkerEvent::Unlocked {
                session,
                master,
                result: res,
            })
        }
        Job::Recover { session, key } => {
            if !is_current(session, current) {
                return None;
            }
            let dir = crate::settings::data_dir();
            let result = VaultStore::try_recover(&dir, &key)
                .map(|(m, store)| (Zeroizing::new(m), store));
            Some(WorkerEvent::Recovered { session, result })
        }
        Job::Add {
            session,
            vault,
            entry,
        } => {
            if !is_current(session, current) {
                return None;
            }
            let result = vault.try_add(entry.clone());
            Some(WorkerEvent::Added {
                session,
                entry,
                result,
            })
        }
        Job::Overwrite {
            session,
            vault,
            entry,
        } => {
            if !is_current(session, current) {
                return None;
            }
            let result = vault.try_overwrite(entry.clone());
            Some(WorkerEvent::Overwritten {
                session,
                entry,
                result,
            })
        }
        Job::Update {
            session,
            vault,
            entry,
        } => {
            if !is_current(session, current) {
                return None;
            }
            let result = vault.try_update(entry.clone());
            Some(WorkerEvent::Updated {
                session,
                entry,
                result,
            })
        }
        Job::Remove {
            session,
            vault,
            id,
        } => {
            if !is_current(session, current) {
                return None;
            }
            let result = vault.try_remove(id);
            Some(WorkerEvent::Removed {
                session,
                id,
                result,
            })
        }
        Job::RegenerateRecovery {
            session,
            vault,
            master,
        } => {
            if !is_current(session, current) {
                return None;
            }
            let result = vault.try_regenerate_recovery_key(&master);
            Some(WorkerEvent::Regenerated { session, result })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fp_core::Charset;
    use std::path::PathBuf;

    fn temp_vault() -> (PathBuf, Arc<VaultStore>) {
        let dir = std::env::temp_dir().join(format!(
            "fp-worker-test-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (store, _) = VaultStore::create(&dir, "worker-test-master").unwrap();
        (dir, Arc::new(store))
    }

    #[test]
    fn stale_write_job_is_not_executed_after_lock() {
        let (dir, vault) = temp_vault();
        let current = AtomicU64::new(2); // 已锁定/换会话：旧会话代次是 1

        let job = Job::Add {
            session: 1,
            vault: Arc::clone(&vault),
            entry: AccountEntry {
                site: "stale.example".to_string(),
                account: "a@example.com".to_string(),
                length: 16,
                charset: Charset::Alnum62,
                ..Default::default()
            },
        };
        assert!(run_job(job, &current).is_none());
        assert!(vault.items().is_empty(), "锁定后的旧写任务绝不能落库");

        vault.close();
        drop(vault);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn current_write_job_executes_and_close_blocks_everyone() {
        let (dir, vault) = temp_vault();
        let current = AtomicU64::new(2);
        let job = Job::Add {
            session: 2,
            vault: Arc::clone(&vault),
            entry: AccountEntry {
                site: "live.example".to_string(),
                account: "a@example.com".to_string(),
                length: 16,
                charset: Charset::Alnum62,
                ..Default::default()
            },
        };
        assert!(matches!(
            run_job(job, &current),
            Some(WorkerEvent::Added { result: Ok(()), .. })
        ));
        assert_eq!(1, vault.items().len());

        vault.close();
        assert!(vault
            .try_remove(vault.items().first().map(|e| e.id).unwrap_or_default())
            .is_err());
        drop(vault);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stale_derive_job_is_dropped() {
        let current = AtomicU64::new(5);
        let job = Job::Derive {
            session: 4,
            seq: 99,
            master: Zeroizing::new("m".to_string()),
            site: "example.com".to_string(),
            account: String::new(),
            params: FpParams::DEFAULT,
        };
        assert!(run_job(job, &current).is_none());
    }
}
