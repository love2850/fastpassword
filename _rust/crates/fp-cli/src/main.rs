//! FastPassword Rust 版命令行（`fp`）。
//!
//! 用途：与 C# 版并排比对派生结果、跑自检、查看/创建保险库。

use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;

use fp_core::{Charset, FpParams, derive, self_check, strength, validation};
use fp_storage::VaultStore;
use zeroize::Zeroizing;

const USAGE: &str = "\
FastPassword Rust 版命令行（fp）

安全提示：命令行参数会暴露在进程命令行与 shell 历史中。
推荐用 --master - 从标准输入传入（或管道 printf），避免把秘密写进参数列表。

用法:
  fp derive --master - --site <区分代号> [--account <账号>]
            [--length 12..32] [--charset 62|70] [--no-strict]
      生成站点密码。--master - 从标准输入读一行主密码（兼容旧的 --master <主密码>，但不推荐）。
  fp strength -                      从标准输入读一行评估强度（也兼容 fp strength <密码>，不推荐）
  fp selfcheck [--no-nfc]            运行环境自检（Argon2 向量 + NFC 指纹）
  fp vault create <目录> --master -
      新建保险库并打印备份密钥（仅首次）
  fp vault list <目录> --master -
      解锁并列出保险库里的账号记录
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("错误: {e}");
            ExitCode::from(1)
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(command) = args.first().map(String::as_str) else {
        print!("{USAGE}");
        return Ok(());
    };
    let rest = &args[1..];
    match command {
        "derive" => cmd_derive(rest),
        "strength" => cmd_strength(rest),
        "selfcheck" => cmd_selfcheck(rest),
        "vault" => cmd_vault(rest),
        "help" | "-h" | "--help" => {
            print!("{USAGE}");
            Ok(())
        }
        other => Err(format!("未知命令: {other}\n\n{USAGE}")),
    }
}

/// 从 `--flag value` 形式的参数里取一个字符串值。
fn take_value(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("{flag} 后面缺少参数值"))
}

/// 从标准输入读**一行**主密码：管道输入读到换行即返回，交互终端按回车即返回，无需 Ctrl+Z/Ctrl+D。
fn read_stdin_line() -> Result<Zeroizing<String>, String> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprint!("请输入主密码后回车（注意：终端输入会回显；更安全的方式是用管道 printf）: ");
        let _ = std::io::stderr().flush();
    }
    let mut s = String::new();
    stdin
        .lock()
        .read_line(&mut s)
        .map_err(|e| format!("读取标准输入失败：{e}"))?;
    while s.ends_with(['\n', '\r']) {
        s.pop();
    }
    Ok(Zeroizing::new(s))
}

fn read_master(value: &str) -> Result<Zeroizing<String>, String> {
    if value != "-" {
        return Ok(Zeroizing::new(value.to_string()));
    }
    read_stdin_line()
}

fn cmd_derive(args: &[String]) -> Result<(), String> {
    let mut master = None;
    let mut site = None;
    let mut account = String::new();
    let mut params = FpParams::DEFAULT;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--master" => master = Some(take_value(args, &mut i, "--master")?),
            "--site" => site = Some(take_value(args, &mut i, "--site")?),
            "--account" => account = take_value(args, &mut i, "--account")?,
            "--length" => {
                let v = take_value(args, &mut i, "--length")?;
                params.length = v
                    .parse()
                    .map_err(|_| format!("--length 不是整数：{v}"))?;
            }
            "--charset" => {
                let v = take_value(args, &mut i, "--charset")?;
                params.charset = match v.as_str() {
                    "62" => Charset::Alnum62,
                    "70" => Charset::AlnumSym70,
                    _ => return Err(format!("--charset 只能是 62 或 70，收到 {v}")),
                };
            }
            "--no-strict" => params.strict = false,
            other => return Err(format!("derive 不认识的参数：{other}")),
        }
        i += 1;
    }

    let master = read_master(&master.ok_or("缺少 --master（传 - 表示从标准输入读）")?)?;
    let site = site.ok_or("缺少 --site")?;

    let result = derive::generate(&master, &site, &account, &params).map_err(|e| e.to_string())?;
    println!("{}", result.password);
    eprintln!("尝试次数: {}", result.attempts);

    let warnings = validation::collect_warnings(&master, &site, &account);
    for w in warnings {
        eprintln!("提示: {w}");
    }
    Ok(())
}

fn cmd_strength(args: &[String]) -> Result<(), String> {
    let arg = args.first().ok_or("用法: fp strength - （从标准输入读一行）")?;
    let password = if arg == "-" {
        read_stdin_line()?
    } else {
        Zeroizing::new(arg.clone())
    };
    let r = strength::evaluate(&password);
    println!("熵:   {:.1} bit", r.entropy_bits);
    println!("分级: {:?}", r.level);
    println!("占比: {}%", strength::to_percent(&r));
    println!("建议: {}", r.advice);
    Ok(())
}

fn cmd_selfcheck(args: &[String]) -> Result<(), String> {
    let include_nfc = !args.iter().any(|a| a == "--no-nfc");
    let report = self_check::run(include_nfc);
    println!("Argon2 向量: {}", if report.argon2_ok { "通过" } else { "失败" });
    if report.nfc_fingerprint_checked {
        println!(
            "NFC 指纹:    {} ({})",
            if report.nfc_fingerprint_ok { "与基线一致" } else { "与基线不同" },
            report.actual_nfc_fingerprint.as_deref().unwrap_or("")
        );
    }
    for p in &report.problems {
        println!("问题: {p}");
    }
    for w in &report.warnings {
        println!("提示: {w}");
    }
    println!("耗时: {:?}", report.elapsed);
    if report.is_healthy() {
        Ok(())
    } else {
        Err("自检未通过（Argon2 向量与基线不符）".to_string())
    }
}

fn cmd_vault(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(format!("用法: fp vault <create|list> <目录> --master <主密码>\n\n{USAGE}"));
    };
    let rest = &args[1..];
    let Some(dir) = rest.first() else {
        return Err("缺少保险库目录".to_string());
    };
    let mut master = None;
    let mut i = 1;
    while i < rest.len() {
        match rest[i].as_str() {
            "--master" => master = Some(take_value(rest, &mut i, "--master")?),
            other => return Err(format!("vault 不认识的参数：{other}")),
        }
        i += 1;
    }
    let master = read_master(&master.ok_or("缺少 --master（传 - 表示从标准输入读）")?)?;
    let dir = std::path::PathBuf::from(dir);

    match sub {
        "create" => {
            let (_store, recovery_key) = VaultStore::create(&dir, &master).map_err(|e| e.to_string())?;
            println!("已创建保险库：{}", dir.join("fastpassword.db").display());
            println!("备份密钥（请立即抄写，只显示这一次）：");
            println!("{recovery_key}");
            Ok(())
        }
        "list" => {
            let store = VaultStore::try_unlock(&dir, &master)?;
            let items = store.items();
            if items.is_empty() {
                println!("（清单为空）");
            }
            for entry in &items {
                println!(
                    "{}\t{}\t{}\t{}-{}位\t{}",
                    entry.id.simple(),
                    entry.site,
                    entry.account,
                    match entry.charset {
                        Charset::Alnum62 => "62",
                        Charset::AlnumSym70 => "70",
                    },
                    entry.length,
                    entry.display_title()
                );
            }
            if let Some(warning) = store.load_warning() {
                eprintln!("警告: {warning}");
            }
            Ok(())
        }
        other => Err(format!("vault 不认识的子命令：{other}")),
    }
}
