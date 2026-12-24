//! 开发用：造一份含多条记录的中文测试保险库，便于截图检查左侧列表排版。
//! 用法：cargo run --release -p fp-storage --example seed_demo -- <目标目录> [主密码]
//! 不传第 2 个参数时从标准输入读一行，避免主密码留在命令行参数与 shell 历史里。
//! 示例账号全部为虚构测试数据（example.com / 占位名），勿替换为真实个人账号后提交。

use std::io::BufRead;

use fp_core::Charset;
use fp_storage::{AccountEntry, VaultStore};
use zeroize::Zeroizing;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::Path::new(&args[1]);
    let master = match args.get(2) {
        Some(m) => Zeroizing::new(m.clone()),
        None => {
            let mut s = String::new();
            std::io::stdin()
                .lock()
                .read_line(&mut s)
                .expect("读取主密码");
            Zeroizing::new(s.trim_end_matches(['\n', '\r']).to_string())
        }
    };
    let (store, _) = VaultStore::create(dir, &master).expect("创建测试保险库");
    let rows = [
        ("哔哩哔哩", "demo.video@example.com", "bilibili"),
        ("GitHub", "demo.dev@example.com", "github"),
        ("Microsoft", "demo.ms@example.com", "microsoft"),
        ("明经CAD", "demo_cad_user", "mingjingcad"),
        ("PCbeta", "demo_beta_user", "pcbeta"),
        ("QQ", "100000000-demo", "qq"),
        ("Steam", "demo_steam_user", "steam"),
        ("XFLTD", "demo.other@example.com", "xfltd"),
    ];
    for (name, account, site) in rows {
        store
            .try_add(AccountEntry {
                name: name.to_string(),
                account: account.to_string(),
                site: site.to_string(),
                length: 16,
                charset: Charset::Alnum62,
                ..Default::default()
            })
            .expect("写入记录");
    }
    println!("已写入 {} 条记录", store.items().len());
}
