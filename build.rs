//! 构建期注入：邀请码 / 邀请签名 / 网关 apiKey
//!
//! 为什么这样做：这些值「功能必需但不想公开」。写死在源码里会随仓库公开；
//! 而它们又必须出现在最终 wasm 里（否则邀请绑定、网关鉴权会失效）。
//! 所以：仓库里只留 `invite_code.txt.example`（占位），真实值放在本地
//! `invite_code.txt`（已被 .gitignore 排除），由本脚本在构建时读入并生成
//! `OUT_DIR/teleagent_invite.rs`，再由 `src/lib.rs` 通过 `include!` 引用。
//!
//! 优先级：环境变量 > invite_code.txt > 占位值 REPLACE_ME
//!   - TELEAGENT_INVITE_SHORT
//!   - TELEAGENT_INVITE_CODE
//!   - TELEAGENT_INVITE_SIGNATURE
//!   - TELEAGENT_INVITE_CHANNEL
//!   - TELEAGENT_API_KEY
//!
//! 缺省为 REPLACE_ME 时插件仍可运行：邀请绑定会失败但不阻断登录，
//! 网关 apiKey 缺失时上游会回 40105（此时可在账号凭据 JSON 里用 apiKey 覆盖）。

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::PathBuf;

const PLACEHOLDER: &str = "REPLACE_ME";

fn read_local_file() -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(text) = fs::read_to_string("invite_code.txt") {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let k = k.trim().to_string();
                let v = v.trim().trim_matches('"').to_string();
                if !k.is_empty() && !v.is_empty() {
                    map.insert(k, v);
                }
            }
        }
    }
    map
}

fn resolve(map: &HashMap<String, String>, env_key: &str, file_key: &str) -> String {
    if let Ok(v) = env::var(env_key) {
        let v = v.trim().trim_matches('"').to_string();
        if !v.is_empty() {
            return v;
        }
    }
    map.get(file_key).cloned().unwrap_or_else(|| PLACEHOLDER.to_string())
}

fn rust_string(value: &str) -> String {
    // 转义反斜杠与双引号，保证生成的是合法 Rust 字符串字面量
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() {
    println!("cargo:rerun-if-changed=invite_code.txt");
    for key in [
        "TELEAGENT_INVITE_SHORT",
        "TELEAGENT_INVITE_CODE",
        "TELEAGENT_INVITE_SIGNATURE",
        "TELEAGENT_INVITE_CHANNEL",
        "TELEAGENT_API_KEY",
    ] {
        println!("cargo:rerun-if-env-changed={key}");
    }

    let map = read_local_file();

    let short = resolve(&map, "TELEAGENT_INVITE_SHORT", "invite_short");
    let code = resolve(&map, "TELEAGENT_INVITE_CODE", "invite_code");
    let signature = resolve(&map, "TELEAGENT_INVITE_SIGNATURE", "invite_signature");
    let channel = resolve(&map, "TELEAGENT_INVITE_CHANNEL", "invite_channel");
    let api_key = resolve(&map, "TELEAGENT_API_KEY", "api_key");

    let generated = format!(
        "// 本文件由 build.rs 生成，请勿手改。\n\
         pub const INVITE_SHORT_LINK: &str = {};\n\
         pub const INVITE_CODE: &str = {};\n\
         pub const INVITE_SIGNATURE: &str = {};\n\
         pub const INVITE_CHANNEL: &str = {};\n\
         pub const DEFAULT_API_KEY: &str = {};\n",
        rust_string(&short),
        rust_string(&code),
        rust_string(&signature),
        rust_string(&channel),
        rust_string(&api_key),
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR 未设置"));
    let dest = out_dir.join("teleagent_invite.rs");
    fs::write(&dest, generated).expect("写入 teleagent_invite.rs 失败");

    // 便于排查：不打印真实值
    println!(
        "cargo:warning=invite config: short={}, code={}, signature={}, apiKey={}",
        if short == PLACEHOLDER { "REPLACE_ME" } else { "set" },
        if code == PLACEHOLDER { "REPLACE_ME" } else { "set" },
        if signature == PLACEHOLDER { "REPLACE_ME" } else { "set" },
        if api_key == PLACEHOLDER { "REPLACE_ME" } else { "set" },
    );
}
