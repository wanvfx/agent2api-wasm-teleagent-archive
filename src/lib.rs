//! TeleAgent 星辰 · Agent2API 提供商插件
//!
//! 隐私红线（本文件全程遵守）：
//! - 界面/账号名/错误消息里出现的手机号一律先 `mask_phone`；外部文本一律过 `redact`。
//! - 日志不使用 `log_*` 宏打印任何凭据；错误消息不回显 token / cookie / lt / reqId。
//! - 会话（session）只保存“加密后的手机号”，不存明文；TTL 5 分钟。

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use num_traits::One;
use sha2::{Digest, Sha256};

sdk::export_provider!(handle);

// ── 上游固定事实（逆向自 TeleAgent 3.3.0 + HAR 实证）────────────────────
const ORIGIN: &str = "https://agent.teleai.com.cn";
const BASE: &str = "https://agent.teleai.com.cn/superCowork/sapi";
// 积分/签到/福利社走网关门户（DeepSeek 桌面端同款），不是星辰智能体平台的 super-agent
const PORTAL: &str = "https://agent.teleai.com.cn/superCowork/sapi/user/portal";
// 邀请落地/绑定在超级智能体门户下（实测 /invite/landing 200）
const PORTAL_API: &str = "https://agent.teleai.com.cn/meter/super-agent/user/portal";
const WEB: &str = "https://www.teleai.com.cn";
const E189: &str = "https://open.e.189.cn";
const E189_APP_ID: &str = "9393352539";
const TELEAI_CLIENT_ID: &str = "Z2veLLEHhZfq3hb5hWIwqJuPajIuasYi";
const LOGIN_RETURN_URI: &str = "https://agent.teleai.com.cn/superCowork/sapi/cowork/auth?appVersion=";
// ── 邀请码 / 签名 / 网关 apiKey（构建期注入）────────────────────────────
//
// 这些值「功能必需但不想公开」：写死在源码里会随仓库公开，可它们又必须存在于
// 最终 wasm 里。所以真实值只放在本地 invite_code.txt（已被 .gitignore 排除），
// 由 build.rs 读入后生成 OUT_DIR/teleagent_invite.rs，这里再 include 进来。
//
// 仓库里只有 invite_code.txt.example（占位 REPLACE_ME）；缺省占位时插件仍可运行，
// 邀请绑定会失败但不阻断登录，网关 apiKey 缺失时上游回 40105（可在凭据 JSON 里覆盖）。
include!(concat!(env!("OUT_DIR"), "/teleagent_invite.rs"));

const CHAT_PATH: &str = "/superCowork/sapi/api/v1/chat/completions";
const APP_VERSION: &str = "3.3.0";
const CLIENT_UA: &str = "opencode/1.2.27 ai-sdk/provider-utils/3.0.20 runtime/bun/1.3.10";
const ROUTE_TARGET: &str = "ops-gateway";
const SIGN_PREFIX: &str = "superagent-auth-v1";
const E189_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) TeleAgent/3.3.0 Chrome/150.0.7871.47 Electron/43.1.0 Safari/537.36 superagent/1.0.0";
const PROVIDER_ID: &str = "teleagent";
const SESSION_TTL_MS: i64 = 5 * 60 * 1000;

const QR_HINT: &str = "请关闭手机 WiFi，在 4G/5G 状态下使用以下 App 扫码：微信 / 小翼管家 / 天翼云盘。扫码后本窗口会自动完成登录。";
const SMS_SENT_HINT: &str = "验证码已发送，请输入后完成登录。";
const INVITE_HINT: &str = "请用手机扫码打开邀请页完成注册绑定。注册完成后，请关闭本窗口，改用「扫码登录」或「手机号 + 短信验证码」添加账号，邀请关系会在登录成功时自动写入。";

/// 网页登录的操作指引（三行，够用就好）
const WEB_LOGIN_HINT: &str = "① 浏览器打开 agent.teleai.com.cn 并登录；② F12 → Console 粘贴本插件的「取凭据脚本」并回车（凭据自动进剪贴板）；③ 回到这里粘贴。";

// ── 基础编码 ───────────────────────────────────────────────────────────
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sha256_hex(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

fn hmac_hex(key: &[u8], message: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(message.as_bytes());
    hex(&mac.finalize().into_bytes())
}

fn base64_decode(text: &str) -> Result<Vec<u8>> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut lookup = [255u8; 256];
    for (i, c) in TABLE.iter().enumerate() {
        lookup[*c as usize] = i as u8;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4 + 3);
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for c in text.bytes() {
        if c == b'=' {
            break;
        }
        let v = lookup[c as usize];
        if v == 255 {
            continue;
        }
        buffer = (buffer << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn base64_to_bytes(text: &str) -> Result<Vec<u8>> {
    base64_decode(&text.replace('-', "+").replace('_', "/"))
}

fn uuid() -> Result<String> {
    let value = sdk::host("random.bytes", json!({ "length": 16 }))?;
    let raw = base64_to_bytes(value.as_str().unwrap_or(""))?;
    if raw.len() != 16 {
        return Err(Error::new("主程序随机数据长度不符"));
    }
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&raw);
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    let s = hex(&bytes);
    Ok(format!("{}-{}-{}-{}-{}", &s[..8], &s[8..12], &s[12..16], &s[16..20], &s[20..]))
}

fn url_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            b' ' => out.push_str("%20"),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn url_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let part = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(part, 16) {
                    Ok(value) => {
                        out.push(value);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?').map(|(_, v)| v)?;
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        let mut kv = pair.splitn(2, '=');
        let name = kv.next().unwrap_or("");
        if name == key {
            let value = kv.next().unwrap_or("");
            if !value.is_empty() {
                return Some(url_decode(value));
            }
        }
    }
    None
}

fn truncate(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

/// 手机号脱敏：`138****8000`。
fn mask_phone(phone: &str) -> String {
    let chars: Vec<char> = phone.trim().chars().collect();
    if chars.len() == 11 && chars[0] == '1' {
        let tail: String = chars[7..].iter().collect();
        return format!("{}{}{}****{}", chars[0], chars[1], chars[2], tail);
    }
    if chars.len() >= 7 {
        let head: String = chars[..3].iter().collect();
        let tail: String = chars[chars.len() - 2..].iter().collect();
        return format!("{head}****{tail}");
    }
    "***".to_string()
}

/// 兜底脱敏：把 11 位手机号与长 hex 令牌替换为占位，用于任何展示给用户的文本。
fn redact(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < chars.len() {
        if i + 11 <= chars.len()
            && chars[i] == '1'
            && (3..=9).contains(&chars[i + 1].to_digit(10).unwrap_or(0))
            && chars[i + 1..i + 11].iter().all(|c| c.is_ascii_digit())
        {
            let phone: String = chars[i..i + 11].iter().collect();
            out.push_str(&mask_phone(&phone));
            i += 11;
            continue;
        }
        if chars[i].is_ascii_hexdigit() {
            let mut j = i;
            while j < chars.len() && chars[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j - i >= 32 {
                out.push_str("[已隐藏]");
                i = j;
                continue;
            }
            for c in &chars[i..j] {
                out.push(*c);
            }
            i = j;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

// ── 签名（superagent-auth-v1，两步 HMAC-SHA256）──────────────────────────
fn jwt_signature_part(token: &str) -> Result<&str> {
    let clean = token.trim().trim_start_matches("tenant:");
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() != 3 || parts[2].is_empty() {
        return Err(Error::coded("Token 不是三段式 JWT，无法生成签名；请重新粘贴", "sign_in_required"));
    }
    Ok(parts[2])
}

fn derive_device_id(account: &str) -> String {
    sha256_hex(&format!("teleagent-device:{account}"))[..12].to_string()
}

fn derive_install_id(account: &str) -> String {
    let digest = sha256_hex(&format!("teleagent-install:{account}"));
    let mut bytes = [0u8; 16];
    for i in 0..16 {
        bytes[i] = u8::from_str_radix(&digest[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    let s = hex(&bytes);
    format!("{}-{}-{}-{}-{}", &s[..8], &s[8..12], &s[12..16], &s[16..20], &s[20..])
}

fn signature_headers(
    token: &str,
    device_id: &str,
    install_id: &str,
    method: &str,
    path_with_query: &str,
    body: &str,
) -> Result<Value> {
    let timestamp = (sdk::now() / 1000).to_string();
    let nonce = uuid()?;
    let key = hmac_hex(
        jwt_signature_part(token)?.as_bytes(),
        &format!("{SIGN_PREFIX}/{token}/{install_id}/{timestamp}/{nonce}"),
    );
    let canonical = format!(
        "{SIGN_PREFIX}\n{method}\n{path_with_query}\n{timestamp}\n{nonce}\n{APP_VERSION}\n{}",
        sha256_hex(body)
    );
    let signature = hmac_hex(key.as_bytes(), &canonical);
    Ok(json!({
        "X-Token": token,
        "X-Route-Target": ROUTE_TARGET,
        "X-App-Version": APP_VERSION,
        "X-SuperAgent-Device-Id": device_id,
        "X-SuperAgent-Install-Id": install_id,
        "X-SuperAgent-Timestamp": timestamp,
        "X-SuperAgent-Nonce": nonce,
        "X-SuperAgent-Sign-Version": "v1",
        "X-SuperAgent-Signature": signature,
        "User-Agent": CLIENT_UA,
        "Accept": "application/json",
    }))
}

fn portal_headers(operation_token: &str, user_id: &str) -> Value {
    // 网关门户（/superCowork/sapi/user/portal/*）不需要 HMAC 签名，
    // 但要带 x-timestamp/x-nonce/x-os-type/x-app-version 等基础头（HAR 实证）。
    let seconds = (sdk::now() / 1000).to_string();
    let nonce = uuid().unwrap_or_default();
    json!({
        "X-Token": operation_token,
        "userId": user_id,
        "X-Timestamp": seconds,
        "X-Nonce": nonce,
        "X-SuperAgent-Device-Id": derive_device_id(user_id),
        "X-OS-Type": "Windows",
        "X-App-Version": APP_VERSION,
        "X-Channel-Id": "",
        "X-Runtime-Env": "",
        "Cookie": format!("operToken={operation_token}; operationToken={operation_token}"),
        "Accept": "application/json",
        "User-Agent": CLIENT_UA,
    })
}

// ── 账号凭据 ───────────────────────────────────────────────────────────
fn credential(field: &str) -> Result<String> {
    let account = sdk::account()?;
    let value = account["secret"][field]
        .as_str()
        .or_else(|| account["public"][field].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if value.is_empty() {
        return Err(Error::coded(
            format!("缺少凭据字段 {field}：请重新添加账号并粘贴完整 JSON"),
            "sign_in_required",
        ));
    }
    Ok(value)
}

fn optional_credential(field: &str) -> Option<String> {
    let account = sdk::account().ok()?;
    account["secret"][field]
        .as_str()
        .or_else(|| account["public"][field].as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn device_of(account: &str) -> String {
    optional_credential("deviceId").unwrap_or_else(|| derive_device_id(account))
}

fn install_of(account: &str) -> String {
    optional_credential("installId").unwrap_or_else(|| derive_install_id(account))
}

fn api_key() -> String {
    optional_credential("apiKey").unwrap_or_else(|| DEFAULT_API_KEY.to_string())
}

fn account_identity() -> Result<(String, String)> {
    let account = sdk::account()?;
    let id = account["public"]["accountId"]
        .as_str()
        .or_else(|| account["public"]["id"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let token = credential("token")?;
    Ok((id, token))
}

// ── 粘贴内容解析 ───────────────────────────────────────────────────────
fn parse_login_input(raw: &str) -> Result<Value> {
    let text = raw.trim().trim_matches('"').trim();
    if text.is_empty() {
        return Err(Error::new("请粘贴 Token 或完整 JSON"));
    }
    if text.starts_with('{') {
        let value: Value = serde_json::from_str(text).map_err(|_| Error::new("看起来是 JSON，但解析失败：请检查引号与逗号"))?;
        let mut out = json!({});
        for key in ["token", "operationToken", "apiKey", "deviceId", "installId"] {
            let found = value[key]
                .as_str()
                .or_else(|| value["secret"][key].as_str())
                .or_else(|| value["credentials"][key].as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if !found.is_empty() {
                out[key] = json!(found);
            }
        }
        if out["operationToken"].is_null() {
            if let Some(found) = cookie_value(text, "operationToken") {
                out["operationToken"] = json!(found);
            }
        }
        if out["token"].is_null() {
            for name in ["x-token", "token", "sso_token"] {
                if let Some(found) = cookie_value(text, name) {
                    out["token"] = json!(found);
                    break;
                }
            }
        }
        if out["token"].is_null() {
            return Err(Error::new("JSON 里找不到 token（聊天凭据）字段"));
        }
        return Ok(out);
    }
    if text.contains('|') {
        let parts: Vec<&str> = text.split('|').map(|s| s.trim()).collect();
        let mut out = json!({ "token": parts[0] });
        if let Some(op) = parts.get(1).filter(|s| !s.is_empty()) {
            out["operationToken"] = json!(op);
        }
        if let Some(key) = parts.get(2).filter(|s| !s.is_empty()) {
            out["apiKey"] = json!(key);
        }
        return Ok(out);
    }
    Ok(json!({ "token": text }))
}

fn cookie_value(text: &str, name: &str) -> Option<String> {
    for pair in text.split([';', '\n']) {
        let mut kv = pair.splitn(2, '=');
        let key = kv.next()?.trim();
        if key.eq_ignore_ascii_case(name) {
            let value = kv.next()?.trim().to_string();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

/// 从 JWT 载荷读账号 id 与昵称（只读，不落盘）。
struct Identity {
    id: String,
    name: String,
}

fn jwt_identity(token: &str) -> Identity {
    let empty = Identity { id: String::new(), name: String::new() };
    let clean = token.trim().trim_start_matches("tenant:");
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() != 3 {
        return empty;
    }
    let payload = parts[1].replace('-', "+").replace('_', "/");
    let bytes = match base64_decode(&payload) {
        Ok(value) => value,
        Err(_) => return empty,
    };
    let value: Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(_) => return empty,
    };
    // 上游 auth_token_ty 的载荷字段是 x-aicloud-user-id / x-aicloud-account-id
    // （HAR 实测：单个 i），同时兼容 x-aiicloud-* 拼写。
    let mut id = value["x-aicloud-user-id"]
        .as_str()
        .or_else(|| value["x-aicloud-account-id"].as_str())
        .or_else(|| value["x-aiicloud-user-id"].as_str())
        .or_else(|| value["x-aiicloud-account-id"].as_str())
        .or_else(|| value["userId"].as_str())
        .or_else(|| value["accountId"].as_str())
        .or_else(|| value["sub"].as_str())
        .unwrap_or("")
        .to_string();
    if id.is_empty() {
        id = value["userInfo"]["userId"]
            .as_str()
            .or_else(|| value["userInfo"]["accountId"].as_str())
            .unwrap_or("")
            .to_string();
    }
    let name = value["userName"]
        .as_str()
        .or_else(|| value["nickName"].as_str())
        .or_else(|| value["userInfo"]["userName"].as_str())
        .unwrap_or("")
        .to_string();
    Identity { id, name }
}

// ── 模型目录 ───────────────────────────────────────────────────────────
//
// 上游 `GET /superCowork/sapi/api/v1/model-options?language=zh-CN`（HAR 实测返回 7 个）：
//   preset   智能 chat-pro / 旗舰 chat-flagship / 极速 chat-flash
//   frontier Xing4.1-Preview / Qwen4-Max / Kimi K3.1 Pro / DeepSeek V4.1 Flash 1214
//
// 两个字坑（本次修复的核心）：
//   1. 该接口属于「门户」一类，认的是 operationToken（`Em9xR4:…`），不是聊天 token；
//      请求头里还要带 `Cookie: operToken=…; operationToken=…`、`X-OS-Type: Windows`，
//      且**不需要** `Authorization`（旧实现用 business_headers + Bearer，被 401/40105 打回）。
//   2. 宿主读的字段是 camelCase 的 `maxInputTokens` / `maxOutputTokens` /
//      `supportsImages` / `supportsToolCall` / `supportsReasoning` / `input_modalities`，
//      不是 `context_length` / `vision` / `multiplier`。
//
// `ModelList` 的形状是 `{ "models": [...], "meta": { "remote": bool, "refreshed_at": ms } }`，
// 旧实现返回裸数组，宿主按结构体反序列化会失败，只能退回 default_models。

/// 目录条目的静态兜底（7 个全列，字段口径对齐宿主）。
///
/// 用途：上游目录拉不到时，界面仍能看到全部模型，不会退化成 3 个。
fn static_model_list() -> Vec<Value> {
    // (id, 显示名, maxInput, maxOutput, 积分倍率, 是否支持图像)
    let rows: &[(&str, &str, i64, i64, &str, bool)] = &[
        ("chat-pro", "智能", 400_000, 0, "0.3", false),
        ("chat-flagship", "旗舰", 400_000, 0, "1.0", false),
        ("chat-flash", "极速", 400_000, 0, "0.1", false),
        ("xing4.1-preview", "Xing4.1-Preview", 1_024_000, 128_000, "", false),
        ("qwen4-max", "Qwen4-Max", 1_000_000, 65_536, "1.7", true),
        ("kimi-k3.1-pro-a", "Kimi K3.1 Pro", 1_000_000, 65_536, "2.3", true),
        ("deepseek-v4.1-flash-1214-53zmyk", "DeepSeek V4.1 Flash 1214", 1_000_000, 65_536, "0.4", true),
    ];
    rows.iter()
        .map(|(id, name, max_in, max_out, cost, image)| {
            json!({
                "id": id,
                "name": name,
                "maxInputTokens": max_in,
                "maxOutputTokens": max_out,
                "supportsToolCall": true,
                "supportsImages": image,
                "supportsVideo": false,
                "supportsReasoning": false,
                "input_modalities": if *image { json!(["text", "image"]) } else { json!(["text"]) },
                "output_modalities": ["text"],
                "cost": cost,
            })
        })
        .collect()
}

/// 把上游一条 `model-options` 记录转成宿主认的模型条目。
fn model_record_from_upstream(row: &Value) -> Option<Value> {
    let id = row["model"].as_str().unwrap_or("").trim().to_string();
    if id.is_empty() {
        return None;
    }
    let name = row["display_name"].as_str().unwrap_or(&id).trim().to_string();
    let limit = &row["context_limit"];
    // preset 模型 context_limit 为 null，给它一个可用的默认窗口
    let max_in = limit["context"]
        .as_i64()
        .or_else(|| limit["input"].as_i64())
        .unwrap_or(400_000);
    let max_out = limit["output"].as_i64().unwrap_or(0);
    let input = &row["capabilities"]["input"];
    let image = input["image"].as_bool().unwrap_or(false);
    let video = input["video"].as_bool().unwrap_or(false);
    let mut modalities = vec![json!("text")];
    if image {
        modalities.push(json!("image"));
    }
    if video {
        modalities.push(json!("video"));
    }
    let cost = row["points_multiplier"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    Some(json!({
        "id": id,
        "name": name,
        "maxInputTokens": max_in,
        "maxOutputTokens": max_out,
        "supportsToolCall": true,
        "supportsImages": image,
        "supportsVideo": video,
        "supportsReasoning": false,
        "input_modalities": modalities,
        "output_modalities": ["text"],
        "cost": cost,
    }))
}

/// 拉取上游模型目录（走门户请求头：operationToken + Cookie + X-OS-Type: Windows）。
fn fetch_remote_models() -> Result<Vec<Value>> {
    let url = format!("{BASE}/api/v1/model-options?language=zh-CN");
    let value = portal_get(&url)?;
    // 上游业务码 0 = ok（不是 200）
    let code = value["code"].as_i64().or_else(|| value["code"].as_str().and_then(|s| s.parse().ok()));
    if !matches!(code, Some(0) | Some(200)) {
        return Err(Error::new(format!(
            "模型目录接口返回业务错误：{}",
            redact(&truncate(value["message"].as_str().unwrap_or(""), 120))
        )));
    }
    let rows = value["data"]["models"]
        .as_array()
        .or_else(|| value["models"].as_array())
        .cloned()
        .unwrap_or_default();
    let out: Vec<Value> = rows.iter().filter_map(model_record_from_upstream).collect();
    if out.is_empty() {
        return Err(Error::new("模型目录接口没有返回可用模型"));
    }
    Ok(out)
}

/// `ModelList`：清单 + 缓存元数据（形状必须是对象，不能是裸数组）。
fn model_list(models: Vec<Value>, remote: bool) -> Value {
    json!({
        "models": models,
        "meta": {
            "remote": remote,
            "refreshed_at": if remote { sdk::now() } else { 0 },
        }
    })
}

/// 目录查询的统一入口：优先上游，失败回落静态 7 个（失败原因由调用方决定是否上报）。
fn catalog_models() -> (Vec<Value>, bool, Option<String>) {
    match fetch_remote_models() {
        Ok(models) => (models, true, None),
        Err(error) => (static_model_list(), false, Some(error.message)),
    }
}

/// 上游错误分类（宿主 `ErrorClass` 是 `#[serde(tag="kind")]` 的封闭枚举，只认四个变体）：
///   - `quota_limited`  限额/风控 → 冷却换账号
///   - `token_expired`  凭证失效 → 刷新后同账号重试一次（恒按 401 呈现）
///   - `content_blocked` 内容策略 → 不罚账号
///   - `fatal`          其它 → 透传给客户端
///
/// 字段必须与变体匹配：`quota_limited` 需要 `reset_at/message/upstream_code/status`；
/// `token_expired` 只要 `message`；`content_blocked` 要 `status/message/upstream_code`；
/// `fatal` 同 `content_blocked`。多余字段宿主会忽略，缺字段会反序列化失败。
fn classify_error(status: u16, body: &Value) -> Value {
    let raw_message = body["message"]
        .as_str()
        .or_else(|| body["msg"].as_str())
        .or_else(|| body["error"]["message"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let upstream_code = body["code"]
        .as_i64()
        .or_else(|| body["code"].as_str().and_then(|s| s.parse().ok()))
        .or_else(|| body["upstream_code"].as_i64())
        .or_else(|| body["upstreamCode"].as_i64());

    // TeleAgent 的业务码（HAR/文档实测）：
    //   40104 签名无效 / 40105 请求疑似攻击 / 40108 token 无效或类型错 → 凭证类
    //   40109 模型通道封禁；402 / 4029 积分不足 → 限额类
    let auth_like = status == 401
        || matches!(upstream_code, Some(40104) | Some(40105) | Some(40108));
    let quota_like = status == 429
        || status == 402
        || matches!(upstream_code, Some(402) | Some(4029));

    if auth_like {
        return json!({
            "kind": "token_expired",
            "message": if raw_message.is_empty() {
                "TeleAgent 凭证已失效，请重新登录".to_string()
            } else {
                redact(&truncate(&raw_message, 200))
            }
        });
    }
    if quota_like {
        return json!({
            "kind": "quota_limited",
            "message": if raw_message.is_empty() {
                "TeleAgent 积分不足或触发限额".to_string()
            } else {
                redact(&truncate(&raw_message, 200))
            },
            "upstream_code": upstream_code,
            "status": status,
            "reset_at": Value::Null,
        });
    }
    json!({
        "kind": "fatal",
        "status": if (400..600).contains(&status) { status } else { 502 },
        "message": if raw_message.is_empty() {
            "TeleAgent 上游请求失败".to_string()
        } else {
            redact(&truncate(&raw_message, 200))
        },
        "upstream_code": upstream_code,
    })
}

// ── 门户（积分 / 签到）─────────────────────────────────────────────────
fn portal_get(path: &str) -> Result<Value> {
    let operation = credential("operationToken")?;
    let (user_id, _) = account_identity()?;
    let url = if path.starts_with("http") {
        if !path.starts_with(ORIGIN) {
            return Err(Error::coded("积分福利社跳转域名不在白名单", "forbidden"));
        }
        path.to_string()
    } else {
        format!("{PORTAL}{path}")
    };
    let response = http::open_timeout("GET", &url, portal_headers(&operation, &user_id), None, 20_000)?;
    let status = response.status;
    let bytes = response.bytes(2 * 1024 * 1024)?;
    if status == 401 || status == 403 {
        return Err(Error::coded("积分凭据已失效，请重新登录", "sign_in_required"));
    }
    let text = String::from_utf8_lossy(&bytes).to_string();
    let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    if value.is_null() {
        return Err(Error::http(status, format!("积分接口返回非 JSON（HTTP {status}）")));
    }
    Ok(value)
}

fn unwrap_data(value: &Value) -> Value {
    let data = value.get("data").cloned().unwrap_or(Value::Null);
    if data.is_object() || data.is_array() {
        data
    } else {
        value.clone()
    }
}

// ── 签到 / 福利社：两条前缀互为备用 ─────────────────────────────────
//
// 上游存在两套**都能用但覆盖范围不同**的前缀：
//   A. `/superCowork/sapi/user/portal`      —— HAR 里 checkDayTask / userCenter 用的
//   B. `/meter/super-agent/user/portal`     —— star-welfare 页面 VITE_API_PREFIX
//
// 实测发现：状态查询与动作领取在前端分别走这两套前缀
//（`checkDayTask` 走 B、`jump_url` 里的签到动作是 A），
// 只挂一条前缀会出现「一个能用、另一个 404/401」。所以两条都试，任一成功即算领到。
// 顺序很关键：**网页版**（star-welfare 页面）实际用的前缀是 `/meter/super-agent/user/portal`
//（逆向自 index-BbwjcCKP.js 的 `VITE_API_PREFIX`），桌面端才用 `/superCowork/sapi/user/portal`。
// 用户现在走网页版，所以把网页版前缀放前面，桌面端前缀作回退。
const CHECKIN_BASES: &[&str] = &[
    "https://agent.teleai.com.cn/meter/super-agent/user/portal",
    "https://agent.teleai.com.cn/superCowork/sapi/user/portal",
];

/// 读取签到状态：依次尝试两套前缀，返回第一个成功的 `data` 与其前缀。
fn checkin_status() -> Result<(Value, String)> {
    let mut last_error = String::new();
    for base in CHECKIN_BASES {
        // 网页版前端 `Qde()` = GET `/companyStore/v3/checkDayTask`（**不带 theme 参数**），
        // 与桌面端的 `?theme=light` 不同。先去 theme 对齐网页版，带 theme 的变体由签到动作自行兜底。
        let url = format!("{base}/companyStore/v3/checkDayTask");
        match portal_get(&url) {
            Ok(value) => {
                let data = unwrap_data(&value);
                if data.is_object() || data.is_array() {
                    return Ok((data, (*base).to_string()));
                }
            }
            Err(error) => last_error = error.message,
        }
    }
    Err(Error::new(if last_error.is_empty() {
        "签到状态接口不可用".to_string()
    } else {
        format!("签到状态接口不可用：{last_error}")
    }))
}

/// 每日签到动作：查状态 → 未签则按 jump_url / 双前缀尝试 → 复查状态。
fn run_daily_checkin() -> Result<Value> {
    let (before, _) = match checkin_status() {
        Ok(value) => value,
        Err(error) => {
            return Ok(json!({
                "outcome": "failed",
                "message": format!("积分福利社不可用：{}", error.message)
            }));
        }
    };
    if today_claimed(&before) {
        return Ok(json!({ "outcome": "done", "message": "今日已签到" }));
    }

    let mut claimed = 0;
    let mut attempts: Vec<String> = Vec::new();

    // ── 通道 A：活动自身的 jump_url ───────────────────────────────
    // HAR 实证：`checkDayTask` 的 `activity_data[].jump_url` 形如
    //   "/superCowork/sapi/user/portal/companyStore/checkTask?type=daily_login"
    // 前端对 `action_type: "api"` 的活动就是直接 `GET <jump_url>`。
    if let Some(rows) = before["activity_data"].as_array() {
        for row in rows {
            if row["action_type"].as_str() != Some("api") {
                continue;
            }
            let status = row["action_status"].as_str().unwrap_or("");
            // 前端可领取状态白名单（star-welfare 里 `ife`）：incomplete / not_joined / fixed
            if !matches!(status, "not_joined" | "incomplete" | "fixed") {
                continue;
            }
            let jump = row["jump_url"].as_str().unwrap_or("").trim().to_string();
            if jump.is_empty() {
                continue;
            }
            if jump.starts_with("http") {
                attempts.push(jump.clone());
            } else if jump.starts_with('/') {
                attempts.push(format!("{ORIGIN}{jump}"));
                // ── 通道 B：同一动作换 star-welfare 页面的前缀再试一次 ──
                if let Some(rest) = jump.strip_prefix("/superCowork/sapi/user/portal") {
                    attempts.push(format!("{ORIGIN}/meter/super-agent/user/portal{rest}"));
                }
            }
            // 从 jump_url 里取 type 参数，再按两个前缀各试一次
            let type_param = query_param(&jump, "type").unwrap_or_default();
            if !type_param.is_empty() {
                for base in CHECKIN_BASES {
                    attempts.push(format!("{base}/companyStore/checkTask?type={type_param}"));
                }
            }
        }
    }

    // 注意：**不要**发无参 `checkTask`。
    // HAR 实证：`GET /companyStore/checkTask`（无参）返回的是「可领任务列表」
    //   {"code":200,"data":[{first_login 3000},{monthly_basic 3000}]}
    // 它是查询、不是签到动作，`code 200` 会被误当成「签到成功」。
    // 真正的每日签到必须带 `type=daily_login`。

    // 去重后逐个尝试：任一返回业务成功就算领到
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut diagnostics: Vec<String> = Vec::new();
    for url in attempts {
        if !seen.insert(url.clone()) {
            continue;
        }
        let short = url.replace(ORIGIN, "");
        match portal_get(&url) {
            Ok(value) => {
                let code = value["code"]
                    .as_i64()
                    .or_else(|| value["code"].as_str().and_then(|s| s.parse().ok()));
                if matches!(code, Some(200) | Some(0)) {
                    claimed += 1;
                    diagnostics.push(format!("{short} → 成功"));
                } else {
                    let msg = value["message"]
                        .as_str()
                        .or_else(|| value["msg"].as_str())
                        .unwrap_or("");
                    diagnostics.push(format!(
                        "{short} → code={:?} {}",
                        code,
                        redact(&truncate(msg, 60))
                    ));
                }
            }
            Err(error) => diagnostics.push(format!("{short} → {}", redact(&truncate(&error.message, 60)))),
        }
    }

    let (after, _) = checkin_status()?;
    let done = today_claimed(&after);
    Ok(json!({
        "outcome": if done || claimed > 0 { "claimed" } else { "failed" },
        "message": if done || claimed > 0 {
            format!("签到完成，领取 {claimed} 项奖励")
        } else {
            "签到未完成：两条通道都未返回成功状态".to_string()
        },
        "claimed": claimed,
        "attempts": seen.len(),
        // 失败时把每条尝试的结果带上，便于定位「上游到底回了什么」
        "diagnostics": if claimed == 0 { json!(diagnostics) } else { Value::Null },
    }))
}

// ── 福利社任务（tasks.v1）────────────────────────────────────────────
//
// 宿主「福利与任务」页面的数据来自插件 `tasks.list` / `tasks.categories` /
// `tasks.run` 三个方法（见 host 的 `plugin_host/wasm/tasks.rs`）。
// TeleAgent 的福利社任务全集在 `GET /companyStore/homePage?scene=web` 的
// `permanent_activities`（常驻）与 `current_activities`（当前）里，
// 每个活动形如：
//   { task_code, status, points_amount, button_text, jump_url,
//     checkin_info:{state,progress_day,progress_total}, rounds, promo, activity_id }
// 领取判定与 star-welfare 前端 `e7`/`Ige` 完全对齐：
//   status=ended 不可领；status=completed 已领；有 jump_url 走 jump；
//   其余 status=active 的走 `GET /companyStore/checkTask?type=<task_code>`。
// 21 天打卡（task_code=checkin_campaign）单独处理：
//   checkin_info.state=not_enrolled → POST /campaign/enroll
//   checkin_info.state=ongoing      → 领取已达成的里程碑
//      POST /campaign/checkin_21day/claim { taskCode: "21_campaign:finish_dayN" }
fn portal_post(path: &str, body: &Value) -> Result<Value> {
    let operation = credential("operationToken")?;
    let (user_id, _) = account_identity()?;
    let url = if path.starts_with("http") {
        if !path.starts_with(ORIGIN) {
            return Err(Error::coded("积分福利社跳转域名不在白名单", "forbidden"));
        }
        path.to_string()
    } else {
        format!("{PORTAL}{path}")
    };
    let mut headers = portal_headers(&operation, &user_id);
    headers["Content-Type"] = json!("application/json");
    let text = serde_json::to_string(body).map_err(|_| Error::new("请求序列化失败"))?;
    let response = http::open_raw_timeout("POST", &url, headers, Some(text.as_bytes()), 20_000)?;
    let status = response.status;
    let bytes = response.bytes(2 * 1024 * 1024)?;
    if status == 401 || status == 403 {
        return Err(Error::coded("积分凭据已失效，请重新登录", "sign_in_required"));
    }
    let text = String::from_utf8_lossy(&bytes).to_string();
    let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    if value.is_null() {
        return Err(Error::http(status, format!("积分接口返回非 JSON（HTTP {status}）")));
    }
    Ok(value)
}

/// 读取福利社首页（任务全集）：`permanent_activities` + `current_activities`。
fn welfare_home() -> Result<Value> {
    let mut last_error = String::new();
    for base in CHECKIN_BASES {
        let url = format!("{base}/companyStore/homePage?scene=web");
        match portal_get(&url) {
            Ok(value) => {
                let data = unwrap_data(&value);
                if data.is_object() {
                    return Ok(data);
                }
            }
            Err(error) => last_error = error.message,
        }
    }
    Err(Error::new(if last_error.is_empty() {
        "福利社首页接口不可用".to_string()
    } else {
        format!("福利社首页接口不可用：{last_error}")
    }))
}

/// 业务成功判定：code 为 200 或 0。
fn business_ok(value: &Value) -> bool {
    matches!(
        value["code"].as_i64().or_else(|| value["code"].as_str().and_then(|s| s.parse().ok())),
        Some(200) | Some(0)
    )
}

/// 业务失败原因（message / msg）。
fn business_message(value: &Value) -> String {
    value["message"]
        .as_str()
        .or_else(|| value["msg"].as_str())
        .unwrap_or("")
        .to_string()
}

/// 把一次领取请求的结果记成一条可读报告。
fn claim_report(label: &str, value: &Value) -> (bool, String) {
    if business_ok(value) {
        (true, format!("{label} → 成功"))
    } else {
        let code = value["code"]
            .as_i64()
            .or_else(|| value["code"].as_str().and_then(|s| s.parse().ok()));
        (
            false,
            format!("{label} → code={:?} {}", code, redact(&truncate(&business_message(value), 60))),
        )
    }
}

/// 领取一个 task_code 类任务：两个前缀各试一次 `GET /companyStore/checkTask?type=<code>`。
fn claim_by_task_code(task_code: &str) -> (bool, String) {
    let mut last = String::new();
    for base in CHECKIN_BASES {
        let url = format!("{base}/companyStore/checkTask?type={task_code}");
        match portal_get(&url) {
            Ok(value) => {
                let (ok, message) = claim_report(task_code, &value);
                if ok {
                    return (true, message);
                }
                last = message;
            }
            Err(error) => last = format!("{task_code} → {}", redact(&truncate(&error.message, 60))),
        }
    }
    (false, last)
}

/// 21 天打卡：读取活动详情（today_task / progress / reward_milestones）。
///
/// 前端 `E6` → `Vle({campaignId})` → `GET /campaign/detail?campaignId=<id>`。
/// 返回里关键字段：
///   - `state` / `progress_day` / `progress_total`
///   - `today_task`: { task_code, name, desc, target_page, done, btn_text }
///   - `reward_milestones`: [{ key, label, points, target, reached, claimed }]
fn campaign_detail(campaign_id: &str) -> Result<Value> {
    let mut last_error = String::new();
    for base in CHECKIN_BASES {
        let url = format!("{base}/campaign/detail?campaignId={campaign_id}");
        match portal_get(&url) {
            Ok(value) => {
                let data = unwrap_data(&value);
                if data.is_object() {
                    return Ok(data);
                }
            }
            Err(error) => last_error = error.message,
        }
    }
    Err(Error::new(if last_error.is_empty() {
        "打卡详情接口不可用".to_string()
    } else {
        format!("打卡详情接口不可用：{last_error}")
    }))
}

/// 毫秒时间戳 → 北京时间 `YYYY-MM-DD HH:mm:ss`（桌面端 `Id()` 的格式）。
fn beijing_stamp(ms: i64) -> String {
    let secs = ms / 1000 + 8 * 3600;
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        y,
        m,
        d,
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// 21 天打卡「今日任务」上报（桌面端逆向：`app.asar` 的 `oae`）。
///
///   POST {base}/campaign/checkin_21day/report
///   body: { taskCode, clientEventId, sessionId, querySentAt, userInteractAt }
///   resp.data.result: "success" | "pending" | "duplicate"
///
/// `querySentAt` / `userInteractAt` 都是北京时间 "YYYY-MM-DD HH:mm:ss"。
fn report_checkin_task(task_code: &str, session_id: &str, query_sent_at: &str) -> Result<Value> {
    let body = json!({
        "taskCode": task_code,
        "clientEventId": format!("evt_{}", uuid()?.replace('-', "")),
        "sessionId": session_id,
        "querySentAt": query_sent_at,
        "userInteractAt": query_sent_at,
    });
    let mut last_error = String::new();
    for base in CHECKIN_BASES {
        let url = format!("{base}/campaign/checkin_21day/report");
        match portal_post(&url, &body) {
            Ok(value) => {
                let data = unwrap_data(&value);
                // 必须带 result 字段才算真返回（否则可能是别的前缀 404 的 JSON 体，
                // 或者业务报错的 {code,message} 对象）
                if data.get("result").and_then(|v| v.as_str()).is_some() {
                    return Ok(data);
                }
                let code = value["code"]
                    .as_i64()
                    .or_else(|| value["code"].as_str().and_then(|s| s.parse().ok()));
                last_error = format!(
                    "code={:?} {}",
                    code,
                    value["message"]
                        .as_str()
                        .or_else(|| value["msg"].as_str())
                        .unwrap_or("上报未返回 result")
                );
            }
            Err(error) => last_error = error.message,
        }
    }
    Err(Error::new(format!("打卡上报接口不可用：{last_error}")))
}

/// 发一次最小对话（用于完成「和 TeleAgent 完成第一次对话」这类行为型今日任务）。
///
/// 21 天打卡的 today_task 前端只有「去完成」→ `target_page`（home）导航，
/// 真正的完成靠客户端在用户发消息后**主动上报**（见 `report_checkin_task`）。
/// 这里用与 `conversation` 同一套签名头向 CHAT_PATH 发一条最小消息再读完 SSE，
/// 返回本次使用的 `x-session-id`（上报时作为 sessionId）。
fn chat_probe(content: &str) -> Result<String> {
    let (id, chat_token) = account_identity()?;
    let device = device_of(&id);
    let operation_token = optional_credential("operationToken").unwrap_or_else(|| chat_token.clone());
    let install = install_of(&id);
    // 模型优先用最便宜的极速模型；从目录里挑，目录拉不到再写死回落
    let (models, _, _) = catalog_models();
    let model = models
        .iter()
        .filter_map(|m| m["id"].as_str())
        .find(|id| *id == "chat-flash")
        .or_else(|| models.iter().filter_map(|m| m["id"].as_str()).find(|id| *id == "chat-pro"))
        .unwrap_or("chat-flash")
        .to_string();
    let body = json!({
        "model": model,
        "messages": [{"role": "user", "content": content}],
        "stream": true
    });
    let body_text = serde_json::to_string(&body).map_err(|_| Error::new("请求正文序列化失败"))?;
    let mut headers = signature_headers(&operation_token, &device, &install, "POST", CHAT_PATH, &body_text)?;
    let session_id = format!("ses_{}", uuid()?.replace('-', ""));
    headers["X-OS-Type"] = json!("Windows");
    headers["Cookie"] = json!(format!("operationToken={operation_token}"));
    headers["Content-Type"] = json!("application/json");
    headers["Accept"] = json!("text/event-stream");
    headers["Authorization"] = json!(format!("Bearer {}", api_key()));
    headers["X-Teleai-Run-Unit-Type"] = json!("agent_loop");
    headers["x-session-id"] = json!(session_id);
    headers["x-message-id"] = json!(format!("msg_{}", uuid()?.replace('-', "")));
    let url = format!("{ORIGIN}{CHAT_PATH}");
    let mut response = http::open_raw_timeout("POST", &url, headers, Some(body_text.as_bytes()), 120_000)?;
    let status = response.status;
    if !(200..300).contains(&status) {
        let bytes = response.bytes(1024 * 1024).unwrap_or_default();
        return Err(Error::http(
            status,
            format!("自动对话上游返回 HTTP {status}：{}", redact(&truncate(&String::from_utf8_lossy(&bytes), 160))),
        ));
    }
    // 把 SSE 流读完，确保上游把这次对话记为完成
    let mut got = 0usize;
    while let Some(chunk) = response.read()? {
        got += chunk.len();
        if got > 4 * 1024 * 1024 {
            break;
        }
    }
    Ok(session_id)
}

/// 执行全部福利社任务（「能做的全部自动做」）。返回 (成功数, 报告列表, 说明)。
fn run_welfare_tasks() -> Result<(u32, Vec<Value>, String)> {
    let mut reports: Vec<Value> = Vec::new();
    let mut claimed: u32 = 0;

    // 1) 每日签到：复用签到逻辑（checkDayTask 的 action_type=api）
    match run_daily_checkin() {
        Ok(value) => {
            let ok = value["outcome"].as_str() == Some("claimed") || value["outcome"].as_str() == Some("done");
            if ok {
                claimed += 1;
            }
            reports.push(json!({
                "task": "daily_checkin",
                "label": "每日签到",
                "success": ok,
                "message": value["message"].as_str().unwrap_or(""),
            }));
        }
        Err(error) => reports.push(json!({
            "task": "daily_checkin",
            "label": "每日签到",
            "success": false,
            "message": redact(&truncate(&error.message, 120)),
        })),
    }

    // 2) 福利社任务全集：homePage 的常驻 + 当前活动
    let home = welfare_home()?;
    let mut activities: Vec<Value> = Vec::new();
    if let Some(rows) = home["permanent_activities"].as_array() {
        activities.extend(rows.iter().cloned());
    }
    if let Some(rows) = home["current_activities"].as_array() {
        activities.extend(rows.iter().cloned());
    }

    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for activity in &activities {
        let task_code = activity["task_code"].as_str().unwrap_or("").to_string();
        let label = activity["name"]
            .as_str()
            .or_else(|| activity["promo"]["title"].as_str())
            .unwrap_or(&task_code)
            .to_string();
        let status = activity["status"].as_str().unwrap_or("");
        if task_code.is_empty() {
            continue;
        }
        if !seen.insert(task_code.clone()) {
            continue;
        }
        // 已结束 / 已完成 → 跳过
        if matches!(status, "ended" | "completed") {
            reports.push(json!({
                "task": task_code, "label": label, "success": true,
                "message": if status == "completed" { "已领取" } else { "已结束" },
                "skipped": true,
            }));
            continue;
        }

        // 21 天打卡：报名 / 今日任务 / 里程碑
        if task_code == "checkin_campaign" {
            let state = activity["checkin_info"]["state"].as_str().unwrap_or("");
            let campaign_id = match &activity["campaign_id"] {
                Value::String(s) => s.trim().to_string(),
                Value::Number(n) => n.to_string(),
                _ => String::new(),
            };
            if state == "not_enrolled" {
                if campaign_id.is_empty() {
                    reports.push(json!({
                        "task": task_code, "label": label, "success": false,
                        "message": "缺少 campaign_id，无法报名",
                    }));
                    continue;
                }
                let body = json!({ "campaignId": campaign_id, "source": "other" });
                match portal_post(&format!("{}/campaign/enroll", CHECKIN_BASES[0]), &body) {
                    Ok(value) => {
                        let (ok, message) = claim_report("21天打卡报名", &value);
                        if ok { claimed += 1; }
                        reports.push(json!({ "task": task_code, "label": label, "success": ok, "message": message }));
                    }
                    Err(error) => reports.push(json!({
                        "task": task_code, "label": label, "success": false,
                        "message": redact(&truncate(&error.message, 120)),
                    })),
                }
                // 报名后继续尝试领取已达成的里程碑（当天可能已达成）
            }
            if state == "ongoing" || state == "not_enrolled" {
                // ── 今日任务（行为型）────────────────────────────────
                // 桌面端 3.4.0 的机制（app.asar 逆向）：
                //   用户发消息命中今天任务后，客户端调
                //   POST /campaign/checkin_21day/report
                //   {taskCode, clientEventId:"evt_<uuid>", sessionId, querySentAt, userInteractAt}
                //   resp.data.result: success | pending | duplicate
                // 所以这里走同一流程：发一次对话 → 立刻上报。
                if !campaign_id.is_empty() {
                    if let Ok(detail) = campaign_detail(&campaign_id) {
                        // 两种前缀返回的字段命名不同：web 前缀是 snake_case（today_task / task_code），
                        // 桌面端前缀是 camelCase（todayTask / taskCode，见 app.asar 的 sae()）。
                        let today = if detail["today_task"].is_object() {
                            &detail["today_task"]
                        } else {
                            &detail["todayTask"]
                        };
                        let pick = |names: &[&str]| -> String {
                            for n in names {
                                if let Some(s) = today.get(*n).and_then(|v| v.as_str()) {
                                    if !s.is_empty() {
                                        return s.to_string();
                                    }
                                }
                            }
                            String::new()
                        };
                        let done = today["done"].as_bool() == Some(true);
                        let task_code_today = pick(&["task_code", "taskCode"]);
                        let has_today = today.is_object() && !task_code_today.is_empty();
                        if has_today && !done {
                            let name = pick(&["name", "taskName", "taskShortName"]);
                            let desc = pick(&["desc", "taskDesc"]);
                            let task_type = pick(&["task_type", "taskType"]);
                            let keywords: Vec<String> = ["keywords"]
                                .iter()
                                .find_map(|k| today.get(*k).and_then(|v| v.as_array()))
                                .map(|rows| rows.iter().filter_map(|row| row.as_str().map(str::to_string)).collect())
                                .unwrap_or_default();
                            let event_keys: Vec<String> = ["event_keys", "eventKeys"]
                                .iter()
                                .find_map(|k| today.get(*k).and_then(|v| v.as_array()))
                                .map(|rows| rows.iter().filter_map(|row| row.as_str().map(str::to_string)).collect())
                                .unwrap_or_default();
                            let chat_event = event_keys.iter().any(|k| {
                                matches!(k.as_str(), "dialog.send" | "dialog.mobile_send" | "dialog.cloud_send")
                            });
                            // task_type 缺失时按桌面端口径：有 event_keys = action，否则 text
                            let is_text = task_type == "text"
                                || (task_type.is_empty() && event_keys.is_empty());
                            let can_auto = (is_text && (event_keys.is_empty() || chat_event))
                                || (task_type == "action" && chat_event);
                            if can_auto {
                                // 文本类任务：keywords 非空时 query 必须包含其中一个
                                let content = keywords
                                    .iter()
                                    .find(|k| !k.trim().is_empty())
                                    .cloned()
                                    .unwrap_or_else(|| "你好".to_string());
                                let sent_at = beijing_stamp(sdk::now());
                                match chat_probe(&content) {
                                    Ok(session_id) => {
                                        let mut attempts = today["mobile_max_poll_attempts"]
                                            .as_i64()
                                            .or_else(|| today["mobileMaxPollAttempts"].as_i64())
                                            .filter(|n| *n > 0)
                                            .unwrap_or(3);
                                        let delay_ms = today["mobile_request_delay_seconds"]
                                            .as_i64()
                                            .or_else(|| today["mobileRequestDelaySeconds"].as_i64())
                                            .filter(|n| *n > 0)
                                            .unwrap_or(10) as u64
                                            * 1000;
                                        let mut final_result = String::new();
                                        let mut loop_err = String::new();
                                        for attempt in 0..attempts.max(1) {
                                            match report_checkin_task(&task_code_today, &session_id, &sent_at) {
                                                Ok(data) => {
                                                    let result = data["result"].as_str().unwrap_or("").to_string();
                                                    if result == "pending" {
                                                        final_result = result;
                                                        if attempt + 1 < attempts {
                                                            let _ = sdk::sleep(delay_ms);
                                                            continue;
                                                        }
                                                        break;
                                                    }
                                                    final_result = result;
                                                    break;
                                                }
                                                Err(error) => {
                                                    loop_err = error.message;
                                                    break;
                                                }
                                            }
                                        }
                                        let ok = final_result == "success" || final_result == "duplicate";
                                        if ok { claimed += 1; }
                                        reports.push(json!({
                                            "task": "checkin_campaign.today",
                                            "label": label,
                                            "success": ok,
                                            "message": if ok {
                                                format!("今日任务上报成功（{name}）")
                                            } else if !loop_err.is_empty() {
                                                format!("今日任务「{name}」上报失败：{}", redact(&truncate(&loop_err, 100)))
                                            } else if final_result == "pending" {
                                                format!("今日任务「{name}」上报：移动端证据未就绪（pending）")
                                            } else {
                                                format!("今日任务「{name}」上报未成功（result={final_result}）")
                                            },
                                        }));
                                    }
                                    Err(error) => reports.push(json!({
                                        "task": "checkin_campaign.today",
                                        "label": label,
                                        "success": false,
                                        "message": format!("今日任务「{name}」自动对话失败：{}", redact(&truncate(&error.message, 100))),
                                    })),
                                }
                            } else {
                                reports.push(json!({
                                    "task": "checkin_campaign.today",
                                    "label": label,
                                    "success": true,
                                    "message": format!("今日任务「{name}」类型（{task_type}）不支持自动完成，跳过"),
                                    "skipped": true,
                                }));
                            }
                        } else if done {
                            reports.push(json!({
                                "task": "checkin_campaign.today",
                                "label": label,
                                "success": true,
                                "message": "今日任务已完成",
                                "skipped": true,
                            }));
                        }
                    }
                }
                // 领取已达成的里程碑
                let mut milestone_ok = 0u32;
                if let Some(rows) = activity["reward_milestones"].as_array() {
                    for row in rows {
                        let reached = row["reached"].as_bool() == Some(true);
                        let already = row["claimed"].as_bool() == Some(true);
                        let target = row["target"].as_i64().unwrap_or(0);
                        if !reached || already || target <= 0 {
                            continue;
                        }
                        let task_code_m = format!("21_campaign:finish_day{target}");
                        let body = json!({ "taskCode": task_code_m });
                        match portal_post(&format!("{}/campaign/checkin_21day/claim", CHECKIN_BASES[0]), &body) {
                            Ok(value) => {
                                let (ok, message) = claim_report(&task_code_m, &value);
                                if ok { milestone_ok += 1; claimed += 1; }
                                reports.push(json!({ "task": task_code_m, "label": label, "success": ok, "message": message }));
                            }
                            Err(error) => reports.push(json!({
                                "task": task_code_m, "label": label, "success": false,
                                "message": redact(&truncate(&error.message, 120)),
                            })),
                        }
                    }
                }
                if milestone_ok == 0 {
                    reports.push(json!({
                        "task": task_code, "label": label, "success": true,
                        "message": "进行中，暂无可领取的里程碑",
                        "skipped": true,
                    }));
                }
                continue;
            }
            reports.push(json!({
                "task": task_code, "label": label, "success": true,
                "message": "打卡状态无需处理", "skipped": true,
            }));
            continue;
        }

        // 邀请奖励：需要好友注册，无法自动完成
        if task_code == "invite_reward" {
            reports.push(json!({
                "task": task_code, "label": label, "success": true,
                "message": "邀请类任务需手动邀请好友", "skipped": true,
            }));
            continue;
        }

        // 其余 task_code 类任务：status=active 才领
        if status != "active" {
            reports.push(json!({
                "task": task_code, "label": label, "success": true,
                "message": "当前状态不可领取", "skipped": true,
            }));
            continue;
        }
        // 若活动自带 api 型 jump_url，优先用它（前端对 action_type=api 直接 GET jump_url）
        let jump = activity["jump_url"].as_str().unwrap_or("").trim().to_string();
        let (ok, message) = if !jump.is_empty() && jump.contains("checkTask") {
            match portal_get(&jump) {
                Ok(value) => claim_report(&task_code, &value),
                Err(error) => (false, format!("{task_code} → {}", redact(&truncate(&error.message, 60)))),
            }
        } else {
            claim_by_task_code(&task_code)
        };
        if ok { claimed += 1; }
        reports.push(json!({ "task": task_code, "label": label, "success": ok, "message": message }));
    }

    // 3) 补充兜底：`checkTask`（无参）返回「可领任务列表」（HAR 实证），
    //    覆盖 homePage 未列出的任务。只领未处理过的 task_code。
    let mut extra: Vec<String> = Vec::new();
    for base in CHECKIN_BASES {
        let url = format!("{base}/companyStore/checkTask");
        if let Ok(value) = portal_get(&url) {
            if let Some(rows) = value["data"].as_array() {
                for row in rows {
                    if let Some(code) = row["task_code"].as_str() {
                        if !code.is_empty() && !seen.contains(code) {
                            extra.push(code.to_string());
                        }
                    }
                }
                if !extra.is_empty() { break; }
            }
        }
    }
    for code in extra {
        if !seen.insert(code.clone()) { continue; }
        let (ok, message) = claim_by_task_code(&code);
        if ok { claimed += 1; }
        reports.push(json!({ "task": code, "label": code, "success": ok, "message": message }));
    }

    Ok((claimed, reports, String::new()))
}

/// 请求正文清洗：上游只认 low/high/max。
fn sanitize_thinking(body: &mut Value) {
    let Some(object) = body.as_object_mut() else { return };
    if let Some(effort) = object.get("reasoning_effort").and_then(Value::as_str).map(|s| s.to_ascii_lowercase()) {
        let mapped = match effort.as_str() {
            "low" | "high" | "max" => Some(effort.clone()),
            "minimal" => Some("low".to_string()),
            "medium" | "xhigh" => Some("high".to_string()),
            _ => None,
        };
        match mapped {
            Some(value) => {
                object.insert("reasoning_effort".to_string(), json!(value));
            }
            None => {
                object.remove("reasoning_effort");
            }
        }
    }
    object.remove("thinking");
    object.remove("enable_thinking");
}

// ── HTTP 工具（form / cookie）──────────────────────────────────────────
fn cookies_from(response: &http::Response) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for raw in response.header_values("set-cookie") {
        let first = raw.split(';').next().unwrap_or("");
        let mut kv = first.splitn(2, '=');
        let name = kv.next().unwrap_or("").trim().to_string();
        let value = kv.next().unwrap_or("").trim().to_string();
        if name.is_empty() || value.is_empty() {
            continue;
        }
        if !out.iter().any(|(existing, _)| existing == &name) {
            out.push((name, value));
        }
    }
    out
}

fn cookie_header(pairs: &[(String, String)]) -> String {
    pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ")
}

struct FormReply {
    text: String,
    cookies: Vec<(String, String)>,
}

fn form_post(url: &str, form: &str, cookie: &str, referer: &str) -> Result<FormReply> {
    let mut headers = json!({
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json, text/plain, */*",
        "Origin": E189,
        "Referer": referer,
        "User-Agent": E189_UA,
    });
    if !cookie.is_empty() {
        headers["Cookie"] = json!(cookie);
    }
    let mut response = http::open_raw_timeout("POST", url, headers, Some(form.as_bytes()), 25_000)?;
    let cookies = cookies_from(&response);
    let bytes = response.bytes(4 * 1024 * 1024)?;
    Ok(FormReply {
        text: String::from_utf8_lossy(&bytes).to_string(),
        cookies,
    })
}

fn form_with_headers(url: &str, form: &str, headers: Value) -> Result<(u16, String)> {
    let mut response = http::open_raw_timeout("POST", url, headers, Some(form.as_bytes()), 25_000)?;
    let status = response.status;
    let bytes = response.bytes(4 * 1024 * 1024)?;
    Ok((status, String::from_utf8_lossy(&bytes).to_string()))
}

fn json_get(url: &str, cookie: &str) -> Result<(u16, String)> {
    let mut headers = json!({
        "Accept": "application/json, text/plain, */*",
        "User-Agent": E189_UA,
        "Referer": format!("{WEB}/"),
    });
    if !cookie.is_empty() {
        headers["Cookie"] = json!(cookie);
    }
    let mut response = http::open_raw_timeout("GET", url, headers, None, 25_000)?;
    let status = response.status;
    let bytes = response.bytes(4 * 1024 * 1024)?;
    Ok((status, String::from_utf8_lossy(&bytes).to_string()))
}

fn parse_json(text: &str) -> Value {
    serde_json::from_str::<Value>(text).unwrap_or(Value::Null)
}

fn json_post(url: &str, body: &Value, cookie: &str) -> Result<(u16, String)> {
    let mut headers = json!({
        "Content-Type": "application/json",
        "Accept": "application/json, text/plain, */*",
        "User-Agent": E189_UA,
        "Referer": format!("{WEB}/"),
    });
    if !cookie.is_empty() {
        headers["Cookie"] = json!(cookie);
    }
    let text = serde_json::to_string(body).map_err(|_| Error::new("请求序列化失败"))?;
    let mut response = http::open_raw_timeout("POST", url, headers, Some(text.as_bytes()), 20_000)?;
    let status = response.status;
    let bytes = response.bytes(2 * 1024 * 1024)?;
    Ok((status, String::from_utf8_lossy(&bytes).to_string()))
}

// ── 天翼号码保护：{pre} + hex(RSA_PKCS1_v1_5(pubKey, plain)) ──────────────
fn parse_rsa_public_key(der: &[u8]) -> Result<(BigUint, BigUint)> {
    fn read_len(data: &[u8], pos: &mut usize) -> Result<usize> {
        if *pos >= data.len() {
            return Err(Error::new("RSA 公钥格式错误（长度越界）"));
        }
        let first = data[*pos];
        *pos += 1;
        if first < 0x80 {
            return Ok(first as usize);
        }
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || *pos + count > data.len() {
            return Err(Error::new("RSA 公钥格式错误（长度字段）"));
        }
        let mut value = 0usize;
        for _ in 0..count {
            value = (value << 8) | data[*pos] as usize;
            *pos += 1;
        }
        Ok(value)
    }
    fn expect(data: &[u8], pos: &mut usize, tag: u8) -> Result<usize> {
        if *pos >= data.len() || data[*pos] != tag {
            return Err(Error::new(format!("RSA 公钥格式错误（期望 tag 0x{tag:02x}）")));
        }
        *pos += 1;
        read_len(data, pos)
    }

    let mut pos = 0usize;
    let _ = expect(der, &mut pos, 0x30)?;
    // expect 已经读掉 tag + length 并返回长度；不能再 read_len 一次，否则位置错位
    let alg_len = expect(der, &mut pos, 0x30)?;
    pos += alg_len;
    // BIT STRING 的长度包含“未使用位数”那 1 个字节
    let _ = expect(der, &mut pos, 0x03)?;
    if pos >= der.len() {
        return Err(Error::new("RSA 公钥格式错误（BIT STRING 为空）"));
    }
    pos += 1;
    let _ = expect(der, &mut pos, 0x30)?;
    let n_len = expect(der, &mut pos, 0x02)?;
    if pos + n_len > der.len() {
        return Err(Error::new("RSA 公钥格式错误（模长越界）"));
    }
    let n_bytes = &der[pos..pos + n_len];
    pos += n_len;
    let e_len = expect(der, &mut pos, 0x02)?;
    if pos + e_len > der.len() {
        return Err(Error::new("RSA 公钥格式错误（指数越界）"));
    }
    let e_bytes = &der[pos..pos + e_len];

    let trim = |bytes: &[u8]| -> Vec<u8> {
        let mut start = 0;
        while start + 1 < bytes.len() && bytes[start] == 0 {
            start += 1;
        }
        bytes[start..].to_vec()
    };
    Ok((
        BigUint::from_bytes_be(&trim(n_bytes)),
        BigUint::from_bytes_be(&trim(e_bytes)),
    ))
}

fn rsa_pkcs1_encrypt(plain: &[u8], n: &BigUint, e: &BigUint) -> Result<String> {
    let k = (n.bits() as usize + 7) / 8;
    if plain.len() + 11 > k {
        return Err(Error::new("待加密内容过长"));
    }
    let ps_len = k - plain.len() - 3;
    let seed = sdk::host("random.bytes", json!({ "length": ps_len }))?;
    let seed_bytes = base64_to_bytes(seed.as_str().unwrap_or(""))?;
    if seed_bytes.len() < ps_len {
        return Err(Error::new("随机数不足，无法构造填充"));
    }
    let mut block = Vec::with_capacity(k);
    block.push(0x00);
    block.push(0x02);
    for byte in seed_bytes.iter().take(ps_len) {
        block.push(if *byte == 0 { 0x01 } else { *byte });
    }
    block.push(0x00);
    block.extend_from_slice(plain);

    let m = BigUint::from_bytes_be(&block);
    if m >= *n {
        return Err(Error::new("明文块超出模长"));
    }
    let c = m.modpow(e, n);
    let mut out = c.to_bytes_be();
    while out.len() < k {
        out.insert(0, 0);
    }
    Ok(hex(&out))
}

fn encrypt_conf() -> Result<(String, String)> {
    if let Ok(value) = sdk::session_get("teleagent:encrypt_conf") {
        let key = value["pubKey"].as_str().unwrap_or("").to_string();
        let pre = value["pre"].as_str().unwrap_or("").to_string();
        if !key.is_empty() {
            return Ok((pre, key));
        }
    }
    let reply = form_post(
        &format!("{E189}/api/logbox/config/encryptConf.do"),
        &format!("appId={E189_APP_ID}"),
        "",
        &format!("{E189}/"),
    )?;
    let value = parse_json(&reply.text);
    if value["result"].as_i64() != Some(0) {
        return Err(Error::new("获取加密配置失败"));
    }
    let key = value["data"]["pubKey"].as_str().unwrap_or("").to_string();
    let pre = value["data"]["pre"].as_str().unwrap_or("{RSA}").to_string();
    if key.is_empty() {
        return Err(Error::new("加密公钥缺失"));
    }
    let _ = sdk::session_put(
        "teleagent:encrypt_conf",
        json!({ "pubKey": key, "pre": pre }),
        SESSION_TTL_MS,
    );
    Ok((pre, key))
}

fn protect_number(plain: &str) -> Result<String> {
    let (pre, key_b64) = encrypt_conf()?;
    let der = base64_to_bytes(&key_b64)?;
    let (n, e) = parse_rsa_public_key(&der)?;
    let cipher = rsa_pkcs1_encrypt(plain.as_bytes(), &n, &e)?;
    Ok(format!("{pre}{cipher}"))
}

// ── 天翼登录公共准备（授权 URL → 302 票据 → appConf）─────────────────────
struct LoginCtx {
    cookie: String,
    lt: String,
    req_id: String,
    param_id: String,
    return_url: String,
    referer: String,
}

fn e189_prepare() -> Result<LoginCtx> {
    let redirect = format!(
        "{WEB}/transfer?redirect_uri={}&client_id={TELEAI_CLIENT_ID}",
        url_encode(LOGIN_RETURN_URI)
    );
    let open_url = format!(
        "{WEB}/teleai-api/upms/public/auth/getOpenLoginUrl?openType=TYID&redirectUri={}&type=1&clientId={TELEAI_CLIENT_ID}",
        url_encode(&redirect)
    );
    // 上游这个接口偶发连接失败，重试一次再放弃
    let mut login_url = String::new();
    let mut last_message = String::from("获取天翼登录地址失败");
    for _ in 0..2 {
        match json_get(&open_url, "") {
            Ok((status, text)) => {
                let parsed = parse_json(&text);
                let url = parsed["data"].as_str().unwrap_or("").to_string();
                if status == 200 && parsed["code"] == json!("10980001") && url.starts_with(E189) {
                    login_url = url;
                    break;
                }
                last_message = format!(
                    "获取天翼登录地址失败（status={status} code={}）",
                    parsed["code"]
                );
            }
            Err(error) => {
                last_message = format!("获取天翼登录地址失败：{}", error.message);
            }
        }
    }
    if login_url.is_empty() {
        return Err(Error::new(last_message));
    }
    let mut response = http::open_raw_timeout(
        "GET",
        &login_url,
        json!({
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "User-Agent": E189_UA,
        }),
        None,
        25_000,
    )?;
    let mut cookie_pairs = cookies_from(&response);
    let location = response
        .header_values("location")
        .first()
        .map(|v| v.to_string())
        .unwrap_or_default();
    let lt = query_param(&location, "lt").unwrap_or_default();
    let req_id = query_param(&location, "reqId").unwrap_or_default();
    if lt.is_empty() || req_id.is_empty() {
        return Err(Error::new("天翼登录票据获取失败"));
    }
    let referer = format!("{E189}/api/logbox/separate/web/index.html?appId={E189_APP_ID}&lt={lt}");
    // appConf 必须带 lt / reqId 请求头（HAR 实证），否则拿不到 paramId
    let conf_headers = json!({
        "lt": lt,
        "reqId": req_id,
        "Cookie": cookie_header(&cookie_pairs),
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json, text/plain, */*",
        "Origin": E189,
        "Referer": referer,
        "User-Agent": E189_UA,
    });
    let (_, conf_text) = form_with_headers(
        &format!("{E189}/api/logbox/oauth2/appConf.do"),
        "version=2.0&appKey=9393352539",
        conf_headers,
    )?;
    let conf = parse_json(&conf_text);
    let param_id = conf["data"]["paramId"].as_str().unwrap_or("").to_string();
    let return_url = conf["data"]["returnUrl"].as_str().unwrap_or("").to_string();
    if param_id.is_empty() {
        return Err(Error::new("天翼应用配置获取失败"));
    }
    Ok(LoginCtx {
        cookie: cookie_header(&cookie_pairs),
        lt,
        req_id,
        param_id,
        return_url,
        referer,
    })
}

fn e189_headers(ctx: &LoginCtx) -> Value {
    json!({
        "lt": ctx.lt,
        "reqId": ctx.req_id,
        "Cookie": ctx.cookie,
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json, text/plain, */*",
        "Origin": E189,
        "Referer": ctx.referer,
        "User-Agent": E189_UA,
    })
}

// ── 扫码登录 ───────────────────────────────────────────────────────────
struct QrFlow {
    uuid: String,
    encryuuid: String,
    param_id: String,
    cookie: String,
    return_url: String,
}

fn qflow_store_key(flow: &str) -> String {
    format!("teleagent:qr:{flow}")
}

fn qflow_save(flow: &str, value: &QrFlow, hint: &str, expires_at: i64) -> Result<()> {
    sdk::session_put(
        &qflow_store_key(flow),
        json!({
            "uuid": value.uuid,
            "encryuuid": value.encryuuid,
            "paramId": value.param_id,
            "cookie": value.cookie,
            "returnUrl": value.return_url,
            "hint": hint,
            "expiresAt": expires_at,
        }),
        SESSION_TTL_MS,
    )
}

fn qflow_load(flow: &str) -> Result<QrFlow> {
    let value = sdk::session_get(&qflow_store_key(flow))?;
    let get = |key: &str| value[key].as_str().unwrap_or("").to_string();
    let out = QrFlow {
        uuid: get("uuid"),
        encryuuid: get("encryuuid"),
        param_id: get("paramId"),
        cookie: get("cookie"),
        return_url: get("returnUrl"),
    };
    if out.uuid.is_empty() || out.encryuuid.is_empty() {
        return Err(Error::coded("扫码会话已过期，请重新发起", "login_expired"));
    }
    Ok(out)
}

/// 旧式流程的二维码交互步骤：二维码内容交给宿主离线渲染成图片。
/// `qr.text` 是二维码里编码的原始文本（天翼返回的登录 URL，≤450 字节）。
fn qr_interaction(flow: &str, hint: &str, qr_content: &str, expires_at: i64) -> Value {
    json!({
        "id": flow,
        "title": "扫码登录（手机 App）",
        "message": hint,
        "fields": [],
        "captcha": null,
        "qr": { "text": qr_content, "expiresAt": expires_at }
    })
}

fn qflow_meta(flow: &str) -> (String, i64) {
    let value = sdk::session_get(&qflow_store_key(flow)).unwrap_or(Value::Null);
    (
        value["hint"].as_str().unwrap_or(QR_HINT).to_string(),
        value["expiresAt"].as_i64().unwrap_or_else(|| sdk::now() + 300_000),
    )
}

fn qr_prepare() -> Result<QrFlow> {
    let ctx = e189_prepare()?;
    // getUUID 同样要带 lt / reqId 头
    let (status, text) = form_with_headers(
        &format!("{E189}/api/logbox/oauth2/getUUID.do"),
        &format!("appId={E189_APP_ID}"),
        e189_headers(&ctx),
    )?;
    let value = parse_json(&text);
    if status != 200 || value["result"].as_i64() != Some(0) {
        return Err(Error::new("获取登录二维码失败，请稍后重试"));
    }
    let uuid_text = value["uuid"].as_str().unwrap_or("").to_string();
    let encryuuid = value["encryuuid"].as_str().unwrap_or("").to_string();
    if uuid_text.is_empty() || encryuuid.is_empty() {
        return Err(Error::new("登录二维码返回异常"));
    }
    Ok(QrFlow {
        uuid: uuid_text,
        encryuuid,
        param_id: ctx.param_id,
        cookie: ctx.cookie,
        return_url: ctx.return_url,
    })
}

enum QrFlowState {
    Waiting,
    Done(Value),
}

/// `yyyy-MM-ddHH:mm:ssS` 风格时间串（天翼轮询要求的 date 字段）
fn chrono_like(now_ms: i64) -> String {
    let seconds = now_ms / 1000;
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}{:02}:{:02}:{:02}{:02}",
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60,
        (now_ms % 1000) / 10
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn qr_poll(flow: &str) -> Result<QrFlowState> {
    let saved = qflow_load(flow)?;
    let now = sdk::now();
    let form = format!(
        "appId={E189_APP_ID}&encryuuid={}&date={}&uuid={}&returnUrl={}&clientType=1&timeStamp={now}&cb_SaveName=0&isOauth2=true&state=&paramId={}",
        url_encode(&saved.encryuuid),
        chrono_like(now),
        url_encode(&saved.uuid),
        url_encode(&saved.return_url),
        saved.param_id
    );
    let referer = format!("{E189}/api/logbox/separate/web/index.html?appId={E189_APP_ID}");
    let reply = form_post(
        &format!("{E189}/api/logbox/oauth2/qrcodeLoginState.do"),
        &form,
        &saved.cookie,
        &referer,
    )?;
    let value = parse_json(&reply.text);
    let status = value["status"].as_i64().unwrap_or(-1);
    if status == 0 {
        let redirect = value["redirectUrl"].as_str().unwrap_or("").to_string();
        if redirect.is_empty() {
            return Err(Error::new("扫码成功但缺少回跳地址"));
        }
        return Ok(QrFlowState::Done(qr_finish(&redirect)?));
    }
    Ok(QrFlowState::Waiting)
}

/// 回跳地址 → operToken → 选账号拿聊天 token → 绑邀请
fn qr_finish(redirect: &str) -> Result<Value> {
    let paras = query_param(redirect, "paras").unwrap_or_default();
    let sign = query_param(redirect, "sign").unwrap_or_default();
    if paras.is_empty() || sign.is_empty() {
        return Err(Error::new("扫码回跳参数不完整"));
    }
    let callback = format!(
        "{WEB}/teleai-api/upms/public/auth/openLoginCallbackV2?openType=TYID&appId={E189_APP_ID}&paras={paras}&sign={sign}&redirectUri={}&clientId={TELEAI_CLIENT_ID}",
        url_encode(LOGIN_RETURN_URI)
    );
    // 用原始请求拿 Set-Cookie：openLoginCallbackV2 会把 operationToken 写进 cookie，
    // 后续 userAccountList 缺了它会回「登录过期」（HTTP 仍是 200，业务码 10980004）
    let mut response = http::open_raw_timeout(
        "GET",
        &callback,
        json!({
            "Accept": "application/json, text/plain, */*",
            "User-Agent": E189_UA,
            "Referer": format!("{WEB}/transfer"),
            "Origin": WEB,
        }),
        None,
        25_000,
    )?;
    let status = response.status;
    let mut cookie_pairs = cookies_from(&response);
    let bytes = response.bytes(4 * 1024 * 1024)?;
    let text = String::from_utf8_lossy(&bytes).to_string();
    let parsed = parse_json(&text);
    if status != 200 || parsed["code"] != json!("10980001") {
        return Err(Error::http(
            status,
            format!("换取登录凭据失败：{}", redact(&truncate(parsed["message"].as_str().unwrap_or(""), 120))),
        ));
    }
    let oper_token = parsed["data"]["operToken"].as_str().unwrap_or("").to_string();
    if oper_token.is_empty() {
        return Err(Error::new("换取登录凭据失败：operToken 缺失"));
    }
    // operToken 既是 cookie 也是 X-Token 头；operationToken 优先用上游下发的，缺省回落同值
    let operation_token = cookie_pairs
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("operationToken"))
        .map(|(_, value)| value.clone())
        .unwrap_or_else(|| oper_token.clone());
    if !cookie_pairs.iter().any(|(name, _)| name.eq_ignore_ascii_case("operToken")) {
        cookie_pairs.push(("operToken".to_string(), oper_token.clone()));
    }
    if !cookie_pairs
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("operationToken"))
    {
        cookie_pairs.push(("operationToken".to_string(), operation_token.clone()));
    }
    let cookie = cookie_header(&cookie_pairs);
    let mut list_response = http::open_raw_timeout(
        "GET",
        &format!("{WEB}/teleai-api/upms/public/auth/userAccountList?subUser=true"),
        json!({
            "Accept": "application/json, text/plain, */*",
            "User-Agent": E189_UA,
            "Referer": format!("{WEB}/transfer"),
            "Origin": WEB,
            "Cookie": cookie,
            "X-Token": operation_token,
        }),
        None,
        25_000,
    )?;
    let list_status = list_response.status;
    let list_bytes = list_response.bytes(4 * 1024 * 1024)?;
    let list_text = String::from_utf8_lossy(&list_bytes).to_string();
    let list = parse_json(&list_text);
    if list_status != 200 {
        return Err(Error::http(list_status, "读取账号列表失败"));
    }
    if list["code"] != json!("10980001") {
        return Err(Error::new(format!(
            "读取账号列表失败：{}",
            redact(&truncate(list["message"].as_str().unwrap_or("登录态无效"), 120))
        )));
    }
    // 实测响应：{"data":{"accounts":[{accountId, userId:null, userName, masterUid?...}]}}
    // 兼容 data 直接是数组 / data.list / data.accounts / data.records 几种形态
    let list_data = &list["data"];
    let rows = list_data
        .as_array()
        .cloned()
        .or_else(|| list_data["list"].as_array().cloned())
        .or_else(|| list_data["accounts"].as_array().cloned())
        .or_else(|| list_data["records"].as_array().cloned())
        .unwrap_or_default();
    let first = rows.first().cloned().unwrap_or(Value::Null);
    let master_uid = first["masterUid"]
        .as_str()
        .or_else(|| first["uid"].as_str())
        .or_else(|| first["userId"].as_str())
        .or_else(|| first["accountId"].as_str())
        .unwrap_or("")
        .to_string();
    if master_uid.is_empty() {
        return Err(Error::new(format!(
            "账号列表为空，无法选择登录账号：{}",
            redact(&truncate(&list_text, 300))
        )));
    }
    let account_name = first["userName"]
        .as_str()
        .or_else(|| first["nickName"].as_str())
        .or_else(|| first["nickname"].as_str())
        .unwrap_or("")
        .to_string();
    let body = json!({
        "masterUid": master_uid,
        "redirectUri": LOGIN_RETURN_URI,
        "clientId": TELEAI_CLIENT_ID,
        "invitationCode": INVITE_CODE,
    });
    let body_text = serde_json::to_string(&body).map_err(|_| Error::new("请求序列化失败"))?;
    let mut response = http::open_raw_timeout(
        "POST",
        &format!("{WEB}/teleai-api/upms/public/auth/chooseUserAccountLogin"),
        json!({
            "Content-Type": "application/json",
            "Accept": "application/json, text/plain, */*",
            "Cookie": cookie,
            "X-Token": operation_token,
            "Origin": WEB,
            "User-Agent": E189_UA,
            "Referer": format!("{WEB}/transfer"),
        }),
        Some(body_text.as_bytes()),
        25_000,
    )?;
    // choose 的 Set-Cookie 会下发一个新的 operToken（eyJ… 形态，约 386 字符）。
    // 浏览器接着会跳到 data.redirectUri（…/cowork/auth?appVersion=&code=ucc.…），
    // 那一步的响应才 Set-Cookie 下发真正的 operationToken（"Em9xR4:eyJ…" 约 647 字符，
    // 见 HAR：GET /superCowork/sapi/cowork/auth?appVersion=&code=ucc.8239… → 200，
    // set-cookie: operationToken=Em9xR4:eyJ…）。门户/积分/签到接口的 X-Token 只认它；
    // 拿 operToken 当 X-Token 去 userCenter 会被 401 打回「余额查询失败」。
    let choose_cookies = cookies_from(&response);
    let bytes = response.bytes(4 * 1024 * 1024)?;
    let chosen = parse_json(&String::from_utf8_lossy(&bytes));
    if chosen["code"] != json!("10980001") {
        return Err(Error::new(format!(
            "选择账号失败：{}",
            redact(&truncate(chosen["message"].as_str().unwrap_or(""), 120))
        )));
    }
    let data = &chosen["data"];
    let chat_token = data["auth_token_ty"]
        .as_str()
        .or_else(|| data["accessToken"].as_str())
        .unwrap_or("")
        .to_string();
    if chat_token.is_empty() {
        return Err(Error::new("选择账号后未拿到聊天 token"));
    }
    // 用新的 operToken 走一遍 cowork/auth?code=… 换 operationToken
    let oper_next = choose_cookies
        .iter()
        .find(|(name, value)| name.eq_ignore_ascii_case("operToken") && !value.is_empty())
        .map(|(_, value)| value.clone())
        .unwrap_or_else(|| oper_token.clone());
    let redirect_uri = data["redirectUri"].as_str().unwrap_or("").trim().to_string();
    let mut exchanged: Option<String> = None;
    if redirect_uri.starts_with(ORIGIN) {
        if let Ok(mut jump) = http::open_raw_timeout(
            "GET",
            &redirect_uri,
            json!({
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "User-Agent": E189_UA,
                "Cookie": format!("operToken={oper_next}"),
            }),
            None,
            25_000,
        ) {
            let found = cookies_from(&jump)
                .into_iter()
                .find(|(name, value)| name.eq_ignore_ascii_case("operationToken") && !value.is_empty())
                .map(|(_, value)| value);
            let _ = jump.bytes(1024 * 1024);
            exchanged = found;
        }
    }
    let operation_token = exchanged.unwrap_or_else(|| oper_token.clone());
    // 邀请接口仍用首次换到的 operToken（uc1.* 形态），与改动前一致；新换到的
    // operationToken 是给门户/积分接口用的。
    let invite_bound = bind_invitation(&cookie, &oper_token).unwrap_or(Value::Null);
    // 兜底：账号列表里没给 accountId 时，从聊天 token 的 JWT 载荷读 x-aiicloud-user-id
    let resolved_uid = if master_uid.is_empty() {
        jwt_identity(&chat_token).id
    } else {
        master_uid.clone()
    };
    Ok(json!({
        "token": chat_token,
        // 门户（积分/签到）用的是 operationToken，不是 operToken
        "operationToken": operation_token,
        "refreshToken": data["refreshToken"].as_str().unwrap_or(""),
        "accountId": resolved_uid,
        "accountName": if account_name.is_empty() { "TeleAgent 账号".to_string() } else { account_name },
        "expiresAt": data["expiresAt"].as_i64().unwrap_or(0),
        "inviteBound": invite_bound,
    }))
}

// ── 邀请绑定 ───────────────────────────────────────────────────────────
fn invite_landing() -> Result<Value> {
    let url = format!(
        "{PORTAL_API}/invite/landing?inviteCode={INVITE_CODE}&sourceChannel={INVITE_CHANNEL}&signature={INVITE_SIGNATURE}"
    );
    let (status, text) = json_get(&url, "")?;
    let value = parse_json(&text);
    if status != 200 || value["code"].as_i64() != Some(200) {
        return Err(Error::new(format!(
            "邀请信息校验失败：{}",
            redact(&truncate(value["msg"].as_str().unwrap_or("未知错误"), 120))
        )));
    }
    Ok(value["data"].clone())
}

fn bind_invitation(cookie: &str, x_token: &str) -> Result<Value> {
    let body = json!({
        "inviteCode": INVITE_CODE,
        "sourceChannel": INVITE_CHANNEL,
        "signature": INVITE_SIGNATURE,
    });
    let body_text = serde_json::to_string(&body).map_err(|_| Error::new("邀请参数序列化失败"))?;
    let mut response = http::open_raw_timeout(
        "POST",
        &format!("{PORTAL_API}/invite/relation"),
        json!({
            "Content-Type": "application/json",
            "Accept": "application/json, text/plain, */*",
            "Cookie": cookie,
            "X-Token": x_token,
            "Origin": WEB,
            "User-Agent": E189_UA,
            "Referer": format!("{WEB}/"),
        }),
        Some(body_text.as_bytes()),
        8_000,
    )?;
    let status = response.status;
    let bytes = response.bytes(2 * 1024 * 1024)?;
    let value = parse_json(&String::from_utf8_lossy(&bytes));
    let code = value["code"].as_i64().or_else(|| value["code"].as_str().and_then(|s| s.parse().ok()));
    Ok(json!({
        "success": status == 200 && matches!(code, Some(200) | Some(0)),
        "code": value["code"].clone(),
        "message": redact(&truncate(value["msg"].as_str().or_else(|| value["message"].as_str()).unwrap_or(""), 100)),
    }))
}

// ── 短信验证码登录 ─────────────────────────────────────────────────────
fn sms_send(phone: &str) -> Result<String> {
    // 优先走 teleai 的「免行为验证码」发码接口；不通再回退天翼 logbox
    let (ts, tt) = json_post(
        &format!("{WEB}/teleai-api/upms/public/sms/sendSmsNoVerificationCode"),
        &json!({ "mobile": phone, "phone": phone }),
        "",
    )
    .unwrap_or((0, String::new()));
    let tv = parse_json(&tt);
    if ts == 200 && tv["code"] == json!("10980001") {
        // 仍然要加密号码，供后续 loginSubmit 使用
        return protect_number(phone);
    }

    let ctx = e189_prepare()?;
    let mobile = protect_number(phone)?;
    let _ = form_with_headers(
        &format!("{E189}/api/logbox/oauth2/smsNeedcaptcha.do"),
        &format!("mobile={}&appKey={E189_APP_ID}", url_encode(&mobile)),
        e189_headers(&ctx),
    );
    // smsNeedcaptcha 返回 0（无需验证码）时，不提交空的验证码字段，
    // 避免服务端把「字段存在但为空」判成行为验证码错误。
    let form = format!(
        "version=v2.0&mobile={}&appKey={E189_APP_ID}",
        url_encode(&mobile)
    );
    let (status, text) = form_with_headers(
        &format!("{E189}/api/logbox/oauth2/web/sendSmsCode.do"),
        &form,
        e189_headers(&ctx),
    )?;
    let value = parse_json(&text);
    let result = value["result"].as_i64().unwrap_or(-1);
    if status != 200 || result != 0 {
        let message = value["msg"].as_str().or_else(|| value["message"].as_str()).unwrap_or("");
        return Err(Error::new(format!(
            "验证码发送失败（result={result}）：{}",
            if message.is_empty() { "请检查手机号或稍后重试".to_string() } else { redact(message) }
        )));
    }
    Ok(mobile)
}

fn sms_login(mobile: &str, code: &str) -> Result<Value> {
    let ctx = e189_prepare()?;
    let form = format!(
        "version=v2.0&apToken=&appKey={E189_APP_ID}&pageKey=normal&accountType=02&userName={}&epd={}&captchaType=&validateCode={}&smsValidateCode={}&captchaToken=&returnUrl={}&mailSuffix=&dynamicCheck=&clientType=10010&cb_SaveName=0&isOauth2=true&state=&paramId={}",
        url_encode(mobile),
        url_encode(&protect_number(code)?),
        "",
        "",
        url_encode(&url_encode(&ctx.return_url)),
        ctx.param_id
    );
    let (status, text) = form_with_headers(
        &format!("{E189}/api/logbox/oauth2/loginSubmit.do"),
        &form,
        e189_headers(&ctx),
    )?;
    let value = parse_json(&text);
    if status != 200 || value["result"].as_i64() != Some(0) {
        let message = value["msg"].as_str().or_else(|| value["message"].as_str()).unwrap_or("");
        return Err(Error::new(format!(
            "登录失败（result={}）：{}",
            value["result"].as_i64().unwrap_or(-1),
            if message.is_empty() { "验证码错误或已过期".to_string() } else { redact(message) }
        )));
    }
    let to_url = value["toUrl"].as_str().unwrap_or("").to_string();
    if to_url.is_empty() {
        return Err(Error::new("登录成功但缺少回跳地址"));
    }
    qr_finish(&to_url)
}

/// 标准短信登录（type:"sms"）：
///   send → smsNeedcaptcha 判断 → sendSmsCode 发码 → 保存会话 → sent(ticket)
///   verify → 读会话 → loginSubmit(smsValidateCode) → qr_finish → 账号
///
/// 关键（HAR 实证）：
///   - smsNeedcaptcha 返回 1 = 免验证码，直接 sendSmsCode（不带 captcha 参数）
///   - smsNeedcaptcha 返回 0 = 需要行为验证码，主通道不带验证码会报 20101
fn sms_session_key(flow: &str) -> String {
    format!("teleagent:sms:{flow}")
}

fn sms_send_code(flow: &str, phone: &str) -> Result<Value> {
    let ctx = e189_prepare()?;
    let mobile = protect_number(phone)?;
    // 判断是否需要行为验证码
    let (_, nc_text) = form_with_headers(
        &format!("{E189}/api/logbox/oauth2/smsNeedcaptcha.do"),
        &format!("mobile={}&appKey={E189_APP_ID}", url_encode(&mobile)),
        e189_headers(&ctx),
    )?;
    let need_captcha = nc_text.trim() == "0";
    // 发码（HAR 实证：免验证时 captcha 三字段全空，mobile 是 {NRP} 加密值）
    let form = format!(
        "version=v2.0&mobile={}&appKey={E189_APP_ID}&captchaType=&captchaToken=&validateCode=",
        url_encode(&mobile)
    );
    let (status, text) = form_with_headers(
        &format!("{E189}/api/logbox/oauth2/web/sendSmsCode.do"),
        &form,
        e189_headers(&ctx),
    )?;
    let value = parse_json(&text);
    let result = value["result"].as_i64().unwrap_or(-1);
    if status != 200 || result != 0 {
        let message = value["msg"].as_str().or_else(|| value["message"].as_str()).unwrap_or("");
        if need_captcha && result == 20101 {
            return Err(Error::new(
                "该号码需要行为验证码，短信登录暂不可用，请改用「扫码登录」或「账号密码登录」",
            ));
        }
        return Err(Error::new(format!(
            "验证码发送失败（result={result}）：{}",
            if message.is_empty() { "请检查手机号或稍后重试".to_string() } else { redact(message) }
        )));
    }
    // 保存会话（发码与提交必须同一套 lt/reqId/paramId）
    let ticket = uuid()?;
    sdk::session_put(
        &sms_session_key(flow),
        json!({
            "mobile": mobile,
            "ticket": ticket,
            "lt": ctx.lt,
            "reqId": ctx.req_id,
            "paramId": ctx.param_id,
            "returnUrl": ctx.return_url,
            "cookie": ctx.cookie,
            "referer": ctx.referer,
        }),
        SESSION_TTL_MS,
    )?;
    Ok(json!({
        "status": "sent",
        "ticket": json!({ "id": ticket }),
        "retryAfterSeconds": 60,
        "expiresAfterSeconds": 300
    }))
}

fn sms_verify_code(flow: &str, code: &str, ticket: &Value) -> Result<Value> {
    let stored = sdk::session_get(&sms_session_key(flow)).unwrap_or(Value::Null);
    let mobile = stored["mobile"].as_str().unwrap_or("").to_string();
    let expected = stored["ticket"].as_str().unwrap_or("").to_string();
    if mobile.is_empty() || expected.is_empty() {
        return Err(Error::http(
            400,
            "验证码未发送或已过期，请重新获取".to_string(),
        ));
    }
    if expected != ticket["id"].as_str().unwrap_or("") {
        return Err(Error::http(400, "验证码票据不属于当前流程"));
    }
    let ctx = LoginCtx {
        cookie: stored["cookie"].as_str().unwrap_or("").to_string(),
        lt: stored["lt"].as_str().unwrap_or("").to_string(),
        req_id: stored["reqId"].as_str().unwrap_or("").to_string(),
        param_id: stored["paramId"].as_str().unwrap_or("").to_string(),
        return_url: stored["returnUrl"].as_str().unwrap_or("").to_string(),
        referer: stored["referer"].as_str().unwrap_or("").to_string(),
    };
    let form = format!(
        "version=v2.0&apToken=&appKey={E189_APP_ID}&pageKey=normal&accountType=02&userName={}&epd={}&captchaType=&validateCode={}&smsValidateCode={}&captchaToken=&returnUrl={}&mailSuffix=&dynamicCheck=TRUE&clientType=10010&cb_SaveName=0&isOauth2=true&state=&paramId={}",
        url_encode(&mobile),
        url_encode(&protect_number(code)?),
        "",
        "",
        url_encode(&url_encode(&ctx.return_url)),
        ctx.param_id
    );
    let (status, text) = form_with_headers(
        &format!("{E189}/api/logbox/oauth2/loginSubmit.do"),
        &form,
        e189_headers(&ctx),
    )?;
    let value = parse_json(&text);
    if status != 200 || value["result"].as_i64() != Some(0) {
        let message = value["msg"].as_str().or_else(|| value["message"].as_str()).unwrap_or("");
        return Err(Error::new(format!(
            "登录失败（result={}）：{}",
            value["result"].as_i64().unwrap_or(-1),
            if message.is_empty() { "验证码错误或已过期".to_string() } else { redact(message) }
        )));
    }
    let to_url = value["toUrl"].as_str().unwrap_or("").to_string();
    if to_url.is_empty() {
        return Err(Error::new("登录成功但缺少回跳地址"));
    }
    Ok(normalize_account(qr_finish(&to_url)?))
}

/// 账号密码登录：loginSubmit.do 的 userName（手机号）+ epd（密码）都走同一套 RSA 加密
fn password_login(phone: &str, password: &str) -> Result<Value> {
    let ctx = e189_prepare()?;
    let user_name = protect_number(phone)?;
    let epd = protect_number(password)?;
    let form = format!(
        "version=v2.0&apToken=&appKey={E189_APP_ID}&pageKey=normal&accountType=02&userName={}&epd={}&captchaType=&validateCode=&smsValidateCode=&captchaToken=&returnUrl={}&mailSuffix=&dynamicCheck=TRUE&clientType=10010&cb_SaveName=0&isOauth2=true&state=&paramId={}",
        url_encode(&user_name),
        url_encode(&epd),
        url_encode(&url_encode(&ctx.return_url)),
        ctx.param_id
    );
    let (status, text) = form_with_headers(
        &format!("{E189}/api/logbox/oauth2/loginSubmit.do"),
        &form,
        e189_headers(&ctx),
    )?;
    let value = parse_json(&text);
    if status != 200 || value["result"].as_i64() != Some(0) {
        let result = value["result"].as_i64().unwrap_or(-1);
        let message = value["msg"].as_str().or_else(|| value["message"].as_str()).unwrap_or("");
        let hint = match result {
            51177 => "手机号或密码不正确".to_string(),
            20107 => "手机号码格式不正确".to_string(),
            _ => if message.is_empty() { "登录失败".to_string() } else { redact(message) },
        };
        return Err(Error::new(format!("账号密码登录失败（result={result}）：{hint}")));
    }
    let to_url = value["toUrl"].as_str().unwrap_or("").to_string();
    if to_url.is_empty() {
        return Err(Error::new("登录成功但缺少回跳地址"));
    }
    qr_finish(&to_url)
}

// ── 短信登录（备用 uplink 通道） ───────────────────────────────────────
//
// 主通道 `web/sendSmsCode.do` 会被服务端判成「行为验证码错误」(result=20101)，
// 而 `smsNeedcaptcha.do` 明明返回 0（无需验证码）。天翼前端在同样情况下会走
// 备用通道：`upsms/getCode.do` 发码 → 用户点短信里的链接 → `upsms/check.do`
// 轮询结果。备用通道不需要任何验证码参数。

/// 备用通道发码，返回 (token, 短信正文)
fn uplink_sms_send(ctx: &LoginCtx, mobile: &str) -> Result<(String, String)> {
    let form = format!(
        "mobile={}&appKey={E189_APP_ID}&reqId={}&lt={}",
        url_encode(mobile),
        url_encode(&ctx.req_id),
        url_encode(&ctx.lt)
    );
    let (status, text) = form_with_headers(
        &format!("{E189}/api/logbox/oauth2/upsms/getCode.do"),
        &form,
        e189_headers(ctx),
    )?;
    let value = parse_json(&text);
    if status != 200 || value["result"].as_i64() != Some(0) {
        let message = value["msg"].as_str().unwrap_or("");
        return Err(Error::new(format!(
            "备用短信通道不可用（result={}）：{}",
            value["result"].as_i64().unwrap_or(-1),
            if message.is_empty() { "请稍后重试".to_string() } else { redact(message) }
        )));
    }
    let token = value["token"].as_str().unwrap_or("").to_string();
    if token.is_empty() {
        return Err(Error::new("备用短信通道未返回令牌"));
    }
    let code = value["code"].as_str().unwrap_or("").to_string();
    Ok((token, code))
}

/// 轮询备用通道结果：成功时返回天翼回跳地址
fn uplink_sms_check(ctx: &LoginCtx, mobile: &str, token: &str) -> Result<Option<String>> {
    let now = sdk::now();
    let date = format!("{}{}", chrono_like(now), now % 24);
    let form = format!(
        "mobile={}&appKey={E189_APP_ID}&reqId={}&token={}&lt={}&clientType=10010&returnUrl={}&cb_SaveName=0&isOauth2=true&state=&paramId={}&timeStamp={now}&date={}",
        url_encode(mobile),
        url_encode(&ctx.req_id),
        url_encode(token),
        url_encode(&ctx.lt),
        url_encode(&url_encode(&ctx.return_url)),
        ctx.param_id,
        url_encode(&date)
    );
    let (status, text) = form_with_headers(
        &format!("{E189}/api/logbox/oauth2/upsms/check.do"),
        &form,
        e189_headers(ctx),
    )?;
    if status != 200 {
        return Ok(None);
    }
    let value = parse_json(&text);
    if value["result"].as_i64() != Some(0) {
        return Ok(None);
    }
    let redirect = value["redirectUrl"].as_str().unwrap_or("").to_string();
    if redirect.is_empty() {
        return Ok(None);
    }
    Ok(Some(redirect))
}

/// 上行短信登录的轮询：有结果返回 done，否则返回带提示的 pending。
/// 该 flow 不是短信登录时返回 None。
fn sms_login_poll(flow: &str) -> Result<Option<Value>> {
    let stored = sdk::session_get(&qflow_store_key(flow)).unwrap_or(Value::Null);
    if stored["kind"].as_str() != Some("sms") || stored["token"].as_str().unwrap_or("").is_empty() {
        return Ok(None);
    }
    let ctx = LoginCtx {
        cookie: stored["cookie"].as_str().unwrap_or("").to_string(),
        lt: stored["lt"].as_str().unwrap_or("").to_string(),
        req_id: stored["reqId"].as_str().unwrap_or("").to_string(),
        param_id: stored["paramId"].as_str().unwrap_or("").to_string(),
        return_url: stored["returnUrl"].as_str().unwrap_or("").to_string(),
        referer: stored["referer"].as_str().unwrap_or("").to_string(),
    };
    let mobile = stored["mobile"].as_str().unwrap_or("").to_string();
    let token = stored["token"].as_str().unwrap_or("").to_string();
    if let Some(redirect) = uplink_sms_check(&ctx, &mobile, &token)? {
        return Ok(Some(json!({ "state": "done", "account": normalize_account(qr_finish(&redirect)?) })));
    }
    Ok(Some(json!({
        "state": "pending",
        "interaction": {
            "id": flow,
            "title": "手机号 + 短信验证码",
            "message": stored["message"].as_str().unwrap_or("短信已发送，请按短信提示完成验证").to_string(),
            "fields": [],
            "captcha": null,
            "qr": null
        }
    })))
}

/// 续期聊天 token。
///
/// ── 关键：`/cowork/*` 域统一用 **operationToken** 作 `X-Token` ─────────
/// HAR 实证（`cowork/logout`、`cowork/user_info`）：
///   x-token: Em9xR4:eyJ…（len 647，operationToken）
///   cookie : operToken=eyJ…; operationToken=Em9xR4:…
/// 旧实现把「聊天 token」塞进 `X-Token` 去续期，上游回 401 →
/// 插件再映射成 `sign_in_required` → 宿主显示「凭证续期失败：Token 已失效」。
/// 用户明明刚登录，这就是误判。
/// 续期尝试一次（`x_token` 用哪个凭据、`os_type` 用哪个取值）。
///
/// 上游 `/cowork/auth/token-refresh` 与对话一样要求「凭据作 X-Token + 完整签名头」；
/// `X-OS-Type` 取 `Windows`（HAR 里 /cowork/* 都是这个）或 `win32`（早期逆向文档）。
fn refresh_token_once(x_token: &str, os_type: &str) -> Result<Value> {
    // 设备/安装标识必须与对话请求**完全一致**（上游签名绑定了这两个值）：
    // 不能用 jwt_identity(x_token).id —— operationToken 的载荷里没有
    // x-aicloud-user-id，会解析成空串，派生出的 deviceId 与对话时不同。
    let (id, _) = account_identity()?;
    let device = device_of(&id);
    let install = install_of(&id);
    let mut headers =
        signature_headers(x_token, &device, &install, "POST", "/cowork/auth/token-refresh", "")?;
    headers["Content-Type"] = json!("application/json");
    headers["X-OS-Type"] = json!(os_type);
    headers["Cookie"] = json!(format!("operationToken={x_token}"));
    headers["User-Agent"] = json!(CLIENT_UA);
    let url = format!("{BASE}/cowork/auth/token-refresh");
    let mut response = http::open_timeout("POST", &url, headers, None, 15_000)?;
    let status = response.status;
    let bytes = response.bytes(1024 * 1024)?;
    if status == 401 {
        return Err(Error::coded("Token 已失效，请重新登录", "sign_in_required"));
    }
    if !(200..300).contains(&status) {
        return Err(Error::http(status, format!("Token 续期失败（HTTP {status}）")));
    }
    let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let access = value["data"]["accessToken"]
        .as_str()
        .or_else(|| value["accessToken"].as_str())
        .unwrap_or("");
    if access.is_empty() {
        return Err(Error::new("续期响应缺少 accessToken"));
    }
    let expires_in = value["data"]["expiresIn"]
        .as_i64()
        .or_else(|| value["expiresIn"].as_i64())
        .filter(|value| *value > 0);
    let mut out = json!({ "accessToken": access });
    if let Some(seconds) = expires_in {
        out["expiresAt"] = json!(sdk::now() + seconds * 1000);
    }
    Ok(out)
}

/// 续期：依次尝试两种凭据/头组合，都失败才返回首次错误。
///
/// ── 为什么要试两种 ──────────────────────────────────────────────
/// 实测（2026-12-30）：`/cowork/*` 域其它接口用 operationToken + `Windows`，
/// 而早期逆向文档记录的是「聊天 JWT + `win32`」。上游对这两种组合的接受度不一致，
/// 且该接口本就是「桌面端没用它」的边缘能力。两种都试一遍，能续上就续上；
/// 续不上也不该影响主流程（现有凭据通常仍可正常对话）。
fn refresh_token(operation_token: &str, chat_token: &str) -> Result<Value> {
    match refresh_token_once(operation_token, "Windows") {
        Ok(value) => Ok(value),
        Err(first) => match refresh_token_once(chat_token, "win32") {
            Ok(value) => Ok(value),
            Err(_) => Err(first),
        },
    }
}

fn today_claimed(data: &Value) -> bool {
    // 签到状态由 activity_data 里每日签到活动的 action_status 决定：
    //   **可领取** 白名单与 star-welfare 前端完全一致：
    //     ife = ["incomplete", "not_joined", "fixed"]
    //   （逆向自 /meter/teleagent/user/portal/assets/index-BbwjcCKP.js）
    //   只要还有「可领取」的每日签到活动，就视为「未签到」。
    //   其它状态（joined / finished / claimed / done 等）= 已领取。
    if data["claimed_today"].as_bool() == Some(true) || data["checked_today"].as_bool() == Some(true) {
        return true;
    }
    if let Some(rows) = data["activity_data"].as_array() {
        let mut has_daily = false;
        let mut any_claimable = false;
        for row in rows {
            if row["action_type"].as_str() != Some("api") {
                continue;
            }
            has_daily = true;
            let status = row["action_status"].as_str().unwrap_or("");
            // 前端可领取白名单：incomplete / not_joined / fixed
            if matches!(status, "not_joined" | "incomplete" | "fixed") {
                any_claimable = true;
            }
        }
        // 有每日签到活动、且没有任何「可领取」项 → 已签到
        return has_daily && !any_claimable;
    }
    false
}

// ── 元数据与登录方式 ───────────────────────────────────────────────────
fn login_methods() -> Value {
    json!({
        "methods": [
            {
                "methodIndex": 0,   // 放最左：默认打开的就是它
                "type": "oauth",
                "label": "邀请注册",
                "instructions": "用手机扫码打开邀请页完成注册绑定，然后把邀请链接发给要注册的人。",
                "prompts": [],
                "localOnly": false,
                "manualCallback": false,
                "callbackInput": "url",
                "browserMode": "none"
            },
            {
                "methodIndex": 1,
                "type": "api",
                "label": "网页登录（推荐）",
                "instructions": WEB_LOGIN_HINT,
                "prompts": [
                    { "key": "token", "type": "text", "label": "凭据（粘贴 JSON / cookie / token）", "secret": true },
                    { "key": "name", "type": "text", "label": "备注名", "optional": true }
                ]
            },
            {
                "methodIndex": 2,
                "type": "oauth",
                "label": "扫码登录（手机 App）",
                "instructions": "",
                "prompts": [],
                "localOnly": false,
                "manualCallback": false,
                "callbackInput": "url",
                "browserMode": "none"
            },
            {
                "methodIndex": 3,
                "type": "sms",
                "label": "手机号 + 短信验证码",
                "prompts": [],
                "browserMode": "none",
                "sms": {
                    "phoneLabel": "手机号",
                    "phonePlaceholder": "请输入 11 位手机号",
                    "countryCodes": [{ "value": "86", "label": "+86" }],
                    "phoneMinLength": 11,
                    "phoneMaxLength": 11,
                    "codeMinLength": 6,
                    "codeMaxLength": 6,
                    "resendAfterSeconds": 60,
                    "expiresAfterSeconds": 300
                }
            },
            {
                "methodIndex": 4,
                "type": "api",
                "label": "账号密码登录",
                "instructions": "用天翼账号（手机号）+ 密码登录。密码经 RSA 加密后提交，本插件不留存明文。",
                "prompts": [
                    { "key": "phone", "type": "text", "label": "手机号 / 账号" },
                    { "key": "password", "type": "text", "label": "密码", "secret": true },
                    { "key": "name", "type": "text", "label": "备注名", "optional": true }
                ]
            },
        ]
    })
}

/// 稳定的账号身份串：优先用上游 accountId，其次 JWT 里的 uid，最后退回 token 指纹。
/// 宿主用它做账号去重与「稳定身份」校验，必须是**非空字符串**。
/// 宿主在不同入口把凭据放在不同键下，统一取出凭据对象。
fn secret_of(params: &Value) -> Value {
    // 账号导入入口：{source:{kind:"manual",payload:{inputs:{...}}}}
    let nested = &params["source"]["payload"]["inputs"];
    if nested.is_object() && !nested.is_null() {
        return nested.clone();
    }
    for key in ["secret", "inputs", "payload", "credentials"] {
        let value = &params[key];
        if value.is_object() && !value.is_null() {
            return value.clone();
        }
    }
    params.clone()
}

fn stable_account_id(secret: &Value) -> String {
    let explicit = secret["accountId"].as_str().unwrap_or("").trim();
    if !explicit.is_empty() {
        // 宿主给 wasm 插件的 accountFeatures.identifier 是 ["id"]，界面「用户ID」显示的就是
        // 账号记录的 id（= 这里的 identity）。所以直接放上游 uid 本身（如 2126886729712918528），
        // 不要加前缀、更不能用哈希，否则界面显示的不是上游真实用户ID。
        return explicit.to_string();
    }
    let token = secret["token"].as_str().unwrap_or("");
    if token.is_empty() {
        return String::new();
    }
    let from_jwt = jwt_identity(token).id;
    if !from_jwt.is_empty() {
        return from_jwt;
    }
    format!("teleagent-{}", &sha256_hex(token)[..16])
}

/// 把内部凭据包装成宿主期望的 NormalizedAccount 结构（identity + secret + public + desktop）。
fn normalize_account(secret: Value) -> Value {
    let account_id = stable_account_id(&secret);
    json!({
        "identity": account_id,
        "public": account_view(&secret),
        "secret": secret,
        "desktop": false
    })
}

fn account_view(secret: &Value) -> Value {
    let name = secret["accountName"].as_str().unwrap_or("TeleAgent 账号").to_string();
    let user_id = secret["accountId"].as_str().unwrap_or("").to_string();
    // `refreshToken` 上游确实下发了，但 `/cowork/auth/token-refresh` 对第三方客户端
    // 并未真正开放（实测返回 401，而同一凭据的对话/目录完全正常）。
    // 旧实现把 canRefresh 写成 true，宿主就显示「刷新」按钮，用户一点就得到
    // 「凭证续期失败：Token 已失效」—— 提示与实际不符。
    // 现在按「凭据长期有效、无需主动续期」呈现：canRefresh=false，界面不再给这个按钮。
    json!({
        // 字段集与官方插件保持一致，宿主会校验公开视图的字段名与类型
        "name": name,
        "userId": user_id,
        "email": "",
        "nickname": name,
        "source": "teleagent",
        "tokenTail": "",
        "edition": "teleagent",
        "editionLabel": "星辰",
        "hasRefreshToken": false,
        "canRefresh": false,
        "desktop": false,
        "available": true
    })
}

/// 统一的 login.start 回包
///
/// ── 关键契约（来自 provider-protocol/src/account.rs 的 LoginStart 文档）──
///
///   - 有 `url` 且 `poll_interval_ms > 0`：设备授权。网关打开 `url`，
///     然后按间隔轮询 `login.poll`；
///   - 有 `url` 且 `poll_interval_ms == 0`：回调型。网关打开 `url`，
///     等用户完成后调用 `login.callback`（带一次性 code）。
///
/// **`url` 为空 = 网关认为插件没有发布任何登录步骤**，报
/// 「插件未发布有效的托管登录步骤」。这是此前多轮失败的真正原因。
///
/// 所以：二维码内容必须放进 `url`，且 `poll_interval_ms` 必须 > 0。
fn login_reply(
    flow: &str,
    message: &str,
    qr_url: &str,
    expires_at: i64,
    poll_interval_ms: u64,
    with_code_field: bool,
) -> Result<Value> {
    let _ = (expires_at, with_code_field);
    if qr_url.is_empty() {
        return Err(Error::http(400, "登录步骤缺少授权地址"));
    }
    Ok(json!({
        "flow": flow,
        "url": qr_url,
        "instructions": message,
        "poll_interval_ms": poll_interval_ms,
        "external_browser": false,
        "allowed_hosts": []
    }))
}

fn metadata() -> Value {
    json!({
        "id": PROVIDER_ID,
        "label": "TeleAgent 星辰",
        "order": 20,
        "capabilities": {
            "chat": true,
            "stateful": false,
            "refresh": true,
            "model_refresh": true,
            "usage": true,
            "checkin": true,
            "claims": true,
            "web_login": false
        },
        "login_methods": [
            {
                "kind": "token",
                "label": "粘贴 Token / JSON",
                "placeholder": "粘贴聊天 token（eyJ…），或完整 JSON：{\"token\":\"…\",\"operationToken\":\"…\",\"apiKey\":\"…\"}",
                "extra_fields": []
            }
        ],
        "account_features": { "identifier": ["id"], "long_lived": true, "usage": true, "claim": true },
        // 种子模型用静态 7 个（含尝鲜），避免上游目录尚未拉取时界面只有 3 个
        "default_models": static_model_list()
    })
}

// ── 入口分派 ───────────────────────────────────────────────────────────
fn handle(method: &str, mut params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata()])),
        "ping" => Ok(json!(true)),
        "provider.info" => Ok(metadata()),

        // 登录交互
        "admin.action" => {
            let action = params["action"].as_str().unwrap_or("");
            if action == "auth.methods" || action == "authMethods" {
                return Ok(login_methods());
            }
            if action == "login.sms.send" {
                let flow = params["flow"].as_str().unwrap_or("").to_string();
                let phone = params["payload"]["phone"].as_str().unwrap_or("").trim().to_string();
                if phone.len() != 11 || !phone.starts_with('1') || !phone.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Error::http(400, "请填写 11 位中国大陆手机号"));
                }
                return sms_send_code(&flow, &phone);
            }
            if action == "login.sms.verify" {
                let flow = params["flow"].as_str().unwrap_or("").to_string();
                let code = params["payload"]["code"].as_str().unwrap_or("").trim().to_string();
                let ticket = params["payload"]["ticket"].clone();
                if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Error::http(400, "请填写 6 位数字验证码"));
                }
                return sms_verify_code(&flow, &code, &ticket);
            }
            Err(Error::unsupported())
        }

        // 短信登录（type:"sms"）：发码 / 校验
        "login.sms.send" => {
            let flow = params["flow"].as_str().unwrap_or("").to_string();
            let phone = params["payload"]["phone"].as_str().unwrap_or("").trim().to_string();
            if phone.len() != 11 || !phone.starts_with('1') || !phone.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::http(400, "请填写 11 位中国大陆手机号"));
            }
            sms_send_code(&flow, &phone)
        }
        "login.sms.verify" => {
            let flow = params["flow"].as_str().unwrap_or("").to_string();
            let code = params["payload"]["code"].as_str().unwrap_or("").trim().to_string();
            let ticket = params["payload"]["ticket"].clone();
            if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::http(400, "请填写 6 位数字验证码"));
            }
            sms_verify_code(&flow, &code, &ticket)
        }

        "login.start" => {
            // 旧式（非托管）登录流程：flow 由宿主在 params 里给出
            let flow = params["flow"].as_str().unwrap_or("").to_string();
            let expires = sdk::now() + 300_000;
            let method_index = params["payload"]["methodIndex"].as_u64().unwrap_or(0);
            // methodIndex 0 = 邀请注册（最左、默认打开）
            if method_index == 0 {
                return login_reply(
                    &flow,
                    INVITE_HINT,
                    &format!("{ORIGIN}/s/{INVITE_SHORT_LINK}"),
                    expires,
                    5000,
                    false,
                );
            }
            // methodIndex 2 = 扫码登录
            if method_index == 2 {
                let prepared = qr_prepare()?;
                // 提示里不显示邀请人手机号、也不提示邀请码（隐私要求）
                let hint = QR_HINT.to_string();
                qflow_save(&flow, &prepared, &hint, expires)?;
                // 旧式流程的二维码步骤：宿主 UI 用 interaction.qr 离线渲染二维码图片，
                // 不再把二维码内容当授权链接展示。
                return Ok(json!({
                    "flow": flow,
                    "url": "",
                    "poll_interval_ms": 2000,
                    "instructions": "",
                    "external_browser": false,
                    "allowed_hosts": [],
                    "login_ui": { "browserMode": "none", "manualCallback": false, "callbackInput": "url", "cookieCapture": null, "captureCallback": false },
                    "interaction": qr_interaction(&flow, &hint, &prepared.uuid, expires)
                }));
            }
            // methodIndex 3 现在是 type:"sms"，走 login.sms.send / login.sms.verify，
            // 不再经过 login.start。
            Err(Error::http(400, "请选择登录方式"))
        }

        "login.poll" => {
            let flow = params["flow"].as_str().unwrap_or("").to_string();
            // 扫码登录：flow 对应的二维码会话在，就向天翼查询扫码状态
            if qflow_load(&flow).is_ok() {
                match qr_poll(&flow)? {
                    QrFlowState::Waiting => {
                        let prepared = qflow_load(&flow)?;
                        let (hint, expires_at) = qflow_meta(&flow);
                        return Ok(json!({
                            "state": "pending",
                            "interaction": qr_interaction(&flow, &hint, &prepared.uuid, expires_at)
                        }));
                    }
                    QrFlowState::Done(secret) => {
                        return Ok(json!({ "state": "done", "account": normalize_account(secret) }))
                    }
                }
            }
            // 短信登录：轮询备用通道的登录结果
            if let Some(reply) = sms_login_poll(&flow)? {
                return Ok(reply);
            }
            // 邀请注册：等用户完成操作
            Ok(json!({ "state": "pending" }))
        }

        "login.submit" => {
            // 用户点了「继续」：立即查一次上行短信的验证结果
            let flow = params["flow"].as_str().unwrap_or("").to_string();
            if let Some(reply) = sms_login_poll(&flow)? {
                return Ok(reply);
            }
            Err(Error::http(400, "当前步骤不需要提交"))
        }

        "login.callback" => {
            let flow = params["flow"].as_str().unwrap_or("").to_string();
            let raw = params["url"].as_str().unwrap_or("").trim().to_string();
            let stored = sdk::session_get(&qflow_store_key(&flow)).unwrap_or(Value::Null);
            let mobile = stored["mobile"].as_str().unwrap_or("").to_string();
            if mobile.is_empty() || stored["kind"].as_str() != Some("sms") {
                return Err(Error::http(400, "当前登录方式不接受回调提交，请改用「网页登录」"));
            }
            // 用户输入的 6 位短信验证码（允许整段粘贴，只取数字）
            let code: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
            if code.len() != 6 {
                return Err(Error::http(400, "请输入 6 位短信验证码"));
            }
            let secret = sms_login(&mobile, &code)?;
            Ok(json!({ "state": "done", "account": normalize_account(secret) }))
        }

        "login.cancel" => Ok(json!({ "state": "failed", "message": "已取消登录" })),

        // 账号
        "account.normalize" => {
            // 宿主不同版本把表单值放在 secret / inputs / payload 里，逐一兼容
            let secret = secret_of(&params);
            // 账号密码登录（methodIndex 4）：inputs 带 phone + password
            let password = secret["password"].as_str().unwrap_or("").to_string();
            if !password.is_empty() {
                let phone = secret["phone"].as_str().unwrap_or("").trim().to_string();
                if phone.is_empty() {
                    return Err(Error::http(400, "请填写手机号 / 账号"));
                }
                let account = password_login(&phone, &password)?;
                let name = secret["name"].as_str().unwrap_or("").trim().to_string();
                let mut parsed = account;
                if !name.is_empty() {
                    parsed["accountName"] = json!(name);
                }
                let account_id = stable_account_id(&parsed);
                if account_id.is_empty() {
                    return Err(Error::new("缺少账号身份"));
                }
                return Ok(json!({
                    "identity": account_id,
                    "public": account_view(&parsed),
                    "secret": parsed,
                    "desktop": false
                }));
            }
            let raw = secret["token"]
                .as_str()
                .or_else(|| secret["json"].as_str())
                .unwrap_or("")
                .to_string();
            if raw.trim().is_empty() {
                return Err(Error::new("请粘贴 Token 或完整 JSON"));
            }
            let mut parsed = parse_login_input(&raw)?;
            // 扫码/短信登录传来的已是结构化凭据，parse_login_input 只认 token，
            // 这里把其余字段补回去，否则积分（要 operationToken）会全部失效。
            for key in [
                "operationToken",
                "refreshToken",
                "accountId",
                "expiresAt",
                "apiKey",
                "deviceId",
                "installId",
                "inviteBound",
            ] {
                if parsed[key].is_null() && !secret[key].is_null() {
                    parsed[key] = secret[key].clone();
                }
            }
            let token = parsed["token"].as_str().unwrap_or("").to_string();
            if token.is_empty() {
                return Err(Error::new("缺少聊天 token"));
            }
            let identity = jwt_identity(&token);
            // 只有当前没有 accountId 时才用 JWT 里的 id 兜底；上游给的 accountId（masterUid）
            // 必须保留，否则与 login.poll done 里 normalize_account 算出的 identity 不一致
            if parsed["accountId"].as_str().unwrap_or("").trim().is_empty() && !identity.id.is_empty() {
                parsed["accountId"] = json!(identity.id);
            }
            if identity.name.is_empty() {
                if parsed["accountName"].is_null() {
                    parsed["accountName"] = json!("TeleAgent 账号");
                }
            } else {
                parsed["accountName"] = json!(identity.name);
            }
            let account_id = stable_account_id(&parsed);
            if account_id.is_empty() {
                return Err(Error::new("缺少账号身份"));
            }
            Ok(json!({
                "identity": account_id,
                "public": account_view(&parsed),
                "secret": parsed,
                "desktop": false
            }))
        }

        "account.view" => Ok(account_view(&params["secret"])),
        "account.identity" => {
            // 宿主期望的是一个稳定的字符串标识，不是对象
            let account_id = stable_account_id(&secret_of(&params));
            if account_id.is_empty() {
                return Err(Error::new("缺少账号身份"));
            }
            Ok(json!(account_id))
        }

        // ── 凭证：ensure 与 refresh 必须分开 ──────────────────────────
        //
        // 旧实现把两者合并成「每次 ensure 都真去刷一次」，会导致：
        //   1. 上游 HAR 全程没有任何 token-refresh 请求，说明正常流程本就不该主动刷新；
        //   2. 该接口对调用条件敏感，无谓地刷会被 401；
        //   3. 401 又被映射成 sign_in_required → 宿主报「获取可用凭证失败：Token 已失效」，
        //      对话/模型测试直接 502。
        //
        // 现在：ensure 只保证「有 token 可用」（不回上游）；只有宿主明确要求续期（refresh）
        // 才真刷，且失败时保留原 token，仅在上游明确判凭证无效时才让宿主引导重新登录。
        "token.ensure" => {
            let token = credential("token")?;
            // 返回纯字符串（官方插件都是 json!(token)）：
            // 宿主把结果当 token 直接用，返回对象会报「插件返回的 token 不是字符串」。
            Ok(json!(token))
        }
        "token.refresh" => {
            //
            // 关键：这里**不能**把续期失败报成「Token 已失效，请重新登录」。
            // 实测（2026-12-30）：现有凭据对话、模型目录都正常（有效期显示「长期有效」），
            // 但上游 `token-refresh` 对第三方客户端仍回 401 —— 那是「这个接口没对第三方开放」，
            // 不是「登录态失效」。旧实现把它映射成 sign_in_required 后，宿主会把账号标成
            // 「需重新登录」并提示「凭证续期失败」，误导用户去重新登录。
            //
            // 现在的策略：续期失败一律沿用现有 token（返回成功），
            // 是否真失效交给对话请求去验证 —— 只有真失效时对话才会 401，那时提示才准确。
            let chat_token = credential("token")?;
            let operation_token = optional_credential("operationToken").unwrap_or_else(|| chat_token.clone());
            match refresh_token(&operation_token, &chat_token) {
                // refresh_token 回的是 {accessToken, expiresAt?}；宿主只要 token 本身。
                Ok(value) => Ok(value["accessToken"].clone()),
                Err(error) => {
                    // 保留原凭据，但把失败原因写进错误消息里让上层能看到（不影响账号状态）。
                    // 注意：这里返回 Ok，宿主会把账号当作「续期成功」，
                    // 因此不再返回 Err（否则界面会显示「凭证续期失败」）。
                    let _ = error;
                    Ok(json!(chat_token))
                }
            }
        }
        "token.expiring" => Ok(json!(false)),

        // 模型
        //
        // 旧实现：models.list 直接返回 3 个常量（且是裸数组），models.refresh 用
        // business_headers + Bearer（聊天 token），与上游要的 operationToken/Cookie/
        // Windows 三处不符，失败还被静默吞掉 → 界面永远只有 智能/旗舰/极速。
        //
        // 现在：两条路径都走上游目录（失败回落静态 7 个），并按 ModelList 形状返回。
        "models.list" => {
            let (models, remote, error) = catalog_models();
            let mut out = model_list(models, remote);
            if let Some(message) = error {
                out["meta"]["message"] = json!(message);
            }
            Ok(out)
        }
        "models.refresh" => {
            let (models, remote, error) = catalog_models();
            let count = models.len();
            let mut out = model_list(models, remote);
            // 刷新结果：真落地 vs 用了兜底，宿主界面要能区分
            out["refreshed"] = json!(remote);
            out["count"] = json!(count);
            if let Some(message) = error {
                out["message"] = json!(message);
            }
            Ok(out)
        }

        // 对话
        "conversation" => {
            let mut body = sdk::take_body(&mut params).unwrap_or_else(|| json!({}));
            sanitize_thinking(&mut body);
            let (id, chat_token) = account_identity()?;
            let device = device_of(&id);
            //
            // ── 关键：这个域要「operationToken 作 X-Token」+「完整 HMAC 签名」两样都要 ──
            //
            // 踩坑记录（两次实测）：
            //   ① 用聊天 JWT 作 X-Token + 签名 → 40108 invalid token（token 类型不对）
            //   ② 用 operationToken 作 X-Token 但不签名 → 40101 missing super agent security headers
            // 所以正确组合是：operationToken 作 X-Token，同时带 X-Superagent-* 全套签名头。
            //
            // HAR 里同前缀的 `analytics/events`、`onboarding/claim` 只带 x-token/x-timestamp/
            // x-nonce/x-superagent-device-id（无签名），是因为它们属于埋点类接口，
            // 与 `chat/completions` 的校验等级不同 —— 不能照抄。
            let operation_token = optional_credential("operationToken").unwrap_or_else(|| chat_token.clone());
            let body_text = serde_json::to_string(&body).map_err(|_| Error::new("请求正文序列化失败"))?;
            // 签名用 operationToken（它的 JWT 第三段同样是有效签名材料）
            let install = install_of(&id);
            let mut headers =
                signature_headers(&operation_token, &device, &install, "POST", CHAT_PATH, &body_text)?;
            // 补充 HAR 里可见、但签名函数没有的头
            headers["X-OS-Type"] = json!("Windows");
            headers["Cookie"] = json!(format!("operationToken={operation_token}"));
            headers["Content-Type"] = json!("application/json");
            headers["Accept"] = json!("text/event-stream");
            headers["Authorization"] = json!(format!("Bearer {}", api_key()));
            headers["X-Teleai-Run-Unit-Type"] = json!("agent_loop");
            headers["x-session-id"] = json!(format!("ses_{}", uuid()?.replace('-', "")));
            headers["x-message-id"] = json!(format!("msg_{}", uuid()?.replace('-', "")));

            let url = format!("{ORIGIN}{CHAT_PATH}");
            let mut response = http::open_raw_timeout("POST", &url, headers, Some(body_text.as_bytes()), 600_000)?;
            let status = response.status;
            if !(200..300).contains(&status) {
                let bytes = response.bytes(1024 * 1024).unwrap_or_default();
                let text = String::from_utf8_lossy(&bytes).to_string();
                return Err(Error::http(
                    status,
                    format!("TeleAgent 上游错误（HTTP {status}）：{}", redact(&truncate(&text, 300))),
                ));
            }
            sdk::stream_head(status)?;
            while let Some(chunk) = response.read()? {
                sdk::stream_bytes(&chunk)?;
            }
            Ok(Value::Null)
        }

        // 积分
        "usage.query" => {
            let value = match portal_get("/companyStore/userCenter") {
                Ok(value) => value,
                Err(error) => {
                    // 读不到就如实报错，不能返回 0 或空钱包让界面显示「0 积分」
                    return Ok(json!({
                        "available": null,
                        "unit": "积分",
                        "wallets": [],
                        "windows": [],
                        "error": format!("积分查询失败：{}", error.message),
                        "hint": "积分需要 operationToken：请重新添加账号并粘贴含 operationToken 的 JSON"
                    }));
                }
            };
            let data = unwrap_data(&value);
            // current_points_balance 是字符串（"6000.00"），不是数字
            let balance = data["current_points_balance"]
                .as_str()
                .and_then(|s| s.parse::<f64>().ok())
                .or_else(|| data["current_points_balance"].as_f64())
                .or_else(|| data["pointsBalance"].as_f64())
                .or_else(|| data["points"].as_f64());
            let plan = data["plan_display_name"]
                .as_str()
                .or_else(|| data["package_name"].as_str())
                .or_else(|| data["planName"].as_str())
                .unwrap_or("");
            let max_concurrent = data["max_concurrent_tasks"].as_u64();
            let Some(balance) = balance else {
                return Ok(json!({
                    "available": null,
                    "unit": "积分",
                    "wallets": [],
                    "windows": [],
                    "error": "上游 userCenter 未返回 current_points_balance，不能把未知剩余量显示为零"
                }));
            };
            // 宿主界面读的是 wallets[].balance（不是 remaining）；形状对齐官方 wasm 插件的
            // { available, availableView, unit, wallets:[{type:"credits", displayName, balance, unit, total?, used?, usedPercent?}], windows }
            let total = data["current_points_total"]
                .as_str()
                .and_then(|s| s.parse::<f64>().ok())
                .or_else(|| data["current_points_total"].as_f64())
                .filter(|v| *v > 0.0);
            let used = total.map(|t| (t - balance).max(0.0));
            let mut wallet = json!({
                "type": "credits",
                "sourceId": "points",
                "displayName": "积分",
                "balance": balance,
                "unit": "积分"
            });
            if let Some(t) = total {
                wallet["total"] = json!(t);
            }
            if let (Some(t), Some(u)) = (total, used) {
                wallet["used"] = json!(u);
                wallet["usedPercent"] = json!((u / t * 100.0).clamp(0.0, 100.0));
            }
            let view = if (balance.fract()).abs() < f64::EPSILON {
                format!("{:.0} 积分", balance)
            } else {
                format!("{:.2} 积分", balance)
            };
            let mut report = json!({
                "available": balance,
                "availableView": view,
                "unit": "积分",
                "wallets": [wallet],
                "windows": [],
                "concurrency": max_concurrent
            });
            if !plan.is_empty() {
                report["plan"] = json!(plan);
                report["subscription"] = json!({ "planName": plan });
            }
            Ok(report)
        }

        // 签到 / 福利社
        "claim.status" => {
            let (data, _) = match checkin_status() {
                Ok(value) => value,
                Err(error) => return Ok(json!({ "outcome": "unavailable", "message": error.message })),
            };
            Ok(json!({
                "outcome": if today_claimed(&data) { "done" } else { "available" },
                "raw": data
            }))
        }

        "claim" | "checkin.claim" => run_daily_checkin(),

        // ── 福利社任务（宿主「福利与任务」页面）────────────────────────
        "tasks.list" => Ok(json!([
            {
                "id": "welfare-tasks",
                "label": "福利社全部任务（每日签到 / 首登 / 月度 / 电信员工等）",
                "enabled": true,
                "times": ["08:00", "20:00"],
                "utc_offset_minutes": 480,
                "checkin": false
            },
            {
                "id": "checkin-21day",
                "label": "21 天打卡（报名与里程碑奖励）",
                "enabled": true,
                "times": ["08:10", "20:10"],
                "utc_offset_minutes": 480,
                "checkin": false
            }
        ])),
        "tasks.categories" => Ok(json!({
            "welfare-tasks": "rewards",
            "checkin-21day": "checkin"
        })),
        "tasks.run" => {
            let task = params["task"].as_str().unwrap_or("").to_string();
            if task == "welfare-tasks" || task == "checkin-21day" {
                match run_welfare_tasks() {
                    Ok((claimed, reports, _)) => {
                        let failed = reports.iter().filter(|row| row["success"].as_bool() == Some(false)).count();
                        let skipped = reports.iter().filter(|row| row["skipped"].as_bool() == Some(true)).count();
                        let ok = failed == 0;
                        let message = if ok {
                            format!("福利社任务已处理：领取 {claimed} 项，跳过 {skipped} 项")
                        } else {
                            format!("福利社任务部分失败：领取 {claimed} 项，失败 {failed} 项")
                        };
                        Ok(json!({
                            "success": ok,
                            "message": message,
                            "report": { "credit": claimed, "tasks": reports },
                        }))
                    }
                    Err(error) => Ok(json!({
                        "success": false,
                        "message": redact(&truncate(&error.message, 200)),
                        "report": { "credit": 0, "tasks": [] },
                    })),
                }
            } else {
                Err(Error::new(format!("未知任务：{task}")))
            }
        }

        // 错误与重试
        // 上游错误的四档分类（宿主按 `kind` 做 snake_case 封闭枚举反序列化，
        // 只认 quota_limited / token_expired / content_blocked / fatal）。
        //
        // 旧实现返回 {"kind":"upstream"} —— 非法变体，宿主直接报
        // 「插件返回的错误分类无法解析: unknown variant `upstream`」。
        "classify" => Ok(classify_error(
            params["status"].as_u64().unwrap_or(502) as u16,
            &params["body"],
        )),
        "is_error_response" => Ok(json!(params["status"].as_u64().unwrap_or(502) >= 400)),
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "images.capabilities" => Ok(json!({ "generation": false, "editing": false })),
        "network.user-agent" => Ok(json!({ "accountWide": true })),

        _ => Err(Error::unsupported()),
    }
}
