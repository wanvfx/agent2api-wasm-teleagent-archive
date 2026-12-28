# TeleAgent 星辰 · Agent2API 提供商插件

把 **TeleAgent（天翼 AI 星辰超级智能体）** 接进 Agent2API，用统一的 OpenAI 兼容接口调用它的模型，并提供积分余额查询、每日签到、福利社活动领取与邀请关系绑定。

一份 `wasm32-unknown-unknown` 包，Windows / macOS / Linux / Docker / 软路由通用，不需要安装桌面客户端、不需要浏览器、不需要图形界面。

---

## 一、五种登录入口

| 位置 | 名称 | 类型 | 说明 |
|---|---|---|---|
| 1（默认打开） | 邀请注册 | oauth | 展示邀请注册页，手机上扫码/打开完成注册并绑定邀请关系 |
| 2 | 网页登录（推荐） | api | 粘贴从浏览器取到的凭据，约 30 秒 |
| 3 | 扫码登录（手机 App） | oauth | 展示登录二维码，用手机 App 扫码确认 |
| 4 | 手机号 + 短信验证码 | sms | 宿主表单填写手机号与验证码（可能触发人机验证） |
| 5 | 账号密码登录 | api | 填写手机号 / 账号与密码（插件按天翼协议加密后提交） |

**日常推荐用 2（网页登录）**：不依赖人机验证，成功率高。其余入口为可选路径，成败取决于上游风控状态（如 `20101`）与账号情况。

---

## 二、网页登录（三步，约 30 秒）

### ① 浏览器打开并登录

打开 `https://agent.teleai.com.cn`，用手机验证码 / 扫码 / 密码登录。

### ② 一键提取凭据

按 `F12` → **Console** → 粘贴这一整行 → 回车：

```js
copy(JSON.stringify({token:localStorage.getItem("sso_token")||(document.cookie.match(/x-token=([^;]+)/)||[])[1]||"",operationToken:(document.cookie.match(/operationToken=([^;]+)/)||[])[1]||"",apiKey:""}))
```

回车后没有提示是正常的——内容已经进入剪贴板。

> 如果 `token` 为空：说明登录态在 localStorage 的其他键里，把 `localStorage` 里的值打印出来，找 `eyJ` 开头的那一个。

### ③ 粘进插件

Agent2API → 插件 → TeleAgent 星辰 → 添加账号 → 选「**网页登录（推荐）**」→ 粘贴剪贴板内容 → 确定。

插件会自动解析聊天 token 与门户 operationToken、拉取模型目录，并在登录成功后尝试绑定邀请关系。

---

## 三、凭据格式说明

插件接受以下四种形式，任选：

**① 完整 JSON（推荐）**

```json
{"token":"eyJ...","operationToken":"uc1.xxx","apiKey":""}
```

**② Cookie 原文**

```
operationToken=uc1.xxx; x-token=eyJ...
```

**③ 管道分隔**

```
<token>|<operationToken>|<apiKey>
```

**④ 只有聊天 token**

```
eyJ...
```

---

## 四、功能清单

| 功能 | 说明 |
|---|---|
| 模型目录 | `GET /api/v1/model-options` 动态拉取，失败回落静态模型卡 |
| 对话转发 | OpenAI 兼容 SSE 流式，两步 HMAC-SHA256 签名 |
| 思考档位 | 自动削档（`minimal→low`、`medium/xhigh→high`、`off/none` 删字段），适配上游拒绝「关闭思考」 |
| 积分余额 | `userCenter` 的 `current_points_balance` |
| 每日签到 | 先读签到任务状态，已领取不重复调用；未领取则按任务 `jump_url` 调 `checkTask?type=daily_login`，以业务 code 判定结果 |
| 福利社活动 | 读取活动列表，对未完成活动按其 `jump_url` 领取，领完复查 |
| 邀请绑定 | 登录成功后自动调用邀请关系接口（邀请信息由插件内置） |
| Token 续期 | `POST /cowork/auth/token-refresh`，7 天 TTL，提前续期 |

---

## 五、模型

| model id | 显示名 | 图片 |
|---|---|---|
| `chat-pro` | 智能 | ✅ |
| `chat-flagship` | 旗舰 | ❌（发图回 1210） |
| `chat-flash` | 极速 | ✅ |
| 其他 | 目录里的名字 | 看目录声明 |

模型目录以账号实际返回为准（`deepseek-v4.1-flash-*`、`kimi-k3.1-pro-a`、`qwen4-max`、`xing4.1-preview` 等，账号能看到多少就返回多少）。

---

## 六、Docker / 软路由注意

1. **凭据通过粘贴提供**——容器里没有浏览器也没有桌面端登录态
2. **只需出网一个域名**：`agent.teleai.com.cn`（另内置 `www.teleai.com.cn` 与 `open.e.189.cn` 白名单）
3. **不需要映射端口**——插件主动出站
4. **时区**：建议 `TZ=Asia/Shanghai`（影响 Agent2API 自己的调度窗口）
5. **风控**：不要循环批量调用。上游对合成探测敏感，可能回 `40109` 封禁模型通道（积分仍可读，易误判）

---

## 七、错误码对照

| 码 | 含义 | 处置 |
|---|---|---|
| `40104` | 签名无效 | 检查 pathname 前缀 / 分隔符 |
| `40105` | 请求疑似攻击 | 网关 apiKey 问题（内置候选，可在 JSON 里用 `apiKey` 覆盖） |
| `40108` | token 无效或类型错 | 重新粘贴（聊天要 SSO token，不是门户 token） |
| `40109` | 账号封禁（仅模型通道） | 停手 |
| `402` / `4029` | 积分不足 | 签到 / 换低倍率模型 |
| `1210` | 该模型不支持此内容 | 换 `chat-pro` / `chat-flash` |

---

## 八、隐私

- 界面 / 账号名 / 错误消息里出现的手机号一律脱敏（`138****8000`）
- 外部返回文本统一过 `redact()`：11 位手机号打码、≥32 位 hex 替换为 `[已隐藏]`
- 不打印任何凭据日志
- token 只写 `secret`（网关 CAS 加密落库），不进 `public`
- 出站域名严格白名单三项
- 账号密码登录时手机号与密码经 RSA 加密后提交，明文不落盘、不进 session

---

## 九、自己重新打包

```bash
cd teleagent-provider

# 关键：路径重映射要设在前，且改过 RUSTFLAGS 后必须 cargo clean
# 请从环境变量取本机目录，不要把用户名硬编码进脚本
export RUSTFLAGS="--remap-path-prefix=$HOME=/rust --remap-path-prefix=$PWD=/plugin"
cargo clean
cargo build --target wasm32-unknown-unknown --release

node scripts/pack.mjs
# 产出 dist/<id>-<version>-wasm32-unknown-unknown.zip
```

> Windows PowerShell 可用 `$env:USERPROFILE` / `$PWD` 拼 RUSTFLAGS，并把 `\` 换成 `/`。

SDK 依赖从 Agent2Providers 仓库的 `beta` 分支拉取（见 `Cargo.toml`），首次构建需要联网。

---

## 十、协议来源与声明

- TeleAgent 3.3.0 桌面端安装包逆向（`app.asar` 解包 + `main.jsc` 字节码分析）
- 天翼账号开放平台抓包实证（扫码七步链路）
- Agent2API 宿主二进制结构体逆向（`LoginStart` / `LoginPoll` 字段表）
- 两个开源实现交叉验证（`silverwolf-lv9999/magpie-teleagent-login`、`Johorion/magpie-TeleAgent`）

第三方实现，与中国电信 / TeleAgent 无隶属关系。请遵守厂商服务条款。
