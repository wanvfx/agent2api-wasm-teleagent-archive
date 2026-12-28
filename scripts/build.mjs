// 构建 + 脱敏 + 打包 + 隐私自检（TeleAgent 提供商插件）
// 用法：node scripts/build.mjs
//
// 设计要点（对应知识库 lessons）：
//   1. --remap-path-prefix 必须经 RUSTFLAGS 传给 rustc，不能直接给 cargo
//   2. rustc 的 remap 是「后写的规则优先」→ 越具体的路径越靠后
//   3. 改过 RUSTFLAGS 必须 cargo clean
//   4. 构建后必须扫 wasm，确认没有本机路径 / 用户名 / 目录名
//   5. 对「公共但会暴露构建环境」的标识（rustc commit、crates.io 注册表哈希）做等长脱敏
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'pack.json'), 'utf8'));
const wasmName = pkg.entry['wasm32-unknown-unknown'];
const targetWasm = path.join(root, 'target', 'wasm32-unknown-unknown', 'release', 'agent2api_teleagent_provider.wasm');

const fwd = (p) => p.replace(/\\/g, '/');
const userProfile = process.env.USERPROFILE || os.homedir();
const cargoHome = process.env.CARGO_HOME || path.join(userProfile, '.cargo');
let rustcCommit = '';
try {
  const out = execFileSync('rustc', ['-vV'], { encoding: 'utf8' });
  const m = out.match(/commit-hash:\s*([0-9a-f]+)/);
  if (m) rustcCommit = m[1];
} catch {}

const prefixes = [];
const push = (p) => {
  if (!p) return;
  const a = path.resolve(p);
  for (const v of new Set([a, fwd(a)])) {
    if (!prefixes.includes(v)) prefixes.push(v);
  }
};

// 收集 Cargo.toml 里所有 path 依赖目录及其父目录
const tomlText = fs.readFileSync(path.join(root, 'Cargo.toml'), 'utf8');
const pathDeps = [...tomlText.matchAll(/path\s*=\s*"([^"]+)"/g)].map((m) => m[1]);
const extraRoots = new Set();
for (const p of pathDeps) {
  const abs = path.isAbsolute(p) ? p : path.resolve(root, p);
  extraRoots.add(abs);
  extraRoots.add(path.dirname(abs));
}
extraRoots.add(path.dirname(root));

// 后写者优先：先宽后窄
const ordered = [];
if (rustcCommit) ordered.push(`/rustc/${rustcCommit}`);
ordered.push(root);
ordered.push(userProfile);
ordered.push(cargoHome);
for (const p of [...extraRoots].sort((a, b) => a.length - b.length)) ordered.push(p);
for (const p of ordered) push(p);

const remap = prefixes.map((p) => `--remap-path-prefix=${p}=/x`);
const rustflags = [process.env.RUSTFLAGS, ...remap].filter(Boolean).join(' ');

console.log('[build] remap（后写者优先）：');
for (const p of prefixes) console.log('         ', p);

console.log('\n[build] cargo clean');
execFileSync('cargo', ['clean'], { cwd: root, stdio: 'inherit' });

console.log('\n[build] cargo build --target wasm32-unknown-unknown --release');
execFileSync('cargo', ['build', '--target', 'wasm32-unknown-unknown', '--release'], {
  cwd: root,
  stdio: 'inherit',
  env: { ...process.env, RUSTFLAGS: rustflags },
});
if (!fs.existsSync(targetWasm)) {
  console.error('编译产物不存在：' + targetWasm);
  process.exit(1);
}

// ── 等长脱敏：把公共但会暴露构建环境的标识替换为占位 ─────────────────
// 只替换内容、不改变长度（wasm 数据段长度独立，长度不变即安全）
const replaceEqual = (buf, regex, render) => {
  let out = buf;
  for (;;) {
    const s = out.toString('latin1');
    const m = regex.exec(s);
    if (!m) break;
    const original = m[0];
    const replacement = render(original);
    if (replacement.length !== original.length) throw new Error('脱敏替换长度不一致：' + original);
    const at = Buffer.byteLength(s.slice(0, m.index), 'latin1');
    const from = Buffer.from(original, 'latin1');
    const to = Buffer.from(replacement, 'latin1');
    const next = Buffer.alloc(out.length);
    out.copy(next);
    from.copy(next, at);
    to.copy(next, at);
    out = next;
    regex.lastIndex = m.index + replacement.length;
  }
  return out;
};

let wasm = fs.readFileSync(targetWasm);
const before = wasm.length;
wasm = replaceEqual(wasm, /\/rustc\/[0-9a-f]{40}/g, () => '/rustc/' + '0'.repeat(40));
wasm = replaceEqual(wasm, /index\.crates\.io-[0-9a-f]{16}/g, () => 'index.crates.io-' + '0'.repeat(16));
if (wasm.length !== before) throw new Error('脱敏后 wasm 长度变化');
fs.writeFileSync(targetWasm, wasm);
console.log('\n[redact] 已对 rustc commit / crates.io 注册表哈希做等长占位');

// ── 隐私自检：区分「个人特征」与「公共标识」──────────────────────────
const text = wasm.toString('utf8');
const userName = (process.env.USERNAME || process.env.USER || '').trim();

// 个人特征：出现即失败
const personal = [
  ['Administrator', 'Windows 用户名（字面量）'],
  ['C:\\Users', '盘符用户目录（反斜杠）'],
  ['C:/Users', '盘符用户目录（正斜杠）'],
  ['AppData', 'AppData 路径'],
  ['F:\\下载', '本机盘符目录（反斜杠）'],
  ['F:/下载', '本机盘符目录（正斜杠）'],
  ['\\下载\\', '中文下载目录'],
  ['/下载/', '中文下载目录'],
  ['research', '本地研究目录名'],
  ['release-build', '本地构建目录名'],
  ['teleagent-provider', '本地项目目录名'],
  ['a2p', '本地目录名'],
  ['Agent2Providers-beta', '本地 SDK 目录名'],
];
if (userName.length >= 3) personal.push([userName, '当前 Windows 用户名']);
if (rustcCommit) personal.push([rustcCommit, 'rustc commit hash']);

const leaks = [];
for (const [needle, label] of personal) {
  if (!needle) continue;
  const n = text.split(needle).length - 1;
  if (n > 0) leaks.push({ needle, label, n });
}

console.log('\n[check] wasm 体积：' + (wasm.length / 1024).toFixed(1) + ' KiB');
if (leaks.length) {
  console.error('[check] ❌ 发现本机特征残留：');
  for (const l of leaks) console.error(`         ${l.needle} (${l.label}) × ${l.n}`);
  process.exit(2);
}
console.log('[check] ✅ 未发现用户名 / 本机路径 / 本地目录名 / 工具链哈希');

// ── 打包（4 项）───────────────────────────────────────────────────────
const distDir = path.join(root, 'dist');
fs.mkdirSync(distDir, { recursive: true });
const zipPath = path.join(distDir, `${pkg.id}-${pkg.version}-wasm32-unknown-unknown.zip`);
if (fs.existsSync(zipPath)) fs.unlinkSync(zipPath);

const entries = [
  ['pack.json', path.join(root, 'pack.json')],
  ['wasm.json', path.join(root, 'wasm.json')],
  [wasmName, targetWasm],
  ['assets/logo.png', path.join(root, 'assets', 'logo.png')],
];
const psManifest = JSON.stringify(entries.map(([name, file]) => ({ name, file }))).replace(/'/g, "''");
const script = [
  'Add-Type -AssemblyName System.IO.Compression',
  'Add-Type -AssemblyName System.IO.Compression.FileSystem',
  `$zipPath = '${zipPath.replace(/'/g, "''")}'`,
  `$entries = '${psManifest}' | ConvertFrom-Json`,
  '$fs = [IO.File]::Open($zipPath, [IO.FileMode]::Create)',
  '$zip = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)',
  'foreach ($e in $entries) {',
  '  $entry = $zip.CreateEntry($e.name, [IO.Compression.CompressionLevel]::Optimal)',
  '  $in = [IO.File]::OpenRead($e.file)',
  '  $out = $entry.Open()',
  '  $in.CopyTo($out)',
  '  $out.Close(); $in.Close()',
  '}',
  '$zip.Dispose(); $fs.Close()',
].join('; ');
execFileSync('powershell', ['-NoProfile', '-Command', script], { stdio: 'inherit' });

const zipBytes = fs.readFileSync(zipPath);
const hash = crypto.createHash('sha256').update(zipBytes).digest('hex');
fs.writeFileSync(zipPath + '.sha256', `${hash}  ${path.basename(zipPath)}\n`, { encoding: 'utf8' });

const listing = execFileSync(
  'powershell',
  ['-NoProfile', '-Command',
    `Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::OpenRead('${zipPath}').Entries | ForEach-Object { "$($_.FullName)|$($_.Length)" }`],
  { encoding: 'utf8' },
).trim().split(/\r?\n/).filter(Boolean);

console.log('\n[pack] 包内条目：');
for (const line of listing) console.log('         ', line);

console.log('');
console.log('wasm  : ' + (wasm.length / 1024).toFixed(1) + ' KiB');
console.log('zip   : ' + (zipBytes.length / 1024).toFixed(1) + ' KiB');
console.log('path  : ' + zipPath);
console.log('sha256: ' + hash);
