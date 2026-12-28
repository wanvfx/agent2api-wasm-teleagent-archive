// 打包 Agent2API 提供商插件：严格用 / 作为 ZIP 内分隔符（ESM）
import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'pack.json'), 'utf8'));
const wasmName = pkg.entry['wasm32-unknown-unknown'];
const wasmSrc = path.join(root, 'target', 'wasm32-unknown-unknown', 'release', 'agent2api_teleagent_provider.wasm');
const distDir = path.join(root, 'dist');
const zipPath = path.join(distDir, `${pkg.id}-${pkg.version}-wasm32-unknown-unknown.zip`);

if (!fs.existsSync(wasmSrc)) {
  console.error(`编译产物不存在：${wasmSrc}\n先跑 cargo build --target wasm32-unknown-unknown --release`);
  process.exit(1);
}
fs.mkdirSync(distDir, { recursive: true });

const entries = [
  ['pack.json', path.join(root, 'pack.json')],
  ['wasm.json', path.join(root, 'wasm.json')],
  [wasmName, wasmSrc],
  ['assets/logo.png', path.join(root, 'assets', 'logo.png')],
];

const manifest = JSON.stringify(entries.map(([name, file]) => ({ name, file: file.replace(/\\/g, '/') })));
const ps = [
  'Add-Type -AssemblyName System.IO.Compression',
  'Add-Type -AssemblyName System.IO.Compression.FileSystem',
  `$zipPath = '${zipPath.replace(/'/g, "''")}'`,
  'if (Test-Path $zipPath) { Remove-Item $zipPath -Force }',
  '$fs = [IO.File]::Open($zipPath, [IO.FileMode]::Create)',
  '$zip = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)',
  `$entries = '${manifest.replace(/'/g, "''")}' | ConvertFrom-Json`,
  'foreach ($e in $entries) {',
  '  $entry = $zip.CreateEntry($e.name, [IO.Compression.CompressionLevel]::Optimal)',
  '  $in = [IO.File]::OpenRead($e.file)',
  '  $out = $entry.Open()',
  '  $in.CopyTo($out)',
  '  $out.Close(); $in.Close()',
  '}',
  '$zip.Dispose(); $fs.Close()',
].join('; ');

execSync(`powershell -NoProfile -Command "${ps.replace(/"/g, '\\"')}"`, { stdio: 'inherit' });

console.log(`wasm: ${(fs.statSync(wasmSrc).size / 1024).toFixed(1)} KiB`);
console.log(`zip : ${(fs.statSync(zipPath).size / 1024).toFixed(1)} KiB`);
console.log(`-> ${zipPath}`);
