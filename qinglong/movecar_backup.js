/**
 * 青龙面板定时备份脚本：通过 Cloudflare D1 REST API 导出挪车码数据库为 .sql
 * 无需安装 wrangler，只使用 Node.js 内置模块（青龙自带 Node 20/24 即可运行）。
 *
 * 青龙环境变量：
 *   CLOUDFLARE_API_TOKEN      必填，需具备 D1 Edit（D1 Write）权限，建议与部署用 Token 分开
 *   CLOUDFLARE_ACCOUNT_ID     必填，Cloudflare 账户 ID
 *   CLOUDFLARE_D1_DATABASE_ID 必填，D1 数据库 UUID
 *   MOVECAR_BACKUP_DIR        可选，备份目录，默认 ${QL_DATA_DIR}/movecar-backup
 *   MOVECAR_BACKUP_KEEP       可选，保留最近 N 份，默认 14
 *   MOVECAR_WEBHOOK           可选，异常通知地址
 *   MOVECAR_WEBHOOK_TYPE      可选，generic | serverchan | bot，默认 generic
 *   MOVECAR_NOTIFY_SUCCESS    可选，设为 1 时备份成功也推送通知
 */

const fs = require('fs');
const path = require('path');

const CF_API_BASE = process.env.CF_API_BASE || 'https://api.cloudflare.com/client/v4';
const TOKEN = process.env.CLOUDFLARE_API_TOKEN || '';
const ACCOUNT_ID = process.env.CLOUDFLARE_ACCOUNT_ID || '';
const DB_ID = process.env.CLOUDFLARE_D1_DATABASE_ID || '';
const KEEP = Math.max(1, parseInt(process.env.MOVECAR_BACKUP_KEEP || '14', 10) || 14);
const BACKUP_DIR = process.env.MOVECAR_BACKUP_DIR ||
  path.join(process.env.QL_DATA_DIR || process.cwd(), 'movecar-backup');
const WEBHOOK = process.env.MOVECAR_WEBHOOK || '';
const WEBHOOK_TYPE = process.env.MOVECAR_WEBHOOK_TYPE || 'generic';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function stamp() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

async function webhookNotify(title, content) {
  if (!WEBHOOK) return;
  try {
    let body;
    let headers = { 'Content-Type': 'application/json' };
    if (WEBHOOK_TYPE === 'serverchan') {
      body = new URLSearchParams({ title, desp: content }).toString();
      headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    } else if (WEBHOOK_TYPE === 'bot') {
      body = JSON.stringify({ msgtype: 'text', text: { content: `${title}\n${content}` } });
    } else {
      body = JSON.stringify({ title, content });
    }
    const res = await fetch(WEBHOOK, { method: 'POST', headers, body, signal: AbortSignal.timeout(10000) });
    if (!res.ok) console.log(`[通知] webhook 返回 ${res.status}`);
  } catch (e) {
    console.log(`[通知] 发送失败：${e.message}`);
  }
}

async function pollExport() {
  const url = `${CF_API_BASE}/accounts/${ACCOUNT_ID}/d1/database/${DB_ID}/export`;
  let bookmark = '';
  for (let i = 0; i < 60; i++) {
    const payload = { output_format: 'polling' };
    if (bookmark) payload.current_bookmark = bookmark;
    const res = await fetch(url, {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(20000)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || (data.success === false)) {
      throw new Error(`导出请求失败 HTTP ${res.status}：${JSON.stringify(data.errors || data)}`);
    }
    if (res.status === 202) {
      bookmark = data.at_bookmark || bookmark;
      await sleep(1500);
      continue;
    }
    if (data.status === 'complete' && data.result && data.result.signed_url) {
      return data.result;
    }
    if (data.status === 'error') {
      throw new Error(`D1 导出任务失败：${data.error || 'unknown'}`);
    }
    await sleep(1500);
  }
  throw new Error('D1 导出轮询超时（90 秒），未获得下载链接');
}

function cleanup(dir, keep) {
  const files = fs.readdirSync(dir)
    .filter((f) => /^movecar-\d{8}-\d{6}\.sql$/.test(f))
    .sort()
    .reverse();
  for (const f of files.slice(keep)) {
    fs.unlinkSync(path.join(dir, f));
    console.log(`[清理] 已删除旧备份 ${f}`);
  }
  return files.length;
}

async function main() {
  if (!TOKEN || !ACCOUNT_ID || !DB_ID) {
    throw new Error('缺少环境变量 CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID / CLOUDFLARE_D1_DATABASE_ID');
  }
  const started = Date.now();
  const result = await pollExport();
  const res = await fetch(result.signed_url, { signal: AbortSignal.timeout(30000) });
  if (!res.ok) throw new Error(`下载备份失败 HTTP ${res.status}`);
  const sql = await res.text();
  if (!sql.includes('CREATE TABLE') || sql.length < 100) {
    throw new Error('导出内容不是预期的 SQL 备份，已放弃写入');
  }

  fs.mkdirSync(BACKUP_DIR, { recursive: true, mode: 0o700 });
  const filename = `movecar-${stamp()}.sql`;
  const filepath = path.join(BACKUP_DIR, filename);
  fs.writeFileSync(filepath, sql, { encoding: 'utf8', mode: 0o600 });

  const total = cleanup(BACKUP_DIR, KEEP);
  const msg = `备份完成 ${filename}，${(Buffer.byteLength(sql) / 1024).toFixed(1)} KB，耗时 ${((Date.now() - started) / 1000).toFixed(1)} 秒，当前保留 ${Math.min(total, KEEP)} 份。`;
  console.log(`[成功] ${msg} 路径：${filepath}`);
  if (process.env.MOVECAR_NOTIFY_SUCCESS === '1') {
    await webhookNotify('挪车码 D1 备份成功', msg);
  }
}

main().catch(async (e) => {
  console.error(`[失败] ${e.stack || e.message}`);
  await webhookNotify('挪车码 D1 备份失败', e.message || String(e));
  process.exitCode = 1;
});
