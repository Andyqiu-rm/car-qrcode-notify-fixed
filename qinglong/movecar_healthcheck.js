/**
 * 青龙面板定时拨测脚本：检查挪车码 Workers 服务在线状态与公开注册关闭状态
 * 只使用 Node.js 内置模块，不触发通知车主、不消耗业务限流次数。
 *
 * 青龙环境变量：
 *   MOVECAR_WORKER_URL    必填，例如 https://movecar-worker.example.workers.dev
 *   MOVECAR_WEBHOOK       可选，异常通知地址
 *   MOVECAR_WEBHOOK_TYPE  可选，generic | serverchan | bot，默认 generic
 *   MOVECAR_TIMEOUT_MS    可选，单次请求超时，默认 10000
 *   MOVECAR_SLOW_MS       可选，慢响应告警阈值，默认 4000
 *   MOVECAR_CHECK_CAR     可选，设为 0 时跳过 /car/1 页面检查，默认开启
 *   MOVECAR_NOTIFY_OK     可选，设为 1 时每次成功也推送通知
 */

const BASE = (process.env.MOVECAR_WORKER_URL || '').replace(/\/+$/, '');
const TIMEOUT = Math.max(1000, parseInt(process.env.MOVECAR_TIMEOUT_MS || '10000', 10) || 10000);
const SLOW_MS = Math.max(500, parseInt(process.env.MOVECAR_SLOW_MS || '4000', 10) || 4000);
const WEBHOOK = process.env.MOVECAR_WEBHOOK || '';
const WEBHOOK_TYPE = process.env.MOVECAR_WEBHOOK_TYPE || 'generic';

async function request(name, path, options = {}) {
  const started = Date.now();
  const res = await fetch(BASE + path, {
    ...options,
    signal: AbortSignal.timeout(TIMEOUT),
    redirect: 'manual'
  });
  const ms = Date.now() - started;
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch (_) { }
  const slow = ms > SLOW_MS;
  console.log(`[${name}] HTTP ${res.status}，${ms} ms${slow ? '（响应偏慢）' : ''}`);
  return { status: res.status, text, json, ms, slow };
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

async function main() {
  if (!BASE || !/^https?:\/\//.test(BASE)) {
    throw new Error('缺少或非法环境变量 MOVECAR_WORKER_URL');
  }
  const problems = [];

  // 1. 管理端登录页：验证 Worker 与静态页面响应
  try {
    const r = await request('登录页', '/login');
    if (r.status !== 200 || !/登录/.test(r.text)) problems.push(`登录页异常：HTTP ${r.status} 或内容不含“登录”`);
    if (r.slow) problems.push(`登录页响应偏慢：${r.ms} ms`);
  } catch (e) {
    problems.push(`登录页请求失败：${e.message}`);
  }

  // 2. 注册接口：正常应返回 code 403（公开注册已关闭），同时验证 D1 可读
  try {
    const r = await request('注册开关', '/api/user/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}'
    });
    if (r.status !== 200 || !r.json || r.json.code !== 403) {
      problems.push(`公开注册状态异常：HTTP ${r.status}，code=${r.json ? r.json.code : 'N/A'}（预期 403）`);
    }
    if (r.slow) problems.push(`注册接口响应偏慢：${r.ms} ms`);
  } catch (e) {
    problems.push(`注册接口请求失败：${e.message}`);
  }

  // 3. 扫码页路由：验证动态路由与模板渲染链路（不触发通知）
  if (process.env.MOVECAR_CHECK_CAR !== '0') {
    try {
      const r = await request('扫码路由', '/car/1');
      if (r.status !== 200) problems.push(`扫码路由异常：HTTP ${r.status}`);
      if (r.slow) problems.push(`扫码路由响应偏慢：${r.ms} ms`);
    } catch (e) {
      problems.push(`扫码路由请求失败：${e.message}`);
    }
  }

  if (problems.length) {
    const text = problems.join('\n');
    console.error(`[异常] ${BASE}\n${text}`);
    await webhookNotify('挪车码服务拨测异常', `${BASE}\n${text}`);
    process.exitCode = 1;
  } else {
    const msg = `拨测正常：${BASE}（登录页、注册开关、扫码路由均通过）`;
    console.log(`[正常] ${msg}`);
    if (process.env.MOVECAR_NOTIFY_OK === '1') {
      await webhookNotify('挪车码服务拨测正常', msg);
    }
  }
}

main().catch(async (e) => {
  console.error(`[失败] ${e.stack || e.message}`);
  await webhookNotify('挪车码服务拨测失败', e.message || String(e));
  process.exitCode = 1;
});
