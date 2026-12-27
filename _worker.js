//Version:2.1.0-security
//Date:2026-12-27

const config = {
  "notifyMessage": "您好，有人需要您挪车，请及时处理。",
  "successMessage": "您好，我已收到你的挪车通知，我正在赶来的路上，请稍等片刻！",
  "rateLimitDelay": 300,
  "rateLimitMaxRequests": 5,        // 单辆车消息通知限流（每 300 秒）
  "callRateLimitMaxRequests": 5,    // 单辆车电话查询限流（每 300 秒）
  "ipRateLimitMaxRequests": 30,     // 单 IP 全局限流（每 300 秒）
  "rateLimitMessage": "我正在赶来的路上,请稍等片刻~~~",
  "canRegister": false,             // 默认关闭公开注册；首次初始化管理员需配置 BOOTSTRAP_TOKEN
  "passwordIterations": 100000
};

// ==========================================
// 0. 安全公共函数
// ==========================================
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; img-src 'self' data: https:; font-src 'self' data: https://cdnjs.cloudflare.com; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";
const SECURITY_HEADERS = {
  'Content-Security-Policy': CSP,
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'same-origin',
  'Permissions-Policy': 'geolocation=(), microphone=(), camera=()'
};
const HTML_HEADERS = { 'Content-Type': 'text/html;charset=UTF-8', ...SECURITY_HEADERS };
const JSON_HEADERS = { 'Content-Type': 'application/json;charset=UTF-8', ...SECURITY_HEADERS };

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[ch]));
}

function isValidId(value) {
  if (value === null || value === undefined) return false;
  return /^[1-9]\d{0,15}$/.test(String(value));
}

function toHex(bytes) {
  return Array.from(new Uint8Array(bytes)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function hashPassword(password) {
  if (typeof password !== 'string' || password.length < 6 || password.length > 128) {
    throw new Error('密码长度需为 6-128 位');
  }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iterations = config.passwordIterations;
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, key, 256);
  return `pbkdf2$${iterations}$${toHex(salt)}$${toHex(bits)}`;
}

async function verifyPassword(password, stored) {
  if (typeof stored !== 'string') return false;
  const parts = stored.split('$');
  if (parts.length === 4 && parts[0] === 'pbkdf2') {
    const iterations = parseInt(parts[1], 10);
    if (!Number.isInteger(iterations) || iterations < 10000 || iterations > 1000000) return false;
    const hex = parts[2];
    if (!/^([0-9a-f]{2})+$/.test(hex) || !/^[0-9a-f]{64}$/.test(parts[3])) return false;
    const salt = new Uint8Array(hex.match(/../g).map(h => parseInt(h, 16)));
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, key, 256);
    return constantTimeEqual(toHex(bits), parts[3]);
  }
  // 兼容旧版无盐 SHA-256 哈希；登录成功后自动迁移到 PBKDF2
  if (/^[0-9a-f]{64}$/.test(stored)) {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(password));
    return constantTimeEqual(toHex(digest), stored);
  }
  return false;
}

function isAllowedNotifyUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return false;
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal') || host === 'metadata.google.internal') return false;
    if (/^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host)) return false;
    if (/^172\.(1[6-9]|2\d|3[01])\./.test(host)) return false;
    if (/^169\.254\./.test(host) || /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host)) return false;
    if (host === '::1' || host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80:')) return false;
    return true;
  } catch (e) {
    return false;
  }
}

function sanitizeMessage(text) {
  return String(text ?? '').replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 200);
}

function getClientIp(request) {
  return request.headers.get('CF-Connecting-IP')
    || (request.headers.get('X-Forwarded-For') || '').split(',')[0].trim()
    || 'unknown';
}

class MoveCarFrontend {
    constructor(config) {
        this.config = config;
    }

    loginPage() {
        const htmlContent = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>用户登录</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
        .login-container { background: white; border-radius: 12px; box-shadow: 0 10px 40px rgba(0,0,0,0.15); padding: 40px; width: 100%; max-width: 400px; }
        .login-container h2 { text-align: center; margin-bottom: 30px; color: #333; font-size: 24px; }
        .form-group { margin-bottom: 20px; }
        .form-group label { display: block; margin-bottom: 8px; color: #555; font-weight: 500; }
        .form-group input { width: 100%; padding: 12px 15px; border: 1px solid #ddd; border-radius: 8px; font-size: 14px; transition: border-color 0.3s; }
        .form-group input:focus { outline: none; border-color: #667eea; }
        .login-btn { width: 100%; padding: 14px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; border: none; border-radius: 8px; font-size: 16px; font-weight: 600; cursor: pointer; transition: transform 0.2s; }
        .login-btn:hover { transform: translateY(-2px); }
        .login-btn:disabled { opacity: 0.7; cursor: not-allowed; transform: none; }
        .register-link { text-align: center; margin-top: 20px; color: #666; }
        .register-link a { color: #667eea; text-decoration: none; }
        .register-link a:hover { text-decoration: underline; }
        .toast { position: fixed; bottom: 30px; left: 50%; transform: translateX(-50%); background: rgba(0,0,0,0.8); color: white; padding: 14px 28px; border-radius: 50px; font-size: 15px; opacity: 0; transition: opacity 0.3s; z-index: 10000; }
        .toast.show { opacity: 1; }
        .loading { display: inline-block; width: 20px; height: 20px; border: 2px solid #fff; border-radius: 50%; border-top-color: transparent; animation: spin 0.8s linear infinite; }
        @keyframes spin { to { transform: rotate(360deg); } }
    </style>
</head>
<body>
    <div class="login-container">
        <h2>用户登录</h2>
        <form id="loginForm">
            <div class="form-group">
                <label>用户名</label>
                <input type="text" id="username" placeholder="请输入用户名" required>
            </div>
            <div class="form-group">
                <label>密码</label>
                <input type="password" id="password" placeholder="请输入密码" required>
            </div>
            <button type="button" class="login-btn" onclick="handleLogin()">
                <span id="btnText">登录</span>
                <span id="btnLoading" class="loading" style="display:none"></span>
            </button>
        </form>
        <div class="register-link">
            还没有账号？<a href="/register">立即注册</a>
        </div>
    </div>
    <div id="toast" class="toast"></div>
    <script>
        async function handleLogin() {
            const username = document.getElementById('username').value.trim();
            const password = document.getElementById('password').value.trim();
            
            if (!username || !password) {
                showToast('请输入用户名和密码');
                return;
            }
            
            const btnText = document.getElementById('btnText');
            const btnLoading = document.getElementById('btnLoading');
            btnText.style.display = 'none';
            btnLoading.style.display = 'inline-block';
            
            try {
                const response = await fetch('/api/user/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ user_name: username, user_pwd: password })
                });
                const data = await response.json();
                
                if (data.code === 200) {
                    // 会话凭证由服务端写入 HttpOnly/Secure/SameSite Cookie，前端不再保存 token
                    localStorage.setItem('loggedIn', '1');
                    localStorage.setItem('user', JSON.stringify(data.data.user));
                    showToast('登录成功');
                    setTimeout(() => {
                        window.location.href = '/admin/index';
                    }, 500);
                } else {
                    showToast(data.data || '登录失败');
                }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                btnText.style.display = 'inline';
                btnLoading.style.display = 'none';
            }
        }
        
        function showToast(message, duration = 3000) {
            const toast = document.getElementById('toast');
            toast.textContent = message;
            toast.classList.add('show');
            setTimeout(() => toast.classList.remove('show'), duration);
        }
        
        document.getElementById('loginForm').addEventListener('submit', (e) => {
            e.preventDefault();
            handleLogin();
        });
    </script>
</body>
</html>`;

        return new Response(htmlContent, {
            headers: HTML_HEADERS
        });
    }

    registerPage() {
        if (!this.config.canRegister) {
        return new Response("注册功能关闭", {
            headers: HTML_HEADERS
        });
        }
        const htmlContent = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>用户注册</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
        .register-container { background: white; border-radius: 12px; box-shadow: 0 10px 40px rgba(0,0,0,0.15); padding: 40px; width: 100%; max-width: 400px; }
        .register-container h2 { text-align: center; margin-bottom: 30px; color: #333; font-size: 24px; }
        .form-group { margin-bottom: 20px; }
        .form-group label { display: block; margin-bottom: 8px; color: #555; font-weight: 500; }
        .form-group input { width: 100%; padding: 12px 15px; border: 1px solid #ddd; border-radius: 8px; font-size: 14px; transition: border-color 0.3s; }
        .form-group input:focus { outline: none; border-color: #667eea; }
        .register-btn { width: 100%; padding: 14px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; border: none; border-radius: 8px; font-size: 16px; font-weight: 600; cursor: pointer; transition: transform 0.2s; }
        .register-btn:hover { transform: translateY(-2px); }
        .register-btn:disabled { opacity: 0.7; cursor: not-allowed; transform: none; }
        .login-link { text-align: center; margin-top: 20px; color: #666; }
        .login-link a { color: #667eea; text-decoration: none; }
        .login-link a:hover { text-decoration: underline; }
        .toast { position: fixed; bottom: 30px; left: 50%; transform: translateX(-50%); background: rgba(0,0,0,0.8); color: white; padding: 14px 28px; border-radius: 50px; font-size: 15px; opacity: 0; transition: opacity 0.3s; z-index: 10000; }
        .toast.show { opacity: 1; }
        .loading { display: inline-block; width: 20px; height: 20px; border: 2px solid #fff; border-radius: 50%; border-top-color: transparent; animation: spin 0.8s linear infinite; }
        @keyframes spin { to { transform: rotate(360deg); } }
    </style>
</head>
<body>
    <div class="register-container">
        <h2>用户注册</h2>
        <form id="registerForm">
            <div class="form-group">
                <label>用户名</label>
                <input type="text" id="username" placeholder="请输入用户名" required>
            </div>
            <div class="form-group">
                <label>密码</label>
                <input type="password" id="password" placeholder="请输入密码" required>
            </div>
            <div class="form-group">
                <label>确认密码</label>
                <input type="password" id="confirmPassword" placeholder="请再次输入密码" required>
            </div>
            <button type="button" class="register-btn" onclick="handleRegister()">
                <span id="btnText">注册</span>
                <span id="btnLoading" class="loading" style="display:none"></span>
            </button>
        </form>
        <div class="login-link">
            已有账号？<a href="/login">立即登录</a>
        </div>
    </div>
    <div id="toast" class="toast"></div>
    <script>
        async function handleRegister() {
            const username = document.getElementById('username').value.trim();
            const password = document.getElementById('password').value.trim();
            const confirmPassword = document.getElementById('confirmPassword').value.trim();
            
            if (!username || !password) {
                showToast('请输入用户名和密码');
                return;
            }
            
            if (password !== confirmPassword) {
                showToast('两次输入的密码不一致');
                return;
            }
            
            const btnText = document.getElementById('btnText');
            const btnLoading = document.getElementById('btnLoading');
            btnText.style.display = 'none';
            btnLoading.style.display = 'inline-block';
            
            try {
                const response = await fetch('/api/user/register', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ user_name: username, user_pwd: password })
                });
                const data = await response.json();
                
                if (data.code === 200) {
                    showToast('注册成功，即将跳转到登录页');
                    setTimeout(() => {
                        window.location.href = '/login';
                    }, 2000);
                } else {
                    showToast(data.data || '注册失败');
                }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                btnText.style.display = 'inline';
                btnLoading.style.display = 'none';
            }
        }
        
        function showToast(message, duration = 3000) {
            const toast = document.getElementById('toast');
            toast.textContent = message;
            toast.classList.add('show');
            setTimeout(() => toast.classList.remove('show'), duration);
        }
        
        document.getElementById('registerForm').addEventListener('submit', (e) => {
            e.preventDefault();
            handleRegister();
        });
    </script>
</body>
</html>`;

        return new Response(htmlContent, {
            headers: HTML_HEADERS
        });
    }

    adminIndexPage() {
        const htmlContent = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>车辆管理</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f7fa; }
        .navbar { background: #343a40; padding: 12px 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .navbar-container { max-width: 1400px; margin: 0 auto; display: flex; justify-content: space-between; align-items: center; }
        .navbar-brand { color: #fff; font-size: 18px; font-weight: 600; text-decoration: none; }
        .navbar-menu { display: flex; gap: 5px; }
        .nav-item { color: #fff; padding: 8px 16px; text-decoration: none; border-radius: 4px; transition: background 0.3s; font-size: 14px; }
        .nav-item:hover { background: rgba(255,255,255,0.1); }
        .nav-item.active { background: #007bff; }
        .nav-item.logout { color: #dc3545; }
        .nav-item.logout:hover { background: rgba(220,53,69,0.2); }
        .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="navbar-container">
            <a href="/admin/index" class="navbar-brand">挪车通知系统</a>
            <div class="navbar-menu">
                <a href="/admin/cars" class="nav-item" id="nav-car">车辆管理</a>
                <a href="/admin/users" class="nav-item" id="nav-user">用户管理</a>
                <a href="/admin/templates" class="nav-item" id="nav-template">模板管理</a>
                <a href="/admin/notify" class="nav-item" id="nav-notify">通知管理</a>
                <a href="javascript:void(0)" class="nav-item logout" onclick="loginOut()">注销登录</a>
            </div>
        </div>
    </nav>
    <div class="container">
        <h1>欢迎使用挪车通知系统</h1>
    </div>

</body>
</html>`;

        return new Response(htmlContent, {
            headers: HTML_HEADERS
        });
    }

    carManagerPage() {
        const htmlContent = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>车辆管理</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f7fa; }
        .navbar { background: #343a40; padding: 12px 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .navbar-container { max-width: 1400px; margin: 0 auto; display: flex; justify-content: space-between; align-items: center; }
        .navbar-brand { color: #fff; font-size: 18px; font-weight: 600; text-decoration: none; }
        .navbar-menu { display: flex; gap: 5px; }
        .nav-item { color: #fff; padding: 8px 16px; text-decoration: none; border-radius: 4px; transition: background 0.3s; font-size: 14px; }
        .nav-item:hover { background: rgba(255,255,255,0.1); }
        .nav-item.active { background: #007bff; }
        .nav-item.logout { color: #dc3545; }
        .nav-item.logout:hover { background: rgba(220,53,69,0.2); }
        .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
        .header h1 { color: #333; font-size: 24px; }
        .header .actions { display: flex; gap: 10px; }
        .btn { padding: 10px 20px; border: none; border-radius: 6px; cursor: pointer; font-size: 14px; font-weight: 500; transition: background 0.3s; }
        .add-btn { background: #007bff; color: white; }
        .add-btn:hover { background: #0056b3; }
        .back-btn { background: #6c757d; color: white; }
        .back-btn:hover { background: #5a6268; }
        .table-container { background: white; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); overflow: hidden; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #eee; }
        th { background: #f8f9fa; font-weight: 600; color: #495057; }
        tr:hover { background: #f8f9fa; }
        .edit-btn { background: #28a745; color: white; padding: 6px 12px; font-size: 12px; }
        .edit-btn:hover { background: #218838; }
        .notify-btn { background: #1c53ca; color: white; padding: 6px 12px; font-size: 12px; }
        .notify-btn:hover { background: #473bb8; }        
        .delete-btn { background: #dc3545; color: white; padding: 6px 12px; font-size: 12px; }
        .delete-btn:hover { background: #c82333; }
        .status-active { color: #28a745; font-weight: 600; }
        .status-disabled { color: #dc3545; font-weight: 600; }
        .modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.5); justify-content: center; align-items: center; z-index: 1000; }
        .modal-content { background: white; border-radius: 8px; padding: 24px; width: 90%; max-width: 500px; max-height: 90vh; overflow-y: auto; }
        .modal-content h2 { margin-bottom: 20px; font-size: 18px; }
        .form-group { margin-bottom: 15px; }
        .form-group label { display: block; margin-bottom: 5px; font-weight: 600; }
        .form-group textarea { height: 100px; font-family: monospace; }
        .form-group input, .form-group select,.form-group textarea { width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 4px; font-size: 14px; }
        .form-group input:focus, .form-group select:focus,.form-group textarea:focus { outline: none; border-color: #007bff; }
        .form-group .checkbox-group { display: flex; align-items: center; gap: 10px; }
        .form-group .checkbox-group input { width: auto; }
        .form-actions { display: flex; justify-content: flex-end; gap: 10px; margin-top: 20px; }
        .cancel-btn { background: #6c757d; color: #fff; }
        .cancel-btn:hover { background: #5a6268; }
        .toast { position: fixed; bottom: 20px; left: 50%; transform: translateX(-50%); background: rgba(0,0,0,0.8); color: white; padding: 12px 24px; border-radius: 50px; font-size: 16px; opacity: 0; transition: opacity 0.3s; z-index: 9999; }
        .toast.show { opacity: 1; }
        .no-wrap { white-space: nowrap; }
        .tip-box { margin-top: 8px; padding: 10px; background: #f8f9fa; border-radius: 4px; font-size: 12px; color: #666; border-left: 3px solid #007bff; display: none; }
        .tip-box.show { display: block; }
        .loading-overlay { position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(255,255,255,0.8); display: flex; justify-content: center; align-items: center; z-index: 9999; }
        .loading-spinner { width: 40px; height: 40px; border: 4px solid #f3f3f3; border-top: 4px solid #007bff; border-radius: 50%; animation: spin 1s linear infinite; }
        @keyframes spin { to { transform: rotate(360deg); } }
        .btn-loading { position: relative; pointer-events: none; opacity: 0.7; }
        .btn-loading::after { content: ''; position: absolute; right: 10px; top: 50%; transform: translateY(-50%); width: 16px; height: 16px; border: 2px solid #fff; border-top-color: transparent; border-radius: 50%; animation: spin 0.8s linear infinite; }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="navbar-container">
            <a href="/admin/index" class="navbar-brand">挪车通知系统</a>
            <div class="navbar-menu">
                <a href="/admin/cars" class="nav-item active" id="nav-car">车辆管理</a>
                <a href="/admin/users" class="nav-item" id="nav-user">用户管理</a>
                <a href="/admin/templates" class="nav-item" id="nav-template">模板管理</a>
                <a href="/admin/notify" class="nav-item" id="nav-notify">通知管理</a>
                <a href="javascript:void(0)" class="nav-item logout" onclick="loginOut()">注销登录</a>
            </div>
        </div>
    </nav>
    <div class="container">
        <div class="header">
            <h1>车辆管理</h1>
            <div class="actions">
                <button class="btn add-btn" onclick="getCarList()">刷新列表</button>
                <button class="btn add-btn" onclick="showAddModal()">添加车辆</button>
            </div>
        </div>
        <div class="table-container">
            <table>
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>车牌号</th>
                        <th>手机号</th>
                        <th>通知名称</th>
                        <th>消息通知</th>
                        <th>电话通知</th>
                        <th>模板名称</th>
                        <th>添加账号</th>
                        <th>状态</th>
                        <th>操作</th>
                    </tr>
                </thead>
                <tbody id="carTable">
                </tbody>
            </table>
        </div>
    </div>
    <div id="loadingOverlay" class="loading-overlay" style="display: none;">
        <div class="loading-spinner"></div>
    </div>
    <div id="modal" class="modal">
        <div class="modal-content">
            <h2 id="modalTitle">添加车辆</h2>
            <form id="carForm">
                <input type="hidden" id="formId">
                <div class="form-group">
                    <label>车牌号</label>
                    <input type="text" id="formNo" placeholder="请输入车牌号">
                </div>
                <div class="form-group">
                    <label>手机号</label>
                    <input type="text" id="formPhone" placeholder="请输入手机号">
                </div>
                <div class="form-group">
                    <label>通知类型</label>
                    <select id="formNotifyId">
                        <option value="">请选择通知类型</option>
                    </select>
                    <div id="notifyTip" class="tip-box"></div>
                </div>
                <div class="form-group">
                    <label>通知Token</label>
                    <textarea id="formNotifyToken" placeholder="请输入通知Token"></textarea>
                </div>
                <div class="form-group">
                    <div class="checkbox-group">
                        <input type="checkbox" id="formIsNotify" checked>
                        <label for="formIsNotify">启用消息通知</label>
                    </div>
                </div>
                <div class="form-group">
                    <div class="checkbox-group">
                        <input type="checkbox" id="formIsCall" checked>
                        <label for="formIsCall">启用电话通知</label>
                    </div>
                </div>
                <div class="form-group">
                    <label>模板</label>
                    <select id="formTemplateId">
                        <option value="">请选择模板</option>
                    </select>
                </div>
                <div class="form-group">
                    <div class="checkbox-group">
                        <input type="checkbox" id="formStatus" checked>
                        <label for="formStatus">启用车辆</label>
                    </div>
                </div>
                <div class="form-actions">
                    <button type="button" class="btn cancel-btn" onclick="closeModal()">取消</button>
                    <button type="button" class="btn add-btn" onclick="saveCar()">保存</button>
                </div>
            </form>
        </div>
    </div>
    <div id="toast" class="toast"></div>
    <script>
        let notifyDataList = [];
        let templateDataList = [];

        function showLoading() { document.getElementById('loadingOverlay').style.display = 'flex'; }
        function hideLoading() { document.getElementById('loadingOverlay').style.display = 'none'; }
        function setBtnLoading(btn, loading) { loading ? btn.classList.add('btn-loading') : btn.classList.remove('btn-loading'); }

        async function getNotifyList() {
            const token = localStorage.getItem('loggedIn');
            if (!token) { return; }
            const response = await fetch('/api/notifyList', { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } });
            const data = await response.json();
            if (data.code === 200) {
                notifyDataList = data.data;
                const notifySelect = document.getElementById('formNotifyId');
                notifySelect.innerHTML = '<option value="">请选择通知类型</option>';
                data.data.forEach(item => {
                    const option = document.createElement('option');
                    option.value = item.id;
                    option.textContent = item.name;
                    option.dataset.tip = item.tip || '';
                    notifySelect.appendChild(option);
                });
            } else {
                showToast(data.data || '获取通知列表失败');
            }
        }

        async function getTemplateList() {
            const token = localStorage.getItem('loggedIn');
            if (!token) { return; }
            const response = await fetch('/api/templateList', { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } });
            const data = await response.json();
            if (data.code === 200) {
                templateDataList = data.data;
                const templateSelect = document.getElementById('formTemplateId');
                templateSelect.innerHTML = '<option value="">请选择模板</option>';
                data.data.forEach(item => {
                    const option = document.createElement('option');
                    option.value = item.id;
                    option.textContent = item.name;
                    templateSelect.appendChild(option);
                });
            } else {
                showToast(data.data || '获取模板列表失败');
            }
        }

        function updateNotifyTip() {
            const notifySelect = document.getElementById('formNotifyId');
            const tipBox = document.getElementById('notifyTip');
            const selectedOption = notifySelect.options[notifySelect.selectedIndex];
            const tip = selectedOption ? selectedOption.dataset.tip : '';
            if (tip) {
                tipBox.textContent = tip;
                tipBox.classList.add('show');
            } else {
                tipBox.classList.remove('show');
            }
        }
        async function getCarList() {
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            showLoading();
            try {
                const response = await fetch('/api/car/list', { method:'POST', headers: { 'Authorization': 'Bearer ' + token } });
                const data = await response.json();
                if (data.code === 200) { renderTable(data.data); }
                else { showToast(data.data || '获取列表失败'); }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        function renderTable(data) {
            const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
            const tbody = document.getElementById('carTable');
            tbody.innerHTML = data.map(item => \`
                <tr>
                    <td><a target="_blank" href="/car/\${item.id}">\${item.id}</a></td>
                    <td>\${esc(item.no) || '-'}</td>
                    <td>\${esc(item.phone) || '-'}</td>
                    <td>\${esc(item.notify_name) || '-'}</td>
                    <td><span class="\${item.is_notify === 1 ? 'status-active' : 'status-disabled'}">\${item.is_notify === 1 ? '是' : '否'}</span></td>
                    <td><span class="\${item.is_call === 1 ? 'status-active' : 'status-disabled'}">\${item.is_call === 1 ? '是' : '否'}</span></td>
                    <td>\${esc(item.template_name) || '-'}</td>
                    <td>\${esc(item.user_name) || '-'}</td>
                    <td><span class="\${item.status === 1 ? 'status-active' : 'status-disabled'}">\${item.status === 1 ? '启用' : '禁用'}</span></td>
                    <td>
                        <button class="btn notify-btn" onclick="notifyMessage('\${item.id}')">通知</button>
                        <button class="btn edit-btn" onclick="showEditModal('\${item.id}')">编辑</button>
                        <button class="btn delete-btn" onclick="deleteCar('\${item.id}')">删除</button>
                    </td>
                </tr>
            \`).join('');
        }
        function showAddModal() {
            document.getElementById('modalTitle').textContent = '添加车辆';
            document.getElementById('formId').value = '';
            document.getElementById('formNo').value = '';
            document.getElementById('formPhone').value = '';
            document.getElementById('formNotifyId').value = '';
            document.getElementById('formNotifyToken').value = '';
            document.getElementById('notifyTip').classList.remove('show');
            document.getElementById('formIsNotify').checked = true;
            document.getElementById('formIsCall').checked = true;
            document.getElementById('formTemplateId').value = '';
            document.getElementById('formStatus').checked = true;
            document.getElementById('modal').style.display = 'flex';
        }
        
        async function notifyMessage(id){
            showLoading();
            try {
                const response = await fetch('/api/notify/message', { method:'POST', body: JSON.stringify({ id,message:"" }) });
                const data = await response.json();
                if (data.code === 200) {
                    showToast(data.data);
                } else {
                    showToast(data.message);
                }     
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        async function showEditModal(id) {
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            showLoading();
            try {
                const response = await fetch('/api/car/get', { method:'POST', body: JSON.stringify({ id }), headers: { 'Authorization': 'Bearer ' + token } });
                const data = await response.json();
                if (data.code === 200) {
                    const item = data.data;
                    if (item) {
                        document.getElementById('modalTitle').textContent = '编辑车辆';
                        document.getElementById('formId').value = item.id;
                        document.getElementById('formNo').value = item.no || '';
                        document.getElementById('formPhone').value = item.phone || '';
                        document.getElementById('formNotifyId').value = item.notify_id || '';
                        document.getElementById('formNotifyToken').value = item.notify_token || '';
                        document.getElementById('formIsNotify').checked = item.is_notify === 1;
                        document.getElementById('formIsCall').checked = item.is_call === 1;
                        document.getElementById('formTemplateId').value = item.template_id || '';
                        document.getElementById('formStatus').checked = item.status === 1;
                        setTimeout(updateNotifyTip, 10);
                        document.getElementById('modal').style.display = 'flex';
                    }
                } else {
                    showToast(data.data || '获取车辆信息失败');
                }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        function closeModal() { document.getElementById('modal').style.display = 'none'; }
        async function saveCar() {
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            const id = document.getElementById('formId').value;
            const no = document.getElementById('formNo').value.trim();
            if (!no) { showToast('请输入车牌号'); return; }
            
            const notifyId = document.getElementById('formNotifyId').value;
            const notifyItem = notifyDataList.find(n => n.id == notifyId);
            const notifyName = notifyItem ? notifyItem.name : '';
            
            const templateId = document.getElementById('formTemplateId').value;
            const templateItem = templateDataList.find(t => t.id == templateId);
            const templateName = templateItem ? templateItem.name : '';
            
            const data = {
                id,
                no,
                phone: document.getElementById('formPhone').value.trim(),
                notify_id: notifyId || 0,
                notify_name: notifyName,
                notify_token: document.getElementById('formNotifyToken').value.trim(),
                is_notify: document.getElementById('formIsNotify').checked ? 1 : 0,
                is_call: document.getElementById('formIsCall').checked ? 1 : 0,
                template_id: templateId || 0,
                template_name: templateName,
                status: document.getElementById('formStatus').checked ? 1 : 0,
            };
            
            showLoading();
            
            try {
                const url = id ? '/api/car/update' : '/api/car/add';
                const response = await fetch(url, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(data)
                });
                const result = await response.json();
                if (result.code === 200) {
                    showToast(id ? '更新成功' : '添加成功');
                    closeModal();
                    getCarList();
                } else {
                    showToast(result.data || '操作失败');
                }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        async function deleteCar(id) {
            if (!confirm('确定要删除该车辆吗？')) return;
            showLoading();
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            try {
                const response = await fetch('/api/car/delete', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id })
                });
                const data = await response.json();
                if (data.code === 200) { showToast('删除成功'); getCarList(); }
                else { showToast(data.data || '删除失败'); }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        async function loginOut() { try { await fetch('/api/user/logout', { method: 'POST' }); } catch (e) {} localStorage.removeItem('loggedIn'); localStorage.removeItem('user'); window.location.href = '/login'; }
        function showToast(message, duration = 3000) {
            const toast = document.getElementById('toast');
            toast.textContent = message;
            toast.classList.add('show');
            setTimeout(() => toast.classList.remove('show'), duration);
        }
        document.addEventListener('DOMContentLoaded', () => {
            if (!localStorage.getItem('loggedIn')) { window.location.href = '/login'; return; }
            getNotifyList();
            getTemplateList();
            getCarList();
            
            document.getElementById('formNotifyId').addEventListener('change', updateNotifyTip);
        });
        document.getElementById('modal').addEventListener('click', (e) => {
            //if (e.target === document.getElementById('modal')) closeModal();
        });
    </script>
</body>
</html>`;

        return new Response(htmlContent, {
            headers: HTML_HEADERS
        });
    }

    userManagerPage() {
        const htmlContent = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>用户管理</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f7fa; }
        .navbar { background: #343a40; padding: 12px 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .navbar-container { max-width: 1200px; margin: 0 auto; display: flex; justify-content: space-between; align-items: center; }
        .navbar-brand { color: #fff; font-size: 18px; font-weight: 600; text-decoration: none; }
        .navbar-menu { display: flex; gap: 5px; }
        .nav-item { color: #fff; padding: 8px 16px; text-decoration: none; border-radius: 4px; transition: background 0.3s; font-size: 14px; }
        .nav-item:hover { background: rgba(255,255,255,0.1); }
        .nav-item.active { background: #007bff; }
        .nav-item.logout { color: #dc3545; }
        .nav-item.logout:hover { background: rgba(220,53,69,0.2); }
        .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
        .header h1 { color: #333; font-size: 24px; }
        .header .actions { display: flex; gap: 10px; }
        .btn { padding: 10px 20px; border: none; border-radius: 6px; cursor: pointer; font-size: 14px; font-weight: 500; transition: background 0.3s; }
        .add-btn { background: #007bff; color: white; }
        .add-btn:hover { background: #0056b3; }
        .back-btn { background: #6c757d; color: white; }
        .back-btn:hover { background: #5a6268; }
        .table-container { background: white; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); overflow: hidden; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #eee; }
        th { background: #f8f9fa; font-weight: 600; color: #495057; }
        tr:hover { background: #f8f9fa; }
        .edit-btn { background: #28a745; color: white; padding: 6px 12px; font-size: 12px; }
        .edit-btn:hover { background: #218838; }
        .delete-btn { background: #dc3545; color: white; padding: 6px 12px; font-size: 12px; }
        .delete-btn:hover { background: #c82333; }
        .status-active { color: #28a745; font-weight: 600; }
        .status-disabled { color: #dc3545; font-weight: 600; }
        .role-admin { color: #dc3545; }
        .role-user { color: #28a745; }
        .modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.5); justify-content: center; align-items: center; z-index: 1000; }
        .modal-content { background: white; border-radius: 8px; padding: 24px; width: 90%; max-width: 450px; }
        .modal-content h2 { margin-bottom: 20px; font-size: 18px; }
        .form-group { margin-bottom: 15px; }
        .form-group label { display: block; margin-bottom: 5px; font-weight: 600; }
        .form-group input, .form-group select { width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 4px; font-size: 14px; }
        .form-group input:focus, .form-group select:focus { outline: none; border-color: #007bff; }
        .form-actions { display: flex; justify-content: flex-end; gap: 10px; margin-top: 20px; }
        .cancel-btn { background: #6c757d; color: #fff; }
        .cancel-btn:hover { background: #5a6268; }
        .toast { position: fixed; bottom: 20px; left: 50%; transform: translateX(-50%); background: rgba(0,0,0,0.8); color: white; padding: 12px 24px; border-radius: 50px; font-size: 16px; opacity: 0; transition: opacity 0.3s; z-index: 9999; }
        .toast.show { opacity: 1; }
        .loading-overlay { position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(255,255,255,0.8); display: flex; justify-content: center; align-items: center; z-index: 9999; }
        .loading-spinner { width: 40px; height: 40px; border: 4px solid #f3f3f3; border-top: 4px solid #007bff; border-radius: 50%; animation: spin 1s linear infinite; }
        @keyframes spin { to { transform: rotate(360deg); } }
        .btn-loading { position: relative; pointer-events: none; opacity: 0.7; }
        .btn-loading::after { content: ''; position: absolute; right: 10px; top: 50%; transform: translateY(-50%); width: 16px; height: 16px; border: 2px solid #fff; border-top-color: transparent; border-radius: 50%; animation: spin 0.8s linear infinite; }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="navbar-container">
            <a href="/admin/index" class="navbar-brand">挪车通知系统</a>
            <div class="navbar-menu">
                <a href="/admin/cars" class="nav-item" id="nav-car">车辆管理</a>
                <a href="/admin/users" class="nav-item active" id="nav-user">用户管理</a>
                <a href="/admin/templates" class="nav-item" id="nav-template">模板管理</a>
                <a href="/admin/notify" class="nav-item" id="nav-notify">通知管理</a>
                <a href="javascript:void(0)" class="nav-item logout" onclick="loginOut()">注销登录</a>
            </div>
        </div>
    </nav>
    <div class="container">
        <div class="header">
            <h1>用户管理</h1>
            <div class="actions">
                <button class="btn add-btn" onclick="getUserList()">刷新列表</button>
                <button class="btn add-btn" onclick="showAddModal()">添加用户</button>
            </div>
        </div>
        <div class="table-container">
            <table>
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>用户名</th>
                        <th>权限</th>
                        <th>状态</th>
                        <th>创建时间</th>
                        <th>操作</th>
                    </tr>
                </thead>
                <tbody id="userTable">
                </tbody>
            </table>
        </div>
    </div>
    <div id="loadingOverlay" class="loading-overlay" style="display: none;">
        <div class="loading-spinner"></div>
    </div>
    <div id="modal" class="modal">
        <div class="modal-content">
            <h2 id="modalTitle">添加用户</h2>
            <form id="userForm">
                <input type="hidden" id="formId">
                <div class="form-group">
                    <label>用户名</label>
                    <input type="text" id="formUsername" placeholder="请输入用户名">
                </div>
                <div class="form-group">
                    <label>密码</label>
                    <input type="password" id="formPassword" placeholder="请输入密码（编辑时可不填）">
                </div>
                <div class="form-group">
                    <label>权限</label>
                    <select id="formRole">
                        <option value="1">管理员</option>
                        <option value="2">普通用户</option>
                    </select>
                </div>
                <div class="form-group">
                    <label>状态</label>
                    <select id="formStatus">
                        <option value="1">启用</option>
                        <option value="0">禁用</option>
                    </select>
                </div>
                <div class="form-actions">
                    <button type="button" class="btn cancel-btn" onclick="closeModal()">取消</button>
                    <button type="button" class="btn add-btn" onclick="saveUser()">保存</button>
                </div>
            </form>
        </div>
    </div>
    <div id="toast" class="toast"></div>
    <script>
        function showLoading() { document.getElementById('loadingOverlay').style.display = 'flex'; }
        function hideLoading() { document.getElementById('loadingOverlay').style.display = 'none'; }
        function setBtnLoading(btn, loading) { loading ? btn.classList.add('btn-loading') : btn.classList.remove('btn-loading'); }

        async function getUserList() {
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            showLoading();
            try {
                const response = await fetch('/api/user/list', { method:'POST',headers: { 'Authorization': 'Bearer ' + token } });
                const data = await response.json();
                if (data.code === 200) { renderTable(data.data); }
                else { showToast(data.data || '获取列表失败'); }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        function renderTable(data) {
            const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
            const tbody = document.getElementById('userTable');
            tbody.innerHTML = data.map(item => \`
                <tr>
                    <td>\${item.id}</td>
                    <td>\${esc(item.user_name)}</td>
                    <td><span class="\${item.user_role === 1 ? 'role-admin' : 'role-user'}">\${item.user_role === 1 ? '管理员' : '普通用户'}</span></td>
                    <td><span class="\${item.status === 1 ? 'status-active' : 'status-disabled'}">\${item.status === 1 ? '启用' : '禁用'}</span></td>
                    <td>\${item.add_time ? new Date(item.add_time).toLocaleString() : '-'}</td>
                    <td>
                        <button class="btn edit-btn" onclick="showEditModal('\${item.id}')">编辑</button>
                        <button class="btn delete-btn" onclick="deleteUser('\${item.id}')">删除</button>
                    </td>
                </tr>
            \`).join('');
        }
        function showAddModal() {
            document.getElementById('modalTitle').textContent = '添加用户';
            document.getElementById('formId').value = '';
            document.getElementById('formUsername').value = '';
            document.getElementById('formPassword').value = '';
            document.getElementById('formRole').value = '2';
            document.getElementById('formStatus').value = '1';
            document.getElementById('modal').style.display = 'flex';
        }
        async function showEditModal(id) {
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            showLoading();
            try {
                const response = await fetch('/api/user/get', {method:'POST', body: JSON.stringify({ id }), headers: { 'Authorization': 'Bearer ' + token } });
                const data = await response.json();
                if (data.code === 200) {
                    const item = data.data;
                    if (item) {
                        document.getElementById('modalTitle').textContent = '编辑用户';
                        document.getElementById('formId').value = item.id;
                        document.getElementById('formUsername').value = item.user_name;
                        document.getElementById('formPassword').value = '';
                        document.getElementById('formRole').value = item.user_role.toString();
                        document.getElementById('formStatus').value = item.status.toString();
                        document.getElementById('modal').style.display = 'flex';
                    }
                } else {
                    showToast(data.data || '获取用户信息失败');
                }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        function closeModal() { document.getElementById('modal').style.display = 'none'; }
        async function saveUser() {
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            const id = document.getElementById('formId').value;
            const username = document.getElementById('formUsername').value;
            const password = document.getElementById('formPassword').value;
            if (!username) { showToast('请输入用户名'); return; }
            if (!id && !password) { showToast('请输入密码'); return; }
            const data = { id, user_name: username };
            if (password) data.user_pwd = password;
            if (document.getElementById('formRole').value) data.user_role = parseInt(document.getElementById('formRole').value);
            if (document.getElementById('formStatus').value) data.status = parseInt(document.getElementById('formStatus').value);
            
            showLoading();
            
            try {
                const url = id ? '/api/user/update' : '/api/user/add';
                const response = await fetch(url, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(data)
                });
                const result = await response.json();
                if (result.code === 200) {
                    showToast(id ? '更新成功' : '添加成功');
                    closeModal();
                    getUserList();
                } else {
                    showToast(result.data || '操作失败');
                }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        async function deleteUser(id) {
            if (!confirm('确定要删除该用户吗？')) return;
            showLoading();
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            try {
                const response = await fetch('/api/user/delete', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id })
                });
                const data = await response.json();
                if (data.code === 200) { showToast('删除成功'); getUserList(); }
                else { showToast(data.data || '删除失败'); }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        async function loginOut() { try { await fetch('/api/user/logout', { method: 'POST' }); } catch (e) {} localStorage.removeItem('loggedIn'); localStorage.removeItem('user'); window.location.href = '/login'; }
        function showToast(message, duration = 3000) {
            const toast = document.getElementById('toast');
            toast.textContent = message;
            toast.classList.add('show');
            setTimeout(() => toast.classList.remove('show'), duration);
        }
        document.addEventListener('DOMContentLoaded', () => {
            if (!localStorage.getItem('loggedIn')) { window.location.href = '/login'; return; }
            getUserList();
        });
        document.getElementById('modal').addEventListener('click', (e) => {
            //if (e.target === document.getElementById('modal')) closeModal();
        });
    </script>
</body>
</html>`;

        return new Response(htmlContent, {
            headers: HTML_HEADERS
        });
    }

    templateManagerPage() {
        const htmlContent = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>模板管理</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f7fa; }
        .navbar { background: #343a40; padding: 12px 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .navbar-container { max-width: 1200px; margin: 0 auto; display: flex; justify-content: space-between; align-items: center; }
        .navbar-brand { color: #fff; font-size: 18px; font-weight: 600; text-decoration: none; }
        .navbar-menu { display: flex; gap: 5px; }
        .nav-item { color: #fff; padding: 8px 16px; text-decoration: none; border-radius: 4px; transition: background 0.3s; font-size: 14px; }
        .nav-item:hover { background: rgba(255,255,255,0.1); }
        .nav-item.active { background: #007bff; }
        .nav-item.logout { color: #dc3545; }
        .nav-item.logout:hover { background: rgba(220,53,69,0.2); }
        .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
        .header h1 { color: #333; font-size: 24px; }
        .header .actions { display: flex; gap: 10px; }
        .btn { padding: 10px 20px; border: none; border-radius: 6px; cursor: pointer; font-size: 14px; font-weight: 500; transition: background 0.3s; }
        .add-btn { background: #007bff; color: white; }
        .add-btn:hover { background: #0056b3; }
        .back-btn { background: #6c757d; color: white; }
        .back-btn:hover { background: #5a6268; }
        .table-container { background: white; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); overflow: hidden; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #eee; }
        th { background: #f8f9fa; font-weight: 600; color: #495057; }
        tr:hover { background: #f8f9fa; }
        .edit-btn { background: #28a745; color: white; padding: 6px 12px; font-size: 12px; }
        .edit-btn:hover { background: #218838; }
        .delete-btn { background: #dc3545; color: white; padding: 6px 12px; font-size: 12px; }
        .delete-btn:hover { background: #c82333; }
        .status-active { color: #28a745; font-weight: 600; }
        .status-disabled { color: #dc3545; font-weight: 600; }
        .modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.5); justify-content: center; align-items: center; z-index: 1000; }
        .modal-content { background: white; border-radius: 8px; padding: 24px; width: 90%; max-width: 600px; max-height: 90vh; overflow-y: auto; }
        .modal-content h2 { margin-bottom: 20px; font-size: 18px; }
        .form-group { margin-bottom: 15px; }
        .form-group label { display: block; margin-bottom: 5px; font-weight: 600; }
        .form-group input, .form-group textarea, .form-group select { width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 4px; font-size: 14px; }
        .form-group textarea { height: 300px; font-family: monospace; }
        .form-group input:focus, .form-group textarea:focus, .form-group select:focus { outline: none; border-color: #007bff; }
        .form-actions { display: flex; justify-content: flex-end; gap: 10px; margin-top: 20px; }
        .cancel-btn { background: #6c757d; color: #fff; }
        .cancel-btn:hover { background: #5a6268; }
        .toast { position: fixed; bottom: 20px; left: 50%; transform: translateX(-50%); background: rgba(0,0,0,0.8); color: white; padding: 12px 24px; border-radius: 50px; font-size: 16px; opacity: 0; transition: opacity 0.3s; z-index: 9999; }
        .toast.show { opacity: 1; }
        .template-preview { margin-top: 15px; padding: 15px; background: #f8f9fa; border-radius: 4px; font-size: 12px; color: #666; }
        .template-preview h4 { margin-bottom: 10px; color: #333; }
        .template-preview pre { white-space: pre-wrap; word-break: break-all; max-height: 200px; overflow-y: auto; }
        .loading-overlay { position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(255,255,255,0.8); display: flex; justify-content: center; align-items: center; z-index: 9999; }
        .loading-spinner { width: 40px; height: 40px; border: 4px solid #f3f3f3; border-top: 4px solid #007bff; border-radius: 50%; animation: spin 1s linear infinite; }
        @keyframes spin { to { transform: rotate(360deg); } }
        .btn-loading { position: relative; pointer-events: none; opacity: 0.7; }
        .btn-loading::after { content: ''; position: absolute; right: 10px; top: 50%; transform: translateY(-50%); width: 16px; height: 16px; border: 2px solid #fff; border-top-color: transparent; border-radius: 50%; animation: spin 0.8s linear infinite; }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="navbar-container">
            <a href="/admin/index" class="navbar-brand">挪车通知系统</a>
            <div class="navbar-menu">
                <a href="/admin/cars" class="nav-item" id="nav-car">车辆管理</a>
                <a href="/admin/users" class="nav-item" id="nav-user">用户管理</a>
                <a href="/admin/templates" class="nav-item active" id="nav-template">模板管理</a>
                <a href="/admin/notify" class="nav-item" id="nav-notify">通知管理</a>
                <a href="javascript:void(0)" class="nav-item logout" onclick="loginOut()">注销登录</a>
            </div>
        </div>
    </nav>
    <div class="container">
        <div class="header">
            <h1>模板管理</h1>
            <div class="actions">
                <button class="btn add-btn" onclick="getTemplateList()">刷新列表</button>
                <button class="btn add-btn" onclick="showAddModal()">添加模板</button>
            </div>
        </div>
        <div class="table-container">
            <table>
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>模板名称</th>
                        <th>创建时间</th>
                        <th>状态</th>
                        <th>操作</th>
                    </tr>
                </thead>
                <tbody id="templateTable">
                </tbody>
            </table>
        </div>
    </div>
    <div id="loadingOverlay" class="loading-overlay" style="display: none;">
        <div class="loading-spinner"></div>
    </div>
    <div id="modal" class="modal">
        <div class="modal-content">
            <h2 id="modalTitle">添加模板</h2>
            <form id="templateForm">
                <input type="hidden" id="formId">
                <div class="form-group">
                    <label>模板名称</label>
                    <input type="text" id="formName" placeholder="请输入模板名称">
                </div>
                <div class="form-group">
                    <label>模板内容 (HTML)</label>
                    <textarea id="formValue" placeholder="请输入HTML模板内容"></textarea>
                </div>
                <div class="form-group">
                    <label>状态</label>
                    <select id="formStatus">
                        <option value="true">启用</option>
                        <option value="false">禁用</option>
                    </select>
                </div>
                <div class="form-actions">
                    <button type="button" class="btn cancel-btn" onclick="closeModal()">取消</button>
                    <button type="button" class="btn add-btn" onclick="saveTemplate()">保存</button>
                </div>
            </form>
        </div>
    </div>
    <div id="toast" class="toast"></div>
    <script>
        function showLoading() { document.getElementById('loadingOverlay').style.display = 'flex'; }
        function hideLoading() { document.getElementById('loadingOverlay').style.display = 'none'; }
        function setBtnLoading(btn, loading) { loading ? btn.classList.add('btn-loading') : btn.classList.remove('btn-loading'); }

        async function getTemplateList() {
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            showLoading();
            try {
                const response = await fetch('/api/template/list', { method:'POST', headers: { 'Authorization': 'Bearer ' + token } });
                const data = await response.json();
                if (data.code === 200) { renderTable(data.data); }
                else { showToast(data.data || '获取列表失败'); }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        function renderTable(data) {
            const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
            const tbody = document.getElementById('templateTable');
            tbody.innerHTML = data.map(item => \`
                <tr>
                    <td>\${item.id}</td>
                    <td>\${esc(item.name)}</td>
                    <td>\${item.add_time ? new Date(item.add_time).toLocaleString() : '-'}</td>
                    <td><span class="\${item.status ? 'status-active' : 'status-disabled'}">\${item.status ? '启用' : '禁用'}</span></td>
                    <td>
                        <button class="btn edit-btn" onclick="showEditModal('\${item.id}')">编辑</button>
                        <button class="btn delete-btn" onclick="deleteTemplate('\${item.id}')">删除</button>
                    </td>
                </tr>
            \`).join('');
        }
        function showAddModal() {
            document.getElementById('modalTitle').textContent = '添加模板';
            document.getElementById('formId').value = '';
            document.getElementById('formName').value = '';
            document.getElementById('formValue').value = '';
            document.getElementById('formStatus').value = 'true';
            document.getElementById('modal').style.display = 'flex';
        }
        async function showEditModal(id) {
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            showLoading();
            try {
                const response = await fetch('/api/template/get', { method:'POST', body: JSON.stringify({ id }), headers: { 'Authorization': 'Bearer ' + token } });
                const data = await response.json();
                if (data.code === 200) {
                    const item = data.data;
                    if (item) {
                        document.getElementById('modalTitle').textContent = '编辑模板';
                        document.getElementById('formId').value = item.id;
                        document.getElementById('formName').value = item.name;
                        document.getElementById('formValue').value = item.value;
                        document.getElementById('formStatus').value = item.status ? 'true' : 'false';
                        document.getElementById('modal').style.display = 'flex';
                    }
                } else {
                    showToast(data.data || '获取模板信息失败');
                }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        function closeModal() { document.getElementById('modal').style.display = 'none'; }
        async function saveTemplate() {
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            const id = document.getElementById('formId').value;
            const name = document.getElementById('formName').value.trim();
            const value = document.getElementById('formValue').value.trim();
            if (!name) { showToast('请输入模板名称'); return; }
            if (!value) { showToast('请输入模板内容'); return; }
            const data = { 
                id, 
                name, 
                value,
                status: document.getElementById('formStatus').value === 'true'
            };
            
            showLoading();
            
            try {
                const url = id ? '/api/template/update' : '/api/template/add';
                const response = await fetch(url, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(data)
                });
                const result = await response.json();
                if (result.code === 200) {
                    showToast(id ? '更新成功' : '添加成功');
                    closeModal();
                    getTemplateList();
                } else {
                    showToast(result.data || '操作失败');
                }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        async function deleteTemplate(id) {
            if (!confirm('确定要删除该模板吗？删除后关联的车辆将使用默认样式。')) return;
            showLoading();
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            try {
                const response = await fetch('/api/template/delete', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id })
                });
                const data = await response.json();
                if (data.code === 200) { showToast('删除成功'); getTemplateList(); }
                else { showToast(data.data || '删除失败'); }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        async function loginOut() { try { await fetch('/api/user/logout', { method: 'POST' }); } catch (e) {} localStorage.removeItem('loggedIn'); localStorage.removeItem('user'); window.location.href = '/login'; }
        function showToast(message, duration = 3000) {
            const toast = document.getElementById('toast');
            toast.textContent = message;
            toast.classList.add('show');
            setTimeout(() => toast.classList.remove('show'), duration);
        }
        document.addEventListener('DOMContentLoaded', () => {
            if (!localStorage.getItem('loggedIn')) { window.location.href = '/login'; return; }
            getTemplateList();
        });
        document.getElementById('modal').addEventListener('click', (e) => {
            //if (e.target === document.getElementById('modal')) closeModal();
        });
    </script>
</body>
</html>`;

        return new Response(htmlContent, {
            headers: HTML_HEADERS
        });
    }

    notifyManagerPage() {
        const htmlContent = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>通知管理</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f7fa; }
        .navbar { background: #343a40; padding: 12px 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .navbar-container { max-width: 1400px; margin: 0 auto; display: flex; justify-content: space-between; align-items: center; }
        .navbar-brand { color: #fff; font-size: 18px; font-weight: 600; text-decoration: none; }
        .navbar-menu { display: flex; gap: 5px; }
        .nav-item { color: #fff; padding: 8px 16px; text-decoration: none; border-radius: 4px; transition: background 0.3s; font-size: 14px; }
        .nav-item:hover { background: rgba(255,255,255,0.1); }
        .nav-item.active { background: #007bff; }
        .nav-item.logout { color: #dc3545; }
        .nav-item.logout:hover { background: rgba(220,53,69,0.2); }
        .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
        .header h1 { color: #333; font-size: 24px; }
        .header .actions { display: flex; gap: 10px; }
        .btn { padding: 10px 20px; border: none; border-radius: 6px; cursor: pointer; font-size: 14px; font-weight: 500; transition: background 0.3s; }
        .add-btn { background: #007bff; color: white; }
        .add-btn:hover { background: #0056b3; }
        .back-btn { background: #6c757d; color: white; }
        .back-btn:hover { background: #5a6268; }
        .table-container { background: white; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); overflow: hidden; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #eee; }
        th { background: #f8f9fa; font-weight: 600; color: #495057; }
        tr:hover { background: #f8f9fa; }
        .edit-btn { background: #28a745; color: white; padding: 6px 12px; font-size: 12px; }
        .edit-btn:hover { background: #218838; }
        .delete-btn { background: #dc3545; color: white; padding: 6px 12px; font-size: 12px; }
        .delete-btn:hover { background: #c82333; }
        .status-active { color: #28a745; font-weight: 600; }
        .status-disabled { color: #dc3545; font-weight: 600; }
        .modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.5); justify-content: center; align-items: center; z-index: 1000; overflow-y: auto; }
        .modal-content { background: white; border-radius: 8px; padding: 24px; width: 90%; max-width: 700px; margin: 20px auto; }
        .modal-content h2 { margin-bottom: 20px; font-size: 18px; }
        .form-group { margin-bottom: 15px; }
        .form-group label { display: block; margin-bottom: 5px; font-weight: 600; }
        .form-group input, .form-group textarea, .form-group select { width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 4px; font-size: 14px; }
        .form-group textarea { height: 120px; resize: vertical; font-family: monospace; }
        .form-group input:focus, .form-group textarea:focus, .form-group select:focus { outline: none; border-color: #007bff; }
        .form-actions { display: flex; justify-content: flex-end; gap: 10px; margin-top: 20px; }
        .cancel-btn { background: #6c757d; color: #fff; }
        .cancel-btn:hover { background: #5a6268; }
        .toast { position: fixed; bottom: 20px; left: 50%; transform: translateX(-50%); background: rgba(0,0,0,0.8); color: white; padding: 12px 24px; border-radius: 50px; font-size: 16px; opacity: 0; transition: opacity 0.3s; z-index: 9999; }
        .toast.show { opacity: 1; }
        .loading-overlay { position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(255,255,255,0.8); display: flex; justify-content: center; align-items: center; z-index: 9999; }
        .loading-spinner { width: 40px; height: 40px; border: 4px solid #f3f3f3; border-top: 4px solid #007bff; border-radius: 50%; animation: spin 1s linear infinite; }
        @keyframes spin { to { transform: rotate(360deg); } }
        .btn-loading { position: relative; pointer-events: none; opacity: 0.7; }
        .btn-loading::after { content: ''; position: absolute; right: 10px; top: 50%; transform: translateY(-50%); width: 16px; height: 16px; border: 2px solid #fff; border-top-color: transparent; border-radius: 50%; animation: spin 0.8s linear infinite; }
        .method-badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; }
        .method-GET { background: #d4edda; color: #155724; }
        .method-POST { background: #fff3cd; color: #856404; }
        .method-PUT { background: #cce5ff; color: #004085; }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="navbar-container">
            <a href="/admin/index" class="navbar-brand">挪车通知系统</a>
            <div class="navbar-menu">
                <a href="/admin/cars" class="nav-item" id="nav-car">车辆管理</a>
                <a href="/admin/users" class="nav-item" id="nav-user">用户管理</a>
                <a href="/admin/templates" class="nav-item" id="nav-template">模板管理</a>
                <a href="/admin/notify" class="nav-item active" id="nav-notify">通知管理</a>
                <a href="javascript:void(0)" class="nav-item logout" onclick="loginOut()">注销登录</a>
            </div>
        </div>
    </nav>
    <div class="container">
        <div class="header">
            <h1>通知管理</h1>
            <div class="actions">
                <button class="btn add-btn" onclick="getNotifyList()">刷新列表</button>
                <button class="btn add-btn" onclick="showAddModal()">添加通知类型</button>
            </div>
        </div>
        <div class="table-container">
            <table>
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>名称</th>
                        <th>提示</th>
                        <th>请求方法</th>
                        <th>请求地址</th>
                        <th>创建时间</th>
                        <th>状态</th>
                        <th>操作</th>
                    </tr>
                </thead>
                <tbody id="notifyTable">
                </tbody>
            </table>
        </div>
    </div>
    <div id="loadingOverlay" class="loading-overlay" style="display: none;">
        <div class="loading-spinner"></div>
    </div>
    <div id="modal" class="modal">
        <div class="modal-content">
            <h2 id="modalTitle">添加通知类型</h2>
            <form id="notifyForm">
                <input type="hidden" id="formId">
                <div class="form-group">
                    <label>名称</label>
                    <input type="text" id="formName" placeholder="请输入通知类型名称">
                </div>
                <div class="form-group">
                    <label>提示</label>
                    <textarea id="formTip" placeholder="请输入提示信息（将在选择通知类型时显示）"></textarea>
                </div>
                <div class="form-group">
                    <label>请求方法</label>
                    <select id="formMethod">
                        <option value="GET">GET</option>
                        <option value="POST">POST</option>
                        <option value="PUT">PUT</option>
                    </select>
                </div>
                <div class="form-group">
                    <label>请求地址</label>
                    <input type="text" id="formUrl" placeholder="请输入请求URL地址">
                </div>
                <div class="form-group">
                    <label>提交数据</label>
                    <textarea id="formBody" placeholder="请输入提交的数据（JSON格式，支持 {{变量名}} 占位符）"></textarea>
                </div>
                <div class="form-group">
                    <label>请求头</label>
                    <textarea id="formHeader" placeholder="请输入请求头（JSON格式）"></textarea>
                </div>
                <div class="form-group">
                    <label>成功标识</label>
                    <input type="text" id="formSuccess" placeholder="请输入成功响应标识（响应中包含此内容即为成功）">
                </div>
                <div class="form-group">
                    <label>状态</label>
                    <select id="formStatus">
                        <option value="true">启用</option>
                        <option value="false">禁用</option>
                    </select>
                </div>
                <div class="form-actions">
                    <button type="button" class="btn cancel-btn" onclick="closeModal()">取消</button>
                    <button type="button" class="btn add-btn" onclick="saveNotify()">保存</button>
                </div>
            </form>
        </div>
    </div>
    <div id="toast" class="toast"></div>
    <script>
        function showLoading() { document.getElementById('loadingOverlay').style.display = 'flex'; }
        function hideLoading() { document.getElementById('loadingOverlay').style.display = 'none'; }
        function setBtnLoading(btn, loading) { loading ? btn.classList.add('btn-loading') : btn.classList.remove('btn-loading'); }

        async function getNotifyList() {
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            showLoading();
            try {
                const response = await fetch('/api/notify/list', { method:'POST', headers: { 'Authorization': 'Bearer ' + token } });
                const data = await response.json();
                if (data.code === 200) { renderTable(data.data); }
                else { showToast(data.data || '获取列表失败'); }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        function truncateText(text, maxLength = 20) {
            if (!text) return '-';
            return text.length > maxLength ? text.substring(0, maxLength) + '...' : text;
        }

        function renderTable(data) {
            const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
            const tbody = document.getElementById('notifyTable');
            tbody.innerHTML = data.map(item => \`
                <tr>
                    <td>\${item.id}</td>
                    <td>\${esc(item.name)}</td>
                    <td>\${esc(truncateText(item.tip))}</td>
                    <td><span class="method-badge method-\${esc(item.method || 'GET')}">\${esc(item.method || 'GET')}</span></td>
                    <td>\${esc(truncateText(item.url))}</td>
                    <td>\${item.add_time ? new Date(item.add_time).toLocaleString() : '-'}</td>
                    <td><span class="\${item.status ? 'status-active' : 'status-disabled'}">\${item.status ? '启用' : '禁用'}</span></td>
                    <td>
                        <button class="btn edit-btn" onclick="showEditModal('\${item.id}')">编辑</button>
                        <button class="btn delete-btn" onclick="deleteNotify('\${item.id}')">删除</button>
                    </td>
                </tr>
            \`).join('');
        }
        function showAddModal() {
            document.getElementById('modalTitle').textContent = '添加通知类型';
            document.getElementById('formId').value = '';
            document.getElementById('formName').value = '';
            document.getElementById('formTip').value = '';
            document.getElementById('formMethod').value = 'GET';
            document.getElementById('formUrl').value = '';
            document.getElementById('formBody').value = '';
            document.getElementById('formHeader').value = '';
            document.getElementById('formSuccess').value = '';
            document.getElementById('formStatus').value = 'true';
            document.getElementById('modal').style.display = 'flex';
        }
        async function showEditModal(id) {
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            showLoading();
            try {
                const response = await fetch('/api/notify/get', { method:'POST', body: JSON.stringify({ id }), headers: { 'Authorization': 'Bearer ' + token } });
                const data = await response.json();
                if (data.code === 200) {
                    const item = data.data;
                    if (item) {
                        document.getElementById('modalTitle').textContent = '编辑通知类型';
                        document.getElementById('formId').value = item.id;
                        document.getElementById('formName').value = item.name;
                        document.getElementById('formTip').value = item.tip || '';
                        document.getElementById('formMethod').value = item.method || 'GET';
                        document.getElementById('formUrl').value = item.url || '';
                        document.getElementById('formBody').value = item.body || '';
                        document.getElementById('formHeader').value = item.header || '';
                        document.getElementById('formSuccess').value = item.success || '';
                        document.getElementById('formStatus').value = item.status ? 'true' : 'false';
                        document.getElementById('modal').style.display = 'flex';
                    }
                } else {
                    showToast(data.data || '获取通知类型信息失败');
                }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        function closeModal() { document.getElementById('modal').style.display = 'none'; }
        async function saveNotify() {
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            const id = document.getElementById('formId').value;
            const name = document.getElementById('formName').value.trim();
            if (!name) { showToast('请输入通知类型名称'); return; }
            const data = { 
                id, 
                name, 
                tip: document.getElementById('formTip').value.trim(),
                method: document.getElementById('formMethod').value,
                url: document.getElementById('formUrl').value.trim(),
                body: document.getElementById('formBody').value.trim(),
                header: document.getElementById('formHeader').value.trim(),
                success: document.getElementById('formSuccess').value.trim(),
                status: document.getElementById('formStatus').value === 'true'
            };
            
            showLoading();
            
            try {
                const url = id ? '/api/notify/update' : '/api/notify/add';
                const response = await fetch(url, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(data)
                });
                const result = await response.json();
                if (result.code === 200) {
                    showToast(id ? '更新成功' : '添加成功');
                    closeModal();
                    getNotifyList();
                } else {
                    showToast(result.data || '操作失败');
                }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        async function deleteNotify(id) {
            if (!confirm('确定要删除该通知类型吗？删除后关联的车辆通知ID将被清空。')) return;
            showLoading();
            const token = localStorage.getItem('loggedIn');
            if (!token) { window.location.href = '/login'; return; }
            try {
                const response = await fetch('/api/notify/delete', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id })
                });
                const data = await response.json();
                if (data.code === 200) { showToast('删除成功'); getNotifyList(); }
                else { showToast(data.data || '删除失败'); }
            } catch (error) {
                showToast('网络错误，请重试');
            } finally {
                hideLoading();
            }
        }
        async function loginOut() { try { await fetch('/api/user/logout', { method: 'POST' }); } catch (e) {} localStorage.removeItem('loggedIn'); localStorage.removeItem('user'); window.location.href = '/login'; }
        function showToast(message, duration = 3000) {
            const toast = document.getElementById('toast');
            toast.textContent = message;
            toast.classList.add('show');
            setTimeout(() => toast.classList.remove('show'), duration);
        }
        document.addEventListener('DOMContentLoaded', () => {
            if (!localStorage.getItem('loggedIn')) { window.location.href = '/login'; return; }
            getNotifyList();
        });
        document.getElementById('modal').addEventListener('click', (e) => {
            //if (e.target === document.getElementById('modal')) closeModal();
        });
    </script>
</body>
</html>`;

        return new Response(htmlContent, {
            headers: HTML_HEADERS
        });
    }
}

class MoveCarBackend {

  constructor(env, config) {
    this.env = env;
    this.DB = env.DB;
    this.config = config;
  }

  sessionCookie(token) {
    return `token=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=86400`;
  }

  clearSessionCookie() {
    return 'token=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0';
  }

  async hashPassword(password) {
    return hashPassword(password);
  }

  async generateToken(userId) {
    const random = crypto.getRandomValues(new Uint8Array(32));
    const token = toHex(random);
    const expiresAt = Date.now() + 86400000;

    await this.DB.prepare('DELETE FROM tokens WHERE user_id = ?').bind(userId).run();
    await this.DB.prepare('INSERT INTO tokens (token, user_id, expires_at) VALUES (?, ?, ?)')
      .bind(token, userId, expiresAt).run();

    return token;
  }

  async deleteToken(token) {
    if (!token) return;
    await this.DB.prepare('DELETE FROM tokens WHERE token = ?').bind(token).run();
  }

  async validateToken(token) {
    if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;

    const tokenResult = await this.DB.prepare('SELECT * FROM tokens WHERE token = ?').bind(token).first();
    if (!tokenResult || tokenResult.expires_at < Date.now()) {
      if (tokenResult) {
        await this.DB.prepare('DELETE FROM tokens WHERE token = ?').bind(token).run();
      }
      return null;
    }

    const user = await this.DB.prepare('SELECT * FROM users WHERE id = ? AND status = 1')
      .bind(tokenResult.user_id).first();

    return user || null;
  }

  getResponse(body, status = 200, extraHeaders = {}) {
    return new Response(body, {
      status,
      headers: { ...JSON_HEADERS, ...extraHeaders }
    });
  }

  async validateTokenFromRequest(request) {
    const authHeader = request.headers.get("Authorization");
    if (authHeader && authHeader.startsWith("Bearer ")) {
      const token = authHeader.slice(7).trim();
      if (token) return await this.validateToken(token);
    }
    const cookieToken = this.getTokenFromCookie(request, "token");
    if (cookieToken) return await this.validateToken(cookieToken);
    return null;
  }

  getTokenFromCookie(request, name) {
    const cookieHeader = request.headers.get("Cookie");
    if (!cookieHeader) return null;
    for (const cookie of cookieHeader.split(";")) {
      const idx = cookie.indexOf('=');
      if (idx < 0) continue;
      if (cookie.slice(0, idx).trim() === name) {
        const value = cookie.slice(idx + 1).trim();
        try { return decodeURIComponent(value); } catch (e) { return null; }
      }
    }
    return null;
  }

  // 基于 D1 的原子计数限流，避免 KV 读-改-写竞态且无需额外绑定 KV
  async checkRateLimit(key, maxRequests, windowSeconds = this.config.rateLimitDelay) {
    const cutoff = Date.now() - windowSeconds * 1000;
    await this.DB.prepare('DELETE FROM rate_limits WHERE created_at < ?').bind(cutoff).run();
    await this.DB.prepare(
      'INSERT INTO rate_limits (key, count, created_at) VALUES (?, 1, ?) ON CONFLICT(key) DO UPDATE SET count = count + 1'
    ).bind(key, Date.now()).run();
    const row = await this.DB.prepare('SELECT count FROM rate_limits WHERE key = ?').bind(key).first();
    return (row?.count || 0) <= maxRequests;
  }

  validateUserName(value) {
    return typeof value === 'string' && /^[\w\u4e00-\u9fa5.-]{2,32}$/.test(value.trim());
  }

  validatePlate(value) {
    return typeof value === 'string' && /^[\u4e00-\u9fa5A-Za-z0-9·\-]{2,16}$/.test(value.trim());
  }

  validatePhone(value) {
    if (value === null || value === undefined || value === '') return true;
    return typeof value === 'string' && /^\+?[0-9\-\s]{5,20}$/.test(value.trim());
  }

  async getNotifyList() {
    const notifyTypeList = await this.DB.prepare('SELECT * FROM notify WHERE status = 1').all();
    const notifyTypeMap = (notifyTypeList.results || []).map(item => ({
      id: item.id,
      name: item.name,
      tip: item.tip
    }));

    return this.getResponse(JSON.stringify({
      code: 200,
      data: notifyTypeMap,
      message: "success"
    }), 200);
  }

  async getTemplateList() {
    const templateList = await this.DB.prepare('SELECT * FROM templates WHERE status = 1').all();
    const templateMap = (templateList.results || []).map(item => ({
      id: item.id,
      name: item.name
    }));

    return this.getResponse(JSON.stringify({
      code: 200,
      data: templateMap,
      message: "success"
    }), 200);
  }

  async rateLimit(id) {
    const key = `ratelimit:${id.toLowerCase()}`;
    const currentCount = await this.getKV(key) || 0;
    const notifyCount = parseInt(currentCount);
    if (notifyCount >= this.config.rateLimitMaxRequests) {
      return false;
    }
    await this.putKV(key, notifyCount + 1, { expirationTtl: this.config.rateLimitDelay });
    return true;
  }

  async notifyMessage(json, request) {
    const { id, message } = json || {};
    if (!isValidId(id)) {
      return this.getResponse(JSON.stringify({ code: 400, data: "参数错误", message: "fail" }), 200);
    }

    const ipAllowed = await this.checkRateLimit(`ip:${getClientIp(request)}`, this.config.ipRateLimitMaxRequests);
    if (!ipAllowed) {
      return this.getResponse(JSON.stringify({ code: 429, data: "请求过于频繁，请稍后再试", message: "fail" }), 200);
    }

    const car = await this.DB.prepare('SELECT * FROM cars WHERE id = ? AND status = 1').bind(id).first();
    if (!car) {
      return this.getResponse(JSON.stringify({ code: 500, data: "车辆信息错误！", message: "fail" }), 200);
    }
    if (!car.is_notify) {
      return this.getResponse(JSON.stringify({ code: 500, data: "车主未开启该功能,请使用其他方式联系车主!", message: "fail" }), 200);
    }
    const carAllowed = await this.checkRateLimit(`msg:${id}`, this.config.rateLimitMaxRequests);
    if (!carAllowed) {
      return this.getResponse(JSON.stringify({ code: 200, data: this.config.rateLimitMessage, message: "success" }), 200);
    }

    const { no, notify_id, notify_token } = car;
    const notify = await this.DB.prepare('SELECT * FROM notify WHERE id = ? AND status = 1').bind(notify_id).first();
    if (!notify) {
      return this.getResponse(JSON.stringify({ code: 500, data: "通知类型错误！", message: "fail" }), 200);
    }

    const { url, method, header, body, success } = notify;
    const allowedMethods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
    if (!url || !allowedMethods.includes(String(method).toUpperCase()) || !isAllowedNotifyUrl(url)) {
      return this.getResponse(JSON.stringify({ code: 500, data: "通知模板错误！", message: "fail" }), 200);
    }

    let newHeader = {};
    if (header) {
      try {
        const parsed = JSON.parse(header);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) newHeader = parsed;
      } catch (e) {
        newHeader = {};
      }
    }
    let extra = {};
    if (notify_token) {
      try {
        const parsed = JSON.parse(notify_token);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) extra = parsed;
      } catch (e) {
        extra = {};
      }
    }

    const cleanMessage = sanitizeMessage(message);
    const newObj = {
      ...extra,
      no,
      message: `【${no}】${cleanMessage || this.config.notifyMessage}`,
      title: "挪车通知"
    };
    const safeKeys = Object.keys(newObj).map(k => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    const keysPattern = new RegExp(`\\{\\{(${safeKeys.join('|')})\\}\\}`, 'g');
    const replacer = (match, key) => (newObj[key] !== undefined && newObj[key] !== null) ? String(newObj[key]) : match;

    let newUrl = String(url).replace(keysPattern, replacer);
    let newBody = String(body || '').replace(keysPattern, replacer);
    Object.keys(newHeader).forEach(key => {
      if (typeof newHeader[key] === 'string') newHeader[key] = newHeader[key].replace(keysPattern, replacer);
    });

    if (!isAllowedNotifyUrl(newUrl)) {
      return this.getResponse(JSON.stringify({ code: 500, data: "通知模板错误！", message: "fail" }), 200);
    }

    try {
      const init = { method: String(method).toUpperCase(), headers: newHeader };
      if (init.method !== 'GET' && init.method !== 'HEAD' && newBody) init.body = newBody;
      const resp = await fetch(newUrl, init);
      const data = await resp.text() || "";
      if (!resp.ok || (success && data.indexOf(success) < 0)) {
        console.error('notifyMessage upstream failure:', resp.status);
        return this.getResponse(JSON.stringify({ code: 500, data: "", message: "发送失败，请稍后重试" }), 200);
      }
      return this.getResponse(JSON.stringify({ code: 200, data: this.config.successMessage, message: "success" }), 200);
    } catch (e) {
      console.error('notifyMessage error:', e?.message);
      return this.getResponse(JSON.stringify({ code: 500, data: null, message: "发送失败，请稍后重试" }), 200);
    }
  }

  async notifyCall(json, request) {
    const { id } = json || {};
    if (!isValidId(id)) {
      return this.getResponse(JSON.stringify({ code: 400, data: "参数错误", message: "fail" }), 200);
    }
    const ipAllowed = await this.checkRateLimit(`ip:${getClientIp(request)}`, this.config.ipRateLimitMaxRequests);
    const carAllowed = await this.checkRateLimit(`call:${id}`, this.config.callRateLimitMaxRequests);
    if (!ipAllowed || !carAllowed) {
      return this.getResponse(JSON.stringify({ code: 429, data: "请求过于频繁，请稍后再试", message: "fail" }), 200);
    }
    const car = await this.DB.prepare('SELECT * FROM cars WHERE id = ? AND status = 1').bind(id).first();
    if (!car) {
      return this.getResponse(JSON.stringify({ code: 500, data: "车辆信息错误！", message: "fail" }), 200);
    }
    if (!car.is_call) {
      return this.getResponse(JSON.stringify({ code: 500, data: "车主未开启该功能,请使用其他方式联系车主!", message: "fail" }), 200);
    }
    return this.getResponse(JSON.stringify({ code: 200, data: car.phone, message: "success" }), 200);
  }

  //Car相关操作
  async carList(user) {
    let result;
    if (user.user_role === 1) {
      result = await this.DB.prepare('SELECT * FROM cars ORDER BY id DESC').all();
    } else {
      result = await this.DB.prepare('SELECT * FROM cars WHERE user_id = ? ORDER BY id DESC').bind(user.id).all();
    }
    const cars = result.results || [];

    return this.getResponse(JSON.stringify({
      code: 200,
      data: cars,
      message: "success"
    }), 200);
  }

  async carAdd(json, user) {
    const { no, phone, notify_token, notify_id, notify_name, is_notify, is_call, template_id, template_name, status } = json;
    if (!this.validatePlate(no)) {
      return this.getResponse(JSON.stringify({ code: 500, data: "车牌号格式不正确", message: "fail" }), 200);
    }
    if (!this.validatePhone(phone)) {
      return this.getResponse(JSON.stringify({ code: 500, data: "手机号格式不正确", message: "fail" }), 200);
    }
    const cleanNo = String(no).trim();
    const cleanPhone = phone ? String(phone).trim() : null;

    const existing = await this.DB.prepare('SELECT id FROM cars WHERE no = ? AND notify_id = ? AND user_id = ?').bind(cleanNo, notify_id, user.id).first();
    if (existing) {
      return this.getResponse(JSON.stringify({ code: 400, data: "车辆已存在", message: "fail" }), 200);
    }

    await this.DB.prepare(
      'INSERT INTO cars (user_id, user_name, no, phone, notify_token, notify_id,notify_name, is_notify, is_call, template_id, template_name, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).bind(user.id, user.user_name, cleanNo, cleanPhone, notify_token, notify_id, notify_name, is_notify, is_call, template_id, template_name, status).run();

    return this.getResponse(JSON.stringify({ code: 200, data: "添加成功", message: "success" }), 200);
  }

  async carDelete(json, user) {
    const { id } = json;
    if (!id) {
      return this.getResponse(JSON.stringify({
        code: 500,
        data: "ID不能为空",
        message: "fail"
      }), 200);
    }

    if (user.user_role === 1) {
      await this.DB.prepare('DELETE FROM cars WHERE id = ?').bind(id).run();
    }
    else {
      await this.DB.prepare('DELETE FROM cars WHERE id = ? AND user_id = ?').bind(id, user.id).run();
    }

    return this.getResponse(JSON.stringify({
      code: 200,
      data: "删除成功",
      message: "success"
    }), 200);
  }

  async carUpdate(json, user) {
    const { id, no, phone, notify_token, notify_id, notify_name, is_notify, is_call, template_id, template_name, status } = json;
    if (!id) {
      return this.getResponse(JSON.stringify({
        code: 500,
        data: "ID不能为空",
        message: "fail"
      }), 200);
    }

    const car = await this.DB.prepare('SELECT * FROM cars WHERE id = ?').bind(id).first();
    if (!car) {
      return this.getResponse(JSON.stringify({
        code: 404,
        data: "车辆不存在",
        message: "fail"
      }), 200);
    }

    if (car.user_id !== user.id && user.user_role !== 1) {
      return this.getResponse(JSON.stringify({
        code: 403,
        data: "无权修改该车辆",
        message: "fail"
      }), 200);
    }
    if (!this.validatePlate(no) || !this.validatePhone(phone)) {
      return this.getResponse(JSON.stringify({ code: 400, data: "车牌号或手机号格式不正确", message: "fail" }), 200);
    }

    const result = await this.DB.prepare(
      'UPDATE cars SET no = ?, phone = ?, notify_token = ?, notify_id = ?, notify_name = ?, is_notify = ?, is_call = ?, template_id = ?, template_name = ?, status = ? WHERE id = ?'
    ).bind(String(no).trim(), phone ? String(phone).trim() : null, notify_token, notify_id, notify_name, is_notify, is_call, template_id, template_name, status, id).run();

    if (result.meta.changes > 0) {
      return this.getResponse(JSON.stringify({ code: 200, data: "更新成功", message: "success" }), 200);
    }
    else {
      return this.getResponse(JSON.stringify({ code: 400, data: "车辆不存在", message: "fail" }), 200);
    }
  }

  async carGet(json, user) {
    const { id } = json;
    if (!id) {
      return this.getResponse(JSON.stringify({
        code: 500,
        data: "ID不能为空",
        message: "fail"
      }), 200);
    }

    const car = await this.DB.prepare('SELECT * FROM cars WHERE id = ?').bind(id).first();
    if (!car) {
      return this.getResponse(JSON.stringify({
        code: 404,
        data: "车辆不存在",
        message: "fail"
      }), 200);
    }

    if (car.user_id !== user.id && user.user_role !== 1) {
      return this.getResponse(JSON.stringify({
        code: 403,
        data: "无权查看该车辆",
        message: "fail"
      }), 200);
    }

    return this.getResponse(JSON.stringify({ code: 200, data: car, message: "success" }), 200);
  }

  async carDetailPage(id) {
    const car = await this.DB.prepare('SELECT * FROM cars WHERE id = ? AND status = 1').bind(id).first();
    if (!car) {
      return "<html><body><h1>车辆不存在或已禁用</h1></body></html>";  // 统一返回HTML
    }

    const { no, phone, notify_id, template_id, is_notify, is_call } = car;

    const template = await this.DB.prepare('SELECT * FROM templates WHERE id = ? AND status = 1').bind(template_id).first();
    if (!template) {
      return "<html><body><h1>模板不存在或已禁用</h1></body></html>";  // 统一返回HTML
    }

    const placeholders = {
      no: escapeHtml(no),
      phone: escapeHtml(phone),
      is_notify: (is_notify === 1).toString(),
      is_call: (is_call === 1).toString()
    };
    // 统一 HTML 转义并替换所有占位符，防止车牌/手机号注入脚本
    return String(template.value).replace(/\{\{(no|phone|is_notify|is_call)\}\}/g, (_, key) => placeholders[key]);
  }

  //User相关操作
  // 首次初始化管理员：仅当数据库无用户且 X-Bootstrap-Token 与 env.BOOTSTRAP_TOKEN 一致时允许
  async userRegister(json, request) {
    const { user_name, user_pwd } = json || {};
    const countResult = await this.DB.prepare('SELECT COUNT(*) as count FROM users').first();
    if (countResult && countResult.count > 0) {
      return this.getResponse(JSON.stringify({ code: 403, data: "公开注册已关闭，请联系管理员开通账号", message: "fail" }), 200);
    }
    const bootstrapToken = this.env.BOOTSTRAP_TOKEN;
    const providedToken = request?.headers?.get('X-Bootstrap-Token') || '';
    if (!bootstrapToken || !constantTimeEqual(providedToken, bootstrapToken)) {
      return this.getResponse(JSON.stringify({ code: 403, data: "请先配置 BOOTSTRAP_TOKEN 初始化管理员", message: "fail" }), 200);
    }
    if (!this.validateUserName(user_name)) {
      return this.getResponse(JSON.stringify({ code: 400, data: "用户名需为 2-32 位中英文、数字、下划线、点或短横线", message: "fail" }), 200);
    }
    let hashedPwd;
    try {
      hashedPwd = await hashPassword(user_pwd);
    } catch (e) {
      return this.getResponse(JSON.stringify({ code: 400, data: e.message, message: "fail" }), 200);
    }
    await this.DB.prepare(
      'INSERT INTO users (user_name, user_pwd, user_role, add_time, status) VALUES (?, ?, 1, ?, 1)'
    ).bind(user_name.trim(), hashedPwd, new Date().toISOString()).run();

    return this.getResponse(JSON.stringify({ code: 200, data: "管理员初始化成功", message: "success" }), 200);
  }

  // 管理员创建用户，密码统一 PBKDF2 加盐哈希
  async userAdd(json) {
    const { user_name, user_pwd, user_role = 2, status = 1 } = json || {};
    if (!this.validateUserName(user_name)) {
      return this.getResponse(JSON.stringify({ code: 400, data: "用户名格式不正确", message: "fail" }), 200);
    }
    let hashedPwd;
    try {
      hashedPwd = await hashPassword(user_pwd);
    } catch (e) {
      return this.getResponse(JSON.stringify({ code: 400, data: e.message, message: "fail" }), 200);
    }
    const role = Number(user_role) === 1 ? 1 : 2;
    const existing = await this.DB.prepare('SELECT id FROM users WHERE user_name = ?').bind(user_name.trim()).first();
    if (existing) {
      return this.getResponse(JSON.stringify({ code: 400, data: "用户名已存在", message: "fail" }), 200);
    }
    await this.DB.prepare(
      'INSERT INTO users (user_name, user_pwd, user_role, add_time, status) VALUES (?, ?, ?, ?, ?)'
    ).bind(user_name.trim(), hashedPwd, role, new Date().toISOString(), status ? 1 : 0).run();

    return this.getResponse(JSON.stringify({ code: 200, data: "添加成功", message: "success" }), 200);
  }

  async userLogin(json, request) {
    const { user_name, user_pwd } = json || {};
    if (!user_name || !user_pwd) {
      return this.getResponse(JSON.stringify({ code: 400, data: "用户名和密码不能为空", message: "fail" }), 200);
    }
    const ipAllowed = await this.checkRateLimit(`login:${getClientIp(request)}`, 10);
    if (!ipAllowed) {
      return this.getResponse(JSON.stringify({ code: 429, data: "登录尝试过多，请稍后再试", message: "fail" }), 200);
    }

    const user = await this.DB.prepare('SELECT * FROM users WHERE user_name = ?').bind(user_name).first();
    if (!user) {
      return this.getResponse(JSON.stringify({ code: 401, data: "用户名或密码错误", message: "fail" }), 200);
    }
    if (user.status !== 1) {
      return this.getResponse(JSON.stringify({ code: 401, data: "账号已被禁用", message: "fail" }), 200);
    }
    if (!(await verifyPassword(user_pwd, user.user_pwd))) {
      return this.getResponse(JSON.stringify({ code: 401, data: "用户名或密码错误", message: "fail" }), 200);
    }
    // 旧版 SHA-256 密码透明迁移到 PBKDF2
    if (!String(user.user_pwd).startsWith('pbkdf2$')) {
      const upgraded = await hashPassword(user_pwd);
      await this.DB.prepare('UPDATE users SET user_pwd = ? WHERE id = ?').bind(upgraded, user.id).run();
    }

    const token = await this.generateToken(user.id);
    return this.getResponse(JSON.stringify({
      code: 200,
      data: { user: { id: user.id, user_name: user.user_name, user_role: user.user_role } },
      message: "success"
    }), 200, { 'Set-Cookie': this.sessionCookie(token) });
  }

  async userLogout(request) {
    const token = this.getTokenFromCookie(request, 'token')
      || (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '').trim();
    await this.deleteToken(token);
    return this.getResponse(JSON.stringify({ code: 200, data: "已退出登录", message: "success" }), 200,
      { 'Set-Cookie': this.clearSessionCookie() });
  }

  async userList() {
    const result = await this.DB.prepare('SELECT id, user_name, user_role, add_time, status FROM users').all();
    return this.getResponse(JSON.stringify({ code: 200, data: result.results || [], message: "success" }), 200);
  }

  async userDelete(json, currentUser) {
    const { id } = json || {};
    if (!isValidId(id)) {
      return this.getResponse(JSON.stringify({ code: 400, data: "用户ID不能为空", message: "fail" }), 200);
    }
    if (Number(id) === Number(currentUser.id)) {
      return this.getResponse(JSON.stringify({ code: 400, data: "不能删除当前登录账号", message: "fail" }), 200);
    }
    const result = await this.DB.prepare('DELETE FROM users WHERE id = ?').bind(id).run();
    if (result.meta.changes > 0) {
      await this.DB.prepare('DELETE FROM tokens WHERE user_id = ?').bind(id).run();
      return this.getResponse(JSON.stringify({ code: 200, data: "删除成功", message: "success" }), 200);
    }
    return this.getResponse(JSON.stringify({ code: 400, data: "用户不存在", message: "fail" }), 200);
  }

  async userUpdate(json, currentUser) {
    const { id } = json || {};
    if (!isValidId(id)) {
      return this.getResponse(JSON.stringify({ code: 400, data: "用户ID不能为空", message: "fail" }), 200);
    }
    // 严格白名单，杜绝通过 JSON 键名拼接 SQL 注入
    const ALLOWED = ['user_name', 'user_pwd', 'user_role', 'status'];
    const fields = [];
    const values = [];
    for (const key of ALLOWED) {
      const value = json[key];
      if (value === undefined) continue;
      if (key === 'user_name') {
        if (!this.validateUserName(value)) {
          return this.getResponse(JSON.stringify({ code: 400, data: "用户名格式不正确", message: "fail" }), 200);
        }
        fields.push('user_name = ?');
        values.push(value.trim());
      } else if (key === 'user_pwd') {
        try {
          fields.push('user_pwd = ?');
          values.push(await hashPassword(value));
        } catch (e) {
          return this.getResponse(JSON.stringify({ code: 400, data: e.message, message: "fail" }), 200);
        }
      } else if (key === 'user_role') {
        const role = Number(value);
        if (role !== 1 && role !== 2) {
          return this.getResponse(JSON.stringify({ code: 400, data: "角色值不正确", message: "fail" }), 200);
        }
        fields.push('user_role = ?');
        values.push(role);
      } else if (key === 'status') {
        const st = Number(value);
        if (st !== 0 && st !== 1) {
          return this.getResponse(JSON.stringify({ code: 400, data: "状态值不正确", message: "fail" }), 200);
        }
        fields.push('status = ?');
        values.push(st);
      }
    }
    if (fields.length === 0) {
      return this.getResponse(JSON.stringify({ code: 400, data: "没有需要更新的字段", message: "fail" }), 200);
    }
    // 防止管理员误操作把自身降级或禁用导致系统无法管理
    if (Number(id) === Number(currentUser.id) &&
        ((json.user_role !== undefined && Number(json.user_role) !== 1) ||
         (json.status !== undefined && Number(json.status) !== 1))) {
      return this.getResponse(JSON.stringify({ code: 400, data: "不能降级或禁用当前登录管理员", message: "fail" }), 200);
    }

    const result = await this.DB.prepare(`UPDATE users SET ${fields.join(', ')} WHERE id = ?`)
      .bind(...values, id).run();
    if (result.meta.changes > 0) {
      if (json.status !== undefined && Number(json.status) === 0) {
        await this.DB.prepare('DELETE FROM tokens WHERE user_id = ?').bind(id).run();
      }
      return this.getResponse(JSON.stringify({ code: 200, data: "更新成功", message: "success" }), 200);
    }
    return this.getResponse(JSON.stringify({ code: 400, data: "用户不存在", message: "fail" }), 200);
  }

  async userGet(json) {
    const { id } = json || {};
    if (!isValidId(id)) {
      return this.getResponse(JSON.stringify({ code: 500, data: "ID不能为空", message: "fail" }), 200);
    }
    const user = await this.DB.prepare('SELECT id, user_name, user_role, add_time, status FROM users WHERE id = ?').bind(id).first();
    if (!user) {
      return this.getResponse(JSON.stringify({ code: 404, data: "用户不存在", message: "fail" }), 200);
    }
    return this.getResponse(JSON.stringify({ code: 200, data: user, message: "success" }), 200);
  }

  //Template相关操作
  async templateList(user) {
    const result = await this.DB.prepare('SELECT * FROM templates WHERE status = 1 ORDER BY id').all();
    const templates = result.results || [];
    templates.forEach(tpl => {
      tpl.status = tpl.status === 1;
    });
    return this.getResponse(JSON.stringify({ code: 200, data: templates, message: "success" }), 200);
  }

  async templateAdd(json, user) {
    const { name, value } = json;
    if (!name || !value) {
      return this.getResponse(JSON.stringify({ code: 400, data: "模板名称和内容不能为空", message: "fail" }), 200);
    }

    const existing = await this.DB.prepare('SELECT id FROM templates WHERE name = ?').bind(name).first();
    if (existing) {
      return this.getResponse(JSON.stringify({ code: 400, data: "模板名称已存在", message: "fail" }), 200);
    }

    await this.DB.prepare(
      'INSERT INTO templates (name, value, add_time, status) VALUES (?, ?, ?, ?)'
    ).bind(name, value, new Date().toISOString(), 1).run();

    return this.getResponse(JSON.stringify({ code: 200, data: "添加成功", message: "success" }), 200);
  }

  async templateUpdate(json, user) {
    const { id, name, value, status } = json;
    if (!id) {
      return this.getResponse(JSON.stringify({ code: 400, data: "模板ID不能为空", message: "fail" }), 200);
    }

    if (name) {
      const existing = await this.DB.prepare('SELECT id FROM templates WHERE name = ? AND id != ?')
        .bind(name, id).first();
      if (existing) {
        return this.getResponse(JSON.stringify({ code: 400, data: "模板名称已存在", message: "fail" }), 200);
      }
    }

    let updateFields = [];
    let params = [];

    if (name) {
      updateFields.push('name = ?');
      params.push(name);
    }
    if (value) {
      updateFields.push('value = ?');
      params.push(value);
    }
    if (status !== undefined) {
      updateFields.push('status = ?');
      params.push(status ? 1 : 0);
    }

    if (updateFields.length === 0) {
      return this.getResponse(JSON.stringify({ code: 400, data: "没有需要更新的字段", message: "fail" }), 200);
    }

    params.push(id);

    const result = await this.DB.prepare(`UPDATE templates SET ${updateFields.join(', ')} WHERE id = ?`)
      .bind(...params).run();

    if (result.meta.changes > 0) {
      return this.getResponse(JSON.stringify({ code: 200, data: "更新成功", message: "success" }), 200);
    }

    return this.getResponse(JSON.stringify({ code: 400, data: "模板不存在", message: "fail" }), 200);
  }

  async templateDelete(json, user) {
    const { id } = json;
    if (!id) {
      return this.getResponse(JSON.stringify({ code: 400, data: "模板ID不能为空", message: "fail" }), 200);
    }

    const template = await this.DB.prepare('SELECT id FROM templates WHERE id = ?').bind(id).first();
    if (!template) {
      return this.getResponse(JSON.stringify({ code: 404, data: "模板不存在", message: "fail" }), 200);
    }

    await this.DB.prepare('UPDATE cars SET template_id = 0, template_name = NULL WHERE template_id = ?').bind(id).run();
    await this.DB.prepare('DELETE FROM templates WHERE id = ?').bind(id).run();

    return this.getResponse(JSON.stringify({ code: 200, data: "删除成功", message: "success" }), 200);
  }

  async templateGet(json) {
    const { id } = json;
    if (!id) {
      return this.getResponse(JSON.stringify({ code: 400, data: "模板ID不能为空", message: "fail" }), 200);
    }

    const template = await this.DB.prepare('SELECT * FROM templates WHERE id = ? AND status = 1').bind(id).first();
    if (!template) {
      return this.getResponse(JSON.stringify({ code: 404, data: "模板不存在或已禁用", message: "fail" }), 200);
    }

    return this.getResponse(JSON.stringify({ code: 200, data: template, message: "success" }), 200);
  }

  //Notify相关操作
  async notifyList(user) {
    const result = await this.DB.prepare('SELECT * FROM notify ORDER BY id DESC').all();
    const notifies = result.results || [];
    notifies.forEach(n => {
      n.status = n.status === 1;
    });
    return this.getResponse(JSON.stringify({ code: 200, data: notifies, message: "success" }), 200);
  }

  async notifyAdd(json, user) {
    const { name, tip, method, url, body, header, success } = json;
    if (!name || typeof name !== 'string' || name.length > 64) {
      return this.getResponse(JSON.stringify({ code: 400, data: "通知类型名称不能为空且不超过 64 字", message: "fail" }), 200);
    }
    if (url && !isAllowedNotifyUrl(url)) {
      return this.getResponse(JSON.stringify({ code: 400, data: "通知地址无效或不允许访问内网地址", message: "fail" }), 200);
    }
    if (method && !['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(String(method).toUpperCase())) {
      return this.getResponse(JSON.stringify({ code: 400, data: "请求方法不允许", message: "fail" }), 200);
    }
    if (header) {
      try { JSON.parse(header); } catch (e) {
        return this.getResponse(JSON.stringify({ code: 400, data: "Header 必须为合法 JSON 对象", message: "fail" }), 200);
      }
    }

    const existing = await this.DB.prepare('SELECT id FROM notify WHERE name = ?').bind(name).first();
    if (existing) {
      return this.getResponse(JSON.stringify({ code: 400, data: "通知类型名称已存在", message: "fail" }), 200);
    }

    await this.DB.prepare(
      'INSERT INTO notify (name, tip, method, url, body, header, success, add_time, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).bind(name, tip || null, method || 'GET', url || null, body || null, header || null, success || null, new Date().toISOString(), 1).run();

    return this.getResponse(JSON.stringify({ code: 200, data: "添加成功", message: "success" }), 200);
  }

  async notifyUpdate(json, user) {
    const { id, name, tip, method, url, body, header, success, status } = json;
    if (!isValidId(id)) {
      return this.getResponse(JSON.stringify({ code: 400, data: "通知类型ID不能为空", message: "fail" }), 200);
    }
    if (url !== undefined && url && !isAllowedNotifyUrl(url)) {
      return this.getResponse(JSON.stringify({ code: 400, data: "通知地址无效或不允许访问内网地址", message: "fail" }), 200);
    }
    if (method !== undefined && !['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(String(method).toUpperCase())) {
      return this.getResponse(JSON.stringify({ code: 400, data: "请求方法不允许", message: "fail" }), 200);
    }
    if (header !== undefined && header) {
      try { JSON.parse(header); } catch (e) {
        return this.getResponse(JSON.stringify({ code: 400, data: "Header 必须为合法 JSON 对象", message: "fail" }), 200);
      }
    }

    if (name) {
      const existing = await this.DB.prepare('SELECT id FROM notify WHERE name = ? AND id != ?')
        .bind(name, id).first();
      if (existing) {
        return this.getResponse(JSON.stringify({ code: 400, data: "通知类型名称已存在", message: "fail" }), 200);
      }
    }

    let updateFields = [];
    let params = [];

    if (name) {
      updateFields.push('name = ?');
      params.push(name);
    }
    if (tip !== undefined) {
      updateFields.push('tip = ?');
      params.push(tip);
    }
    if (method !== undefined) {
      updateFields.push('method = ?');
      params.push(method);
    }
    if (url !== undefined) {
      updateFields.push('url = ?');
      params.push(url);
    }
    if (body !== undefined) {
      updateFields.push('body = ?');
      params.push(body);
    }
    if (header !== undefined) {
      updateFields.push('header = ?');
      params.push(header);
    }
    if (success !== undefined) {
      updateFields.push('success = ?');
      params.push(success);
    }
    if (status !== undefined) {
      updateFields.push('status = ?');
      params.push(status ? 1 : 0);
    }

    if (updateFields.length === 0) {
      return this.getResponse(JSON.stringify({ code: 400, data: "没有需要更新的字段", message: "fail" }), 200);
    }

    params.push(id);

    const result = await this.DB.prepare(`UPDATE notify SET ${updateFields.join(', ')} WHERE id = ?`)
      .bind(...params).run();

    if (result.meta.changes > 0) {
      return this.getResponse(JSON.stringify({ code: 200, data: "更新成功", message: "success" }), 200);
    }

    return this.getResponse(JSON.stringify({ code: 400, data: "通知类型不存在", message: "fail" }), 200);
  }

  async notifyDelete(json, user) {
    const { id } = json;
    if (!id) {
      return this.getResponse(JSON.stringify({ code: 400, data: "通知类型ID不能为空", message: "fail" }), 200);
    }

    const notify = await this.DB.prepare('SELECT id FROM notify WHERE id = ?').bind(id).first();
    if (!notify) {
      return this.getResponse(JSON.stringify({ code: 404, data: "通知类型不存在", message: "fail" }), 200);
    }

    await this.DB.prepare('UPDATE cars SET notify_id = 0, notify_name = NULL WHERE notify_id = ?').bind(id).run();
    await this.DB.prepare('DELETE FROM notify WHERE id = ?').bind(id).run();

    return this.getResponse(JSON.stringify({ code: 200, data: "删除成功", message: "success" }), 200);
  }

  async notifyGet(json) {
    const { id } = json;
    if (!id) {
      return this.getResponse(JSON.stringify({ code: 400, data: "通知类型ID不能为空", message: "fail" }), 200);
    }

    const notify = await this.DB.prepare('SELECT * FROM notify WHERE id = ?').bind(id).first();
    if (!notify) {
      return this.getResponse(JSON.stringify({ code: 404, data: "通知类型不存在", message: "fail" }), 200);
    }

    return this.getResponse(JSON.stringify({ code: 200, data: notify, message: "success" }), 200);
  }
}

// ==========================================
// 1. 中间件与工具函数
// ==========================================

/**
 * 鉴权中间件：统一处理 Token 校验和角色权限
 */
const withAuth = (backend, handler, requiredRole = null) => async (request, json) => {
  const user = await backend.validateTokenFromRequest(request);

  if (!user) {
    return backend.getResponse(JSON.stringify({ code: 401, data: "Unauthorized", message: "fail" }), 200);
  }

  if (requiredRole !== null && user.user_role !== requiredRole) {
    return backend.getResponse(JSON.stringify({ code: 401, data: "Unauthorized", message: "fail" }), 200);
  }

  request.user = user;
  return handler(request, json);
};

/**
 * 页面鉴权中间件：处理前端页面的 302 重定向
 */
const withPageAuth = (backend, handler, requiredRole = null) => async (request) => {
  const user = await backend.validateTokenFromRequest(request);

  if (!user || (requiredRole !== null && user.user_role !== requiredRole)) {
    return new Response(null, {
      status: 302,
      headers: {
        'Location': '/login',
        ...SECURITY_HEADERS
      }
    });
  }
  return handler(request);
};

/**
 * 统一处理 POST 请求的 JSON 解析
 */
const withJson = (handler) => async (request) => {
  try {
    const json = await request.json();
    if (!json || typeof json !== 'object' || Array.isArray(json)) {
      return new Response(JSON.stringify({ code: 400, data: "请求体必须为 JSON 对象", message: "fail" }),
        { status: 200, headers: JSON_HEADERS });
    }
    return handler(request, json);
  } catch (e) {
    return new Response(JSON.stringify({ code: 400, data: "请求 JSON 格式错误", message: "fail" }),
      { status: 200, headers: JSON_HEADERS });
  }
};

/**
 * 动态路由匹配工具函数
 * @param {String} pathname - 当前请求的路径
 * @param {String} pattern - 路由模式，例如 '/car/:id'
 * @returns {Object|null} - 匹配成功返回参数对象，失败返回 null
 */
const matchDynamicRoute = (pathname, pattern) => {
  const patternParts = pattern.split('/');
  const pathParts = pathname.split('/');

  if (patternParts.length !== pathParts.length) return null;

  const params = {};
  for (let i = 0; i < patternParts.length; i++) {
    if (patternParts[i].startsWith(':')) {
      // 提取动态参数
      params[patternParts[i].slice(1)] = pathParts[i];
    } else if (patternParts[i] !== pathParts[i]) {
      // 静态路径不匹配
      return null;
    }
  }
  return params;
};

// ==========================================
// 2. 路由表工厂函数
// ==========================================

/**
 * 每次请求进来时，通过工厂函数生成绑定当前 backend/frontend 实例的路由表
 */
function createRoutes(backend, frontend) {
  const POST_ROUTES = {
    // 无需鉴权（受严格限流保护）
    '/api/notify/message': withJson((req, json) => backend.notifyMessage(json, req)),
    '/api/notify/call': withJson((req, json) => backend.notifyCall(json, req)),

    '/api/user/register': withJson((req, json) => backend.userRegister(json, req)),
    '/api/user/login': withJson((req, json) => backend.userLogin(json, req)),

    '/api/notifyList': () => backend.getNotifyList(),
    '/api/templateList': () => backend.getTemplateList(),

    // 仅需登录鉴权
    '/api/car/add': withAuth(backend, withJson((req, json) => backend.carAdd(json, req.user))),
    '/api/car/delete': withAuth(backend, withJson((req, json) => backend.carDelete(json, req.user))),
    '/api/car/list': withAuth(backend, (req) => backend.carList(req.user)),
    '/api/car/update': withAuth(backend, withJson((req, json) => backend.carUpdate(json, req.user))),
    '/api/car/get': withAuth(backend, withJson((req, json) => backend.carGet(json, req.user))),

    // 需要管理员权限 (user_role === 1)
    '/api/template/add': withAuth(backend, withJson((req, json) => backend.templateAdd(json, req.user)), 1),
    '/api/template/update': withAuth(backend, withJson((req, json) => backend.templateUpdate(json, req.user)), 1),
    '/api/template/delete': withAuth(backend, withJson((req, json) => backend.templateDelete(json, req.user)), 1),
    '/api/template/list': withAuth(backend, (req) => backend.templateList(req.user), 1),
    '/api/template/get': withAuth(backend, withJson((req, json) => backend.templateGet(json, req.user)), 1),

    // 需要管理员权限 (user_role === 1)
    '/api/notify/add': withAuth(backend, withJson((req, json) => backend.notifyAdd(json, req.user)), 1),
    '/api/notify/update': withAuth(backend, withJson((req, json) => backend.notifyUpdate(json, req.user)), 1),
    '/api/notify/delete': withAuth(backend, withJson((req, json) => backend.notifyDelete(json, req.user)), 1),
    '/api/notify/list': withAuth(backend, (req) => backend.notifyList(req.user), 1),
    '/api/notify/get': withAuth(backend, withJson((req, json) => backend.notifyGet(json, req.user)), 1),

    // 需要管理员权限 (user_role === 1)
    '/api/user/get': withAuth(backend, withJson((req, json) => backend.userGet(json, req.user)), 1),
    '/api/user/list': withAuth(backend, (req) => backend.userList(), 1),
    '/api/user/add': withAuth(backend, withJson((req, json) => backend.userAdd(json, req.user)), 1),
    '/api/user/delete': withAuth(backend, withJson((req, json) => backend.userDelete(json, req.user)), 1),
    '/api/user/update': withAuth(backend, withJson((req, json) => backend.userUpdate(json, req.user)), 1),

    // 登出：注销服务端会话并清除 Cookie
    '/api/user/logout': (req) => backend.userLogout(req),
  };

  const GET_ROUTES = {
    // 公开页面
    '/login': () => frontend.loginPage(),
    '/register': () => frontend.registerPage(),

    // 需登录页面
    '/admin/index': withPageAuth(backend, () => frontend.adminIndexPage()),
    '/admin': withPageAuth(backend, () => frontend.adminIndexPage()),
    '/admin/cars': withPageAuth(backend, () => frontend.carManagerPage()),

    // 需管理员页面
    '/admin/users': withPageAuth(backend, () => frontend.userManagerPage(), 1),
    '/admin/templates': withPageAuth(backend, () => frontend.templateManagerPage(), 1),
    '/admin/notify': withPageAuth(backend, () => frontend.notifyManagerPage(), 1),
      // 兼容处理：访问 /?id=xxx 时，302 重定向到 /car/xxx
    '/': (req) => {
      const url = new URL(req.url);
      const id = url.searchParams.get('id');

      if (id) {
        // 如果存在 id 参数，执行 302 重定向
        return new Response(null, {
          status: 302,
          headers: {
            'Location': `/car/${encodeURIComponent(id)}`,
            ...SECURITY_HEADERS
          }
        });
      }
    }
  };

  // 动态路由表（支持 :param 格式）
  const DYNAMIC_GET_ROUTES = [
    {
      pattern: '/car/:id',
      handler: async (req, params) => {
        const htmlContent = await backend.carDetailPage(params.id);
        return new Response(htmlContent, { headers: HTML_HEADERS });
      }
    }
  ];

  return { POST_ROUTES, GET_ROUTES, DYNAMIC_GET_ROUTES };
}

// ==========================================
// 3. Worker 主入口
// ==========================================

export default {
  async fetch(request, env) {
    // 1. 初始化当前请求的上下文实例
    const backend = new MoveCarBackend(env, config);
    const frontend = new MoveCarFrontend(config);

    // 2. 生成当前请求专属的路由表
    const { POST_ROUTES, GET_ROUTES, DYNAMIC_GET_ROUTES} = createRoutes(backend, frontend);

    const url = new URL(request.url);
    const pathname = url.pathname;

    // 3. 处理 OPTIONS 预检请求
    if (request.method === "OPTIONS") {
      return backend.getResponse("", 204);
    }

    try {
      // 4. 处理 POST 请求
      if (request.method === "POST") {
        const routeHandler = POST_ROUTES[pathname];
        if (routeHandler) return await routeHandler(request);
      }

      // 5. 处理 GET 请求
      if (request.method === "GET") {
        const routeHandler = GET_ROUTES[pathname];
        if (routeHandler) return await routeHandler(request);
        for (const dynamicRoute of DYNAMIC_GET_ROUTES) {
          const params = matchDynamicRoute(pathname, dynamicRoute.pattern);
          if (params) return await dynamicRoute.handler(request, params);
        }
      }
    } catch (e) {
      console.error('Unhandled request error:', e?.message);
      return new Response(JSON.stringify({ code: 500, data: "服务器内部错误", message: "fail" }),
        { status: 500, headers: JSON_HEADERS });
    }

    // 6. 兜底 404 响应
    return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
  }
};

