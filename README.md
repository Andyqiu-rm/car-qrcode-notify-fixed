# 二维码挪车通知系统

> 基于 **Cloudflare Workers + D1** 的扫码挪车服务 · 安全修复版 `2.1.0-security`

车主在后台登记车牌、手机号、通知渠道与展示模板，系统生成对应的 `/car/:id` 二维码；他人扫码后可选择**消息通知车主**或**拨打电话**。服务运行在 Cloudflare 边缘节点，无需自有服务器或手机常驻运行。

| 项目 | 说明 |
| :--- | :--- |
| 运行时 | Cloudflare Workers（单文件 `_worker.js`） |
| 数据库 | Cloudflare D1（SQLite 兼容） |
| 部署方式 | GitHub Actions 自动部署 / Wrangler CLI |
| 辅助任务 | 青龙面板定时备份与拨测（可选） |

## 目录

- [核心特性](#核心特性)
- [仓库结构](#仓库结构)
- [快速部署](#快速部署)
- [青龙面板辅助任务](#青龙面板辅助任务可选)
- [安全说明](#安全说明)

## 核心特性

- **安全加固**：PBKDF2-SHA256 加盐口令（兼容旧哈希自动迁移）、HttpOnly Cookie 会话、严格白名单参数化 SQL、前后端 HTML 转义、CSP 与安全响应头。
- **防滥用**：公开注册默认关闭，首个管理员凭引导密钥创建；`/api/notify/call` 与登录接口均有限流，基于 D1 原子计数，不依赖 KV。
- **通知灵活**：支持 Server酱及自定义 Webhook，URL、Header、Body 支持变量替换；通知地址校验并拦截内网/回环/元数据目标。
- **开箱即用**：内置 5 套手机端扫码展示模板，管理后台可在线导入与切换。

## 仓库结构

```text
.
├── _worker.js                   # 单文件 Worker：后端 API、管理后台页面
├── schema.sql                   # D1 建表脚本（含限流表与索引）
├── wrangler.toml                # Workers / D1 部署配置
├── 模板/
│   ├── 模板1.html               # 扫码端展示页面，需在后台导入数据库
│   ├── 模板2.html
│   ├── 模板3.html
│   ├── 模板4.html
│   └── 模板5.html
├── qinglong/
│   ├── movecar_backup.js        # 青龙定时备份 D1 数据库
│   └── movecar_healthcheck.js   # 青龙定时拨测服务状态
├── .github/
│   └── workflows/
│       └── deploy.yml           # push 到 main 自动部署到 Cloudflare Workers
└── .gitignore                   # 屏蔽密钥、数据库导出、本地缓存
```

## 快速部署

### 1. 创建并初始化 D1 数据库

在本地执行一次：

```bash
npx wrangler d1 create movecar-db
npx wrangler d1 execute movecar-db --remote --file=./schema.sql
```

将第一条命令返回的 `database_id` 填入 `wrangler.toml`。该 ID 不是密钥，可提交到私有仓库。

> [!NOTE]
> 若沿用旧版数据库，需按 `schema.sql` 尾部注释执行 `ALTER TABLE rate_limits ADD COLUMN key TEXT;` 并创建唯一索引；旧版无盐 SHA-256 密码会在首次登录成功时自动升级为 PBKDF2。

### 2. 配置 GitHub 仓库与 Secrets

创建**私有仓库**并推送代码，然后在 `Settings → Secrets and variables → Actions` 中新增以下 Repository secrets：

| Secret 名称 | 必填 | 说明 |
| :--- | :---: | :--- |
| `CLOUDFLARE_API_TOKEN` | 是 | 在 Cloudflare `Account API tokens` 创建，权限选 **Edit Cloudflare Workers**，并限定到当前账户 |
| `CLOUDFLARE_ACCOUNT_ID` | 是 | Cloudflare 账户 ID |
| `BOOTSTRAP_TOKEN` | 是 | 自定随机长字符串，仅用于初始化第一个管理员，**不要写入任何文件** |

### 3. 自动部署

推送到 `main` 后，GitHub Actions 会自动执行 `wrangler deploy`，并将 `BOOTSTRAP_TOKEN` 同步为 Worker secret；也可在 Actions 页面点击 `Run workflow` 手动触发。

### 4. 创建首个管理员

仅当数据库无用户时有效，创建成功后该注册接口永久关闭：

```bash
curl -X POST 'https://<你的Worker域名>/api/user/register' \
  -H 'Content-Type: application/json' \
  -H 'X-Bootstrap-Token: <BOOTSTRAP_TOKEN>' \
  -d '{"user_name":"admin","user_pwd":"你的强密码"}'
```

### 5. 开始使用

打开 `https://<你的Worker域名>/login` 登录管理后台，依次导入 `模板/` 下的 5 个 HTML 模板、配置通知渠道（Server酱或自定义 Webhook），再添加车辆即可生成挪车二维码。后续账号由管理员在后台 `/api/user/add` 创建。

## 青龙面板辅助任务（可选）

青龙面板只承担**定时备份与拨测**，挪车码服务本身仍运行在 Cloudflare Workers。两个脚本仅使用 Node.js 内置模块，在青龙「脚本管理 → 新建脚本 → JS」中粘贴对应文件即可，无需安装依赖。

### 定时备份：`qinglong/movecar_backup.js`

通过 D1 官方 `/export` REST API 导出完整 SQL 至 `${QL_DATA_DIR}/movecar-backup/movecar-时间戳.sql`，默认保留最近 14 份。

| 环境变量 | 必填 | 默认值 | 说明 |
| :--- | :---: | :---: | :--- |
| `CLOUDFLARE_API_TOKEN` | 是 | — | 需 **D1 Edit（D1 Write）** 权限，建议单独新建，勿复用部署用 Token |
| `CLOUDFLARE_ACCOUNT_ID` | 是 | — | Cloudflare 账户 ID |
| `CLOUDFLARE_D1_DATABASE_ID` | 是 | — | D1 数据库 UUID |
| `MOVECAR_BACKUP_KEEP` | 否 | `14` | 保留最近 N 份备份 |
| `MOVECAR_BACKUP_DIR` | 否 | `${QL_DATA_DIR}/movecar-backup` | 备份输出目录 |
| `MOVECAR_WEBHOOK` | 否 | — | 失败告警地址 |
| `MOVECAR_WEBHOOK_TYPE` | 否 | `generic` | `generic` / `serverchan` / `bot` |
| `MOVECAR_NOTIFY_SUCCESS` | 否 | 关闭 | 设为 `1` 时备份成功也推送通知 |

- **建议定时**：`0 0 3 * *`（每天凌晨 3 点）
- **恢复方式**：`npx wrangler d1 execute movecar-db --remote --file=备份文件.sql`，建议先恢复到新建的测试库核对数据。

### 服务拨测：`qinglong/movecar_healthcheck.js`

依次检查 `/login` 登录页、`/api/user/register` 是否保持 `code: 403`（公开注册关闭且 D1 可读）、`/car/1` 扫码路由，任一异常或响应超过 4 秒即告警。不触发通知车主，也不消耗业务限流次数。

| 环境变量 | 必填 | 默认值 | 说明 |
| :--- | :---: | :---: | :--- |
| `MOVECAR_WORKER_URL` | 是 | — | 如 `https://movecar-worker.example.workers.dev` |
| `MOVECAR_WEBHOOK` | 否 | — | 异常告警地址 |
| `MOVECAR_WEBHOOK_TYPE` | 否 | `generic` | `generic` / `serverchan` / `bot` |
| `MOVECAR_TIMEOUT_MS` | 否 | `10000` | 单次请求超时（毫秒） |
| `MOVECAR_SLOW_MS` | 否 | `4000` | 慢响应告警阈值（毫秒） |
| `MOVECAR_CHECK_CAR` | 否 | 开启 | 设为 `0` 跳过 `/car/1` 检查 |
| `MOVECAR_NOTIFY_OK` | 否 | 关闭 | 设为 `1` 时每次成功也推送通知 |

- **建议定时**：`0 */15 * * *`（每 15 分钟）

## 安全说明

> [!IMPORTANT]
> 请勿将 D1 导出的数据库文件、`.env`、`BOOTSTRAP_TOKEN`、Cloudflare API Token 或通知渠道 token 提交进仓库。`.gitignore` 已屏蔽常见后缀，但仍需人工确认。备份 SQL 含车牌、手机号、密码哈希与会话 token，请仅保存在手机本地并限制访问权限，不要同步到公开网盘。

- 公开注册默认关闭，登录后使用 `HttpOnly; Secure; SameSite=Lax` Cookie，响应体不再返回 token；旧版直接调用 API 的前端需相应调整。
- 限流基于 D1 的 `rate_limits` 表原子计数，不再依赖 KV 绑定 `DATA`。
- 管理端与模板页保留内联脚本，CSP 含 `'unsafe-inline'`；模板3.html 的 Font Awesome 与模板4.html 的 qrcode.js 从公共 CDN 加载（已限定域名，无 SRI）。
