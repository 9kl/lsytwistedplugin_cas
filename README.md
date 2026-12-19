# lsytwistedplugin-cas

适用于 Twisted Web 的 CAS 3.0 客户端，提供单点登录、单点退出、首位管理员初始化和本地用户审核。默认使用 SQLite 存储本应用的用户、授权和会话。

```shell
python -m pip install lsytwistedplugin-cas
```

**兼容性**　需要 Python 3.10+、Twisted 24.11+。默认要求 HTTPS，受控测试环境可显式允许 HTTP。默认客户端适配 `lnwork_cas`，依赖 `/api/health` 以及 CAS 3.0 JSON 中的 `userId` 数组。其他 CAS 实现需先核对接口和属性格式。

## 0.2.0 人员目录与业务库绑定

使用 `CasPlugin.from_config(config, users, cookie_name="__Host-video")` 读取与 PPM、灌区一致的顶层配置。原有 `CasPlugin(..., SQLiteUsers(...))` 调用和网关审核流程保持不变。

```yaml
CAS_SERVER_URL: https://cas.example.com
CAS_SERVER_INTERNAL_URL: ""  # 后端验票、健康检查和目录查询地址，留空沿用外部地址
CAS_VALIDATE_TIMEOUT: 10
CAS_AFTER_LOGIN_WEB_URL: https://video.example.com/#/overview
CAS_APP_KEY: ""  # 目录查询使用的应用编码
CAS_APP_SECRET: ""  # 仅保存在后端
CAS_ALLOW_HTTP: false  # HTTP 会明文传输凭据，仅限受控网络
```

登录回调和单点退出取 Web 落地地址的站点根地址，分别加 `/cas/callback` 和 `/cas/slo`。仅有 Web 端的服务无需配置 App 或大屏。为应用在 CAS 开通基本目录查询权限。管理员接口应在工作线程调用 `cas.directory.search_users(keyword, page=1)`，绑定前用 `cas.directory.get_by_user_id(uid)` 复核账号存在且状态为 `active`。调用失败抛出 `CasDirectoryError`，不返回上游响应或电话。未配置凭据只影响目录访问。

自定义存储实现 `SQLiteUsers` 的会话、初始化和退出接口。业务库按已验证的 `userId` 精确匹配人员。初始化后未绑定时 `accept` 返回 `("unbound", None)`，进入 `/cas/unbound`，无需建档或发起审批。自定义人员管理须覆盖 `manage` 并自行校验权限，换绑、解绑和禁用须同步撤销会话。下文的本地审核示例适用于 SQLite 模式。

## 1. 统一约定

**人员只在 CAS 登录，业务系统选择本地审核或预先绑定人员档案。** CAS 保留现有门户和显示规则。接入只使用已有的子系统注册、验票和退出接口，不改 CAS 代码或数据库，不增加 CAS 角色或权限表。

| 环节 | 责任方 | 行为 |
|---|---|---|
| 登录页面 | 子系统 | 展示应用名称和“统一身份认证登录”按钮。删除本地密码表单、密码校验接口及降级开关 |
| 身份确认 | CAS | 验证个人账号并发出一次性服务票据 ST |
| 接入协议 | 公共插件 | 跳转、验票、解析身份、保护管理资源、处理会话和单点退出 |
| 首位管理员 | 部署人员和首位管理员 | 在初始化界面确认当前已认证身份，凭一次性初始化码完成授权 |
| 后续人员 | 本系统管理员 | 审核首次登录的用户，设为普通用户或管理员，按需禁用 |
| 业务授权 | 子系统后端 | 执行页面、API、数据和操作权限，记录实际操作人 |
| 设备和服务通信 | 各程序原有模块 | 保持采集、转发、RPC、SSE、MQTT、API Key 和软件许可机制独立 |

用户能在门户看到应用，仍需通过该应用的本地审核。同一人在水文网关可以是管理员，在闸门网关可以是普通用户，在适配器中心可以尚未获准。CAS 超级管理员也遵守这套规则。

## 2. `cas_user_id` 从哪里获取

**由子系统后端验票时自动取得。** 浏览器只把一次性票据和本次登录的关联参数带回应用。用户和部署人员都不需要查询、填写 CAS 用户 ID。

1. 应用将浏览器送往 `GET /cas/login?service=...`。插件为每次登录生成随机值，以摘要作为回调中的 `state`，使用短期 Cookie 关联当前浏览器。
2. CAS 回调至 `https://gate.example.com/cas/callback?state=…&ticket=ST-…`。
3. 应用后端请求 CAS 的 `GET /cas/p3/serviceValidate`，传入 `ticket`、`format=JSON` 和签发时的完整 `service`。本例中 `service` 含原始 `state`，不含 `ticket`。HTTP 客户端对参数统一编码一次。同一张 ST 只验一次，超时或失败时重新登录。

返回数据节选如下。

```json
{
  "serviceResponse": {
    "authenticationSuccess": {
      "user": "zhangsan",
      "attributes": {
        "userId": ["0fa837b1921741ac8fed7347e268f05d"],
        "displayName": ["张三"]
      }
    }
  }
}
```

完整路径为 **`serviceResponse.authenticationSuccess.attributes.userId[0]`**。当前 `lnwork_cas` 从 `cas_users.id` 取值，JSON 属性统一包装成数组。外部身份源模式下这里仍是 CAS 用户记录的主键，区别于外部系统的 `external_id`。

```python
from lsytwistedplugin_cas import parse_identity

# payload 必须来自后端直接向配置的 CAS 验票取得的 JSON。
cas_user_id, username, display_name = parse_identity(payload)
```

插件已在回调中执行上述解析。HTTP 200 也可能包含 `authenticationFailure`。缺失、空白或多值 ID 一律拒绝，禁止根据用户名、姓名、前端参数、ST 或 Cookie 推测身份。使用 CAS 2.0 的 `/cas/serviceValidate` 得不到该属性。账号改名时只更新显示资料，权限随 ID 保留。新建同名账号若 ID 不同，要重新申请。

## 3. 部署前登记与准备

在已有 CAS 管理界面为每个部署实例登记一个子系统。以下示例分别使用独立主机名。

| 应用标识示例 | 回调白名单 `cas_callback_url` | 单点退出地址 `slo_url` | 应用首页 |
|---|---|---|---|
| `hn_water` | `https://water.example.com/cas/callback` | `https://water.example.com/cas/slo` | `/` |
| `hn_gate` | `https://gate.example.com/cas/callback` | `https://gate.example.com/cas/slo` | `/` |
| `hn_hub` | `https://hub.example.com/cas/callback` | `https://hub.example.com/cas/slo` | `/home` |

- 启用子系统及 SLO，保留门户原有展示规则。默认落地地址 `cas_login_url` 留空，应用用 `home` 指定首页。普通验票不需要应用密钥。
- 用户浏览器需能访问 CAS 和子系统，子系统后端需能访问 CAS 的验票和健康接口，CAS 后端需能向子系统 SLO 地址发 POST。配置正确的 TLS 信任链。
- 默认按 HTTPS 独立站点根路径部署。反向代理保留查询参数、表单和 Cookie，禁止缓存管理响应。仅允许可信 CAS 出口经内网或受控代理访问 `/cas/slo`，后端端口不可绕过代理直连。对认证路由限速、限制请求体，日志排除票据、初始化码、Cookie 和 CSRF 值。
- 每个实例使用独立的持久化数据库、Cookie 名及受限文件权限。不要把用户库放到静态资源目录或随安装包覆盖。默认 SQLite 实现适合单机部署，跨主机多副本应另接共享存储。
- 通过门户进入时，现有 CAS 会直接带票回调。插件在缺少本地 `state` 时发起一次带浏览器关联的 SSO 往返，使用新票完成登录。CAS 会话有效时通常无需再输密码。插件统一返回配置的首页，不跟随任意 `redirect_url`，门户快捷菜单暂不支持精确落页。

## 4. 开发接入

### 4.1 安装与挂载

从 PyPI 安装后即可导入 `lsytwistedplugin_cas`。若使用源码，在仓库根目录执行 `python -m pip install .`。

在各应用原有的 Web 资源树构造处接入。下例中路径、站点名、标题和首页由各应用配置提供。插件本身不读取 YAML。

```python
from twisted.web.resource import Resource
from lsytwistedplugin_cas import CasPlugin, SQLiteUsers

root = Resource()
users = SQLiteUsers(r"D:\app-data\gate\web-users.db")
cas = CasPlugin(
    server_url="https://sso.example.com",
    public_url="https://gate.example.com",
    users=users,
    cookie_name="__Host-gate",
    title="闸门控制网关",
    home="/",
    lifetime=28800,
    idle=1800,
)
cas.install(root)  # 先移除旧登录、退出路由，避免重复挂载
```

使用已有品牌登录页时，调用 `cas.install(root, login_page=False)`，由应用保留 `GET /login`。保留原有标题、标志和主题，将账号密码表单替换为以下按钮。不要自动循环跳转 CAS。

```html
<form action="/cas/login" method="get">
  <button type="submit">统一身份认证登录</button>
</form>
```

#### 本机和隔离测试网使用 HTTP

从 0.1.1 起可显式设置布尔值 `allow_http=True`。以下示例适用于 CAS 和闸门网关运行在同一台开发机的场景。水文网关可改用端口 9018、独立的用户库和 Cookie 名。

```python
cas = CasPlugin(
    server_url="http://localhost:8443",
    public_url="http://127.0.0.1:8080",
    users=SQLiteUsers("gate-users.db"),
    cookie_name="__Host-gate",
    allow_http=True,
)
```

CAS 通过 HTTP 提供服务时，配置 `server.cookie_secure: false`，并按实际地址登记回调和退出地址。注册、浏览器和插件应使用完全相同的主机名和端口。浏览器不会按端口隔离 Cookie，多个应用须使用不同名称，CAS 建议使用独立主机名。

只有应用的 `public_url` 为 HTTP 时，插件才将 Cookie 名从 `__Host-gate` 改为 `http-gate`，并省略 Secure。会话及登录流程 Cookie 仍保留 HttpOnly 和 SameSite=Lax。HTTPS 应用保持 Secure 和原名，反向代理的内部 HTTP 连接不影响此选择。插件不会在 HTTPS 请求失败后回退 HTTP。

HTTP 无法防止链路窃听或篡改，票据、会话及初始化码均可能暴露。仅用于本机或隔离网络。跨不可信网络请部署 HTTPS。更改 CAS 地址或协议会触发身份来源校验，切换前请核对用户库绑定。

### 4.2 保护业务资源

下例变量代表应用原有的 Twisted 叶子资源实例。包装后移除旧的共享密码会话检查。不要同时挂载未包装的同一资源，也不要仅隐藏前端按钮。

```python
root.putChild(b"", cas.protect(dashboard))
api = Resource()
api.putChild(b"data", cas.protect(data_api, api=True))
api.putChild(b"devices", cas.protect(devices_api, api=True, admin_write=True))
api.putChild(b"keys", cas.protect(keys_api, api=True, admin=True))
root.putChild(b"api", api)
```

- `protect` 接收 `isLeaf=True` 的资源。遍历每个页面、片段和管理 API，逐个保护。分支节点继续由 Twisted 路由。非管理端口及原有健康探针独立挂载。
- 默认要求已审核用户。`admin=True` 限制全部方法。`admin_write=True` 限制 GET、HEAD、OPTIONS 以外的方法。禁止通过 GET 修改状态。若同一个 POST 同时包含查询与写入，业务层按动作再判断。
- 受保护资源通过 `request.cas_user["cas_user_id"]` 记录审计主体，通过 `request.cas_user["is_admin"]` 判断管理员。勿向客户端序列化整个内部会话对象。
- 前端用同源 `GET /cas/session` 获取用户信息和 `csrf`，写请求使用 `X-CSRF-Token` 请求头，普通表单可用隐藏字段 `csrf`。禁止将令牌放入 URL。管理接口不要开放跨域读取。
- 未登录页面跳转 `/login`，未登录 API 返回 401，权限不足或 CSRF 校验失败返回 403，管理依赖不可用返回 503。前端对 401 展示登录按钮，对 403 显示原因，对 503 提供稍后重试。

例如，在受保护页面的导航栏渲染下列模板。使用普通表单提交退出，让浏览器完成跨站跳转。模板引擎应开启 HTML 自动转义。

```html
{% if user.is_admin %}<a href="/users">用户管理</a>{% endif %}
<form method="post" action="/logout">
  <input type="hidden" name="csrf" value="{{ user.csrf }}">
  <button type="submit">退出登录</button>
</form>
```

传给模板的 `user` 只需要从 `request.cas_user` 取出 `is_admin` 和 `csrf`。不同用户的页面、片段和会话响应不可共用缓存。系统轮询时要注意，每次受保护请求都会刷新空闲时间，绝对期限仍然生效。

### 4.3 插件路由清单

| 方式和路径 | 用途 |
|---|---|
| `GET /login` | 登录页，可由应用保留品牌界面 |
| `GET /cas/login` | 点击统一登录按钮后发起 CAS 登录 |
| `GET /cas/callback` | 核对浏览器关联信息，验票并分流 |
| `GET /setup`、`POST /setup` | 仅限初始化临时会话，确认首位管理员 |
| `GET /cas/pending`、`GET /cas/disabled` | 提示待审核或已禁用，不签发业务会话 |
| `GET /cas/session` | 读取当前已授权用户与 CSRF 令牌 |
| `GET /users`、`POST /users` | 仅管理员可访问，审核、授权、降级或禁用用户 |
| `POST /logout` | 校验 CSRF，先清除本地会话，再跳转 CAS 统一退出 |
| `POST /cas/slo` | 接收 CAS 后端退出通知，按票据定位并注销会话 |

## 5. 初始化和日常管理

### 首次启用

1. 部署人员使用应用运行环境和**同一个数据库绝对路径**在受控终端生成一次性初始化码。此命令只生成授权码，没有指定管理员，也不能代替 CAS 登录。

   ```powershell
   python -m lsytwistedplugin_cas "D:\app-data\gate\web-users.db"
   ```

2. 首位管理员打开应用登录页，点击“统一身份认证登录”，使用本人 CAS 账号认证。此时只得到有效期最长 5 分钟的初始化会话，无法访问业务页面或管理 API。
3. 在 `/setup` 核实当前账号和姓名，输入一次性初始化码，点击“将当前账号设为首位管理员”。若显示的账号不对，先退出当前 CAS 账号再重试。
4. 插件在同一数据库事务中确认未初始化、校验初始化码、授予当前身份管理员权限、作废所有初始化会话并关闭初始化入口。成功后重新走 SSO，进入首页。
5. 在应用导航中为管理员提供 `/users` 入口。建议再审核一名备用管理员。完成后无法重新签发初始化码或通过初始化页接管应用。

初始化码有效 15 分钟，累计输错 5 次失效，初始化完成前可重新执行命令换码。命令只在受控终端执行，避免收集标准输出。数据库持久化初始化状态，日常升级和重启均保留该状态。管理员全部无法使用时按受控数据库恢复流程处理，不清空用户库，不开启本地密码入口。

### 后续人员如何开通

| 本地状态 | CAS 验票后的处理 | 用户下一步 |
|---|---|---|
| 无记录 | 新增一条 `pending` 记录，默认非管理员 | 等待本系统管理员审核 |
| `pending` | 保持待审核，重复登录不重复建档 | 审核通过后重新点击登录 |
| `active` | 更新姓名及账号，签发业务会话 | 按本地角色访问 |
| `disabled` | 拒绝进入，不自动恢复 | 联系本系统管理员 |

管理员在 `/users` 核对用户名、姓名和唯一标识，选择“启用为普通用户”“启用为管理员”或“禁用”。变更权限会清除此人的本地会话，下一次请求重新登录。系统禁止降级或禁用最后一名有效管理员。只在初始化时到达但未完成初始化的其他人仍为待审核。

### 数据及审计

每个应用独立保存 `web_users`，包括 `cas_user_id` 主键、`username`、`display_name`、`status`、`is_admin`、`created_at`、`last_login_at`。没有人员密码列。`setup` 保存绑定的 CAS 来源、初始化状态和一次性码摘要。`web_sessions` 存会话与 ST 的摘要、期限及 CSRF 值。`web_audit` 记录初始化与授权变更。测站、设备和密钥的具体操作由业务应用另行审计。更换 CAS 实例或重建其用户库时，须先核对身份映射并作废旧会话。

## 6. CAS 不可用和退出行为

**管理面停止放行，设备业务继续运行。** 插件初始化不请求 CAS。验票和用户库工作在独立线程池内完成。只在管理 Web 服务中安装插件，主程序启动、设备连接、采集转发、RPC、SSE 和业务健康检查均不能依赖 CAS 成功。挂载失败时仅停用管理站点，不能启动未受保护的备用站点。

| 场景 | 处理 |
|---|---|
| CAS 宕机、网络超时或 TLS 校验失败 | 登录页保留；发起登录或访问受保护页面、API 时返回 503。已打开页面无法继续从后台读取或修改数据 |
| 浏览器无法访问 CAS，后端仍可访问 | 浏览器无法完成新登录。后端健康探测无法识别个人浏览器的网络问题 |
| CAS 恢复 | 仍在有效期内的本地会话经检查可继续使用，过期或已撤销的会话重新认证 |
| 本地禁用、降级 | 立即删除目标用户在本实例的会话，不影响其他实例 |
| 主动退出 | 使用带 CSRF 的 POST 表单跳转退出。即使 CAS 不可达也先注销本地会话，无法保证其他站点同时退出 |
| 收到 SLO | 解析表单 `logoutRequest` 中的 `SessionIndex`，按 ST 摘要销毁对应会话，重复通知可安全处理 |

**可用性边界。** 每次受保护请求都会访问已有的 `GET /api/health`，因此每次多一次网络往返。该接口只检查 CAS 进程响应，不验证数据库、上游身份源或个人账号状态。若仅认证依赖异常且健康接口正常，新登录可能失败，已建立的本地会话可能仍可用。上线前应对仪表盘轮询频率做容量测试。

**撤销边界。** 现有 CAS 的主动退出、撤销单会话可触发 SLO。禁用账号、重置密码、批量撤销或回调网络故障不保证每个应用立即收到通知。紧急停权时同时在相关应用禁用该用户。默认业务会话绝对期限 8 小时、空闲期限 30 分钟，可按项目缩短。不要用反复核销 ST 或跨域复制 CAS Cookie 的方式维持登录。

## 7. 接入验收

替换旧的登录、退出路由和会话检查，移除本地密码配置。同步更新前端退出、401 处理、配置校验和打包模板。逐个检查页面与接口，确认旧端口和旧会话不能绕过授权。

### 上线检查表

- [ ] 每个站点使用独立用户库和 Cookie，直达登录页保留应用品牌，门户可进入，登录成功后 URL 不保留票据。旧密码及旧会话无法登录。
- [ ] 两个 CAS 用户同时初始化，仅持有效码且先完成事务的人获得权限。初始化后重启仍不可再次初始化。
- [ ] 未授权账号首次访问待审核，重复访问只有一条记录。普通用户直接调用写 API、密钥页面和用户管理均被拒绝。
- [ ] 同一用户在不同子系统权限互不影响，CAS 超级管理员无隐式授权。改名保留权限，同名新 ID 重新审核。
- [ ] 错误服务地址、重放票据、缺失用户 ID、伪造回调及缺失 CSRF 均无法建立会话或完成写入。
- [ ] 验证主动退出、SLO、角色变更、最后一名管理员保护、会话过期及数据库备份恢复。
- [ ] 断开 CAS 后进行冷启动与运行中测试。新登录和受保护请求按第 6 节处理，采集、转发、设备连接、机器接口及健康探针继续运行。恢复后复测。
- [ ] 在实际 HTTPS 代理下验证浏览器 Cookie、CAS 回调、SLO 来源限制、日志脱敏、轮询压力和每种交付包。

### 插件自测

```powershell
python -m pip install -e . pytest
python -m pytest -q
python tests/http_smoke.py
```

单元测试覆盖身份解析、并发初始化、审核、禁用、退出和故障处理。回环测试启动真实 Twisted HTTP 监听，模拟 CAS 上游及浏览器 Cookie，不能代替实际 HTTPS 环境下的应用集成验收。
