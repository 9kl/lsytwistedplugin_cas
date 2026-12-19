from html import escape
import json
import re
import secrets
from urllib.parse import parse_qs, urlsplit

from defusedxml import ElementTree
from twisted.python.threadpool import ThreadPool
from twisted.internet.threads import deferToThreadPool
from twisted.web.resource import Resource
from twisted.web.server import NOT_DONE_YET

from .client import Client
from .directory import CasDirectoryClient
from .store import Denied, digest


def page(title, body):
    return (f'<!doctype html><html lang="zh-CN"><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{title}</title><style>body{{font:16px/1.65 system-ui;color:#17314b;'
            'max-width:56rem;margin:8vh auto;padding:1rem;background:#f5f8fb}}'
            'main{background:white;padding:2rem;border:1px solid #dce5ed;border-radius:12px}'
            'button,input{padding:.6rem;margin:.25rem}button{color:white;background:#155ca0;'
            'border:0;border-radius:5px;cursor:pointer}article{border-top:1px solid #ddd;padding:1rem 0}'
            f'</style><main><h1>{title}</h1>{body}</main></html>').encode()


def arg(req, key):
    values = req.args.get(key.encode(), [])
    return values[0].decode("utf-8", "replace") if len(values) == 1 else ""


def cookie(req, key):
    return (req.getCookie(key) or b"").decode("ascii", "replace")


def redirect(req, url):
    req.setResponseCode(303)
    req.setHeader(b"location", url.encode("ascii"))
    return b""


def error(req, status, msg, api=False):
    req.setResponseCode(status)
    if api:
        req.setHeader(b"content-type", b"application/json; charset=utf-8")
        return json.dumps({"error": msg}, ensure_ascii=False).encode()
    return page("访问提示", escape(msg) + ' <a href="/login">返回登录</a>')


def logout_ticket(body):
    if len(body) > 16384:
        raise ValueError()
    data = parse_qs(body.decode(), strict_parsing=True, max_num_fields=1)
    root = ElementTree.fromstring(data["logoutRequest"][0], forbid_dtd=True)
    ns = "{urn:oasis:names:tc:SAML:2.0:protocol}"
    nodes = root.findall(ns + "SessionIndex")
    if root.tag != ns + "LogoutRequest" or len(nodes) != 1:
        raise ValueError()
    ticket = nodes[0].text or ""
    if not re.fullmatch(r"ST-[A-Za-z0-9_-]{1,256}", ticket):
        raise ValueError()
    return ticket


class Leaf(Resource):
    isLeaf = True

    def __init__(self, handler):
        super().__init__()
        self.handler = handler

    def render(self, req):
        req.setHeader(b"cache-control", b"no-store")
        req.setHeader(b"referrer-policy", b"no-referrer")
        req.setHeader(b"x-frame-options", b"DENY")
        if req.postpath:
            return error(req, 404, "路径无效")
        return self.handler(req)


class CasPlugin:
    @classmethod
    def from_config(cls, config, users, **kwargs):
        """Use the same top-level Web settings as lnppm_admin and lnirrms_admin_v2."""
        for key in ("CAS_SERVER_URL", "CAS_AFTER_LOGIN_WEB_URL"):
            if not isinstance(config.get(key), str) or not config[key].strip():
                raise ValueError(f"请配置 {key}")
        url = config["CAS_AFTER_LOGIN_WEB_URL"]
        dest = urlsplit(url)
        if dest.query or any(ch.isspace() for ch in url):
            raise ValueError("Invalid CAS_AFTER_LOGIN_WEB_URL")
        public = f"{dest.scheme}://{dest.netloc}"
        home = (dest.path or "/") + ("#" + dest.fragment if dest.fragment else "")
        return cls(config["CAS_SERVER_URL"], public, users, home=home,
                   internal_url=config.get("CAS_SERVER_INTERNAL_URL", ""),
                   timeout=config.get("CAS_VALIDATE_TIMEOUT", 10),
                   app_key=config.get("CAS_APP_KEY"), app_secret=config.get("CAS_APP_SECRET"),
                   allow_http=config.get("CAS_ALLOW_HTTP", False), **kwargs)

    def __init__(self, server_url, public_url, users, *, cookie_name="__Host-iot",
                 home="/", title="管理后台", lifetime=28800, idle=1800, reactor=None, allow_http=False,
                 internal_url="", timeout=3, app_key=None, app_secret=None):
        if reactor is None:
            from twisted.internet import reactor
        if not re.fullmatch(r"__Host-[A-Za-z0-9_-]+", cookie_name):
            raise ValueError("Use a unique __Host- cookie name")
        if (not re.fullmatch(r"/[A-Za-z0-9_-]*(?:#/[A-Za-z0-9_/-]*)?", home)
                or type(lifetime) is not int or type(idle) is not int or min(lifetime, idle) < 1):
            raise ValueError("Invalid home path or session expiry")
        self.client = Client(server_url, public_url, allow_http=allow_http,
                             internal_url=internal_url, timeout=timeout)
        self.directory = CasDirectoryClient(self.client, app_key, app_secret)
        self.users = users
        self.users.bind(self.client.server)
        # The public origin, not the reverse proxy's upstream protocol, sets cookie policy.
        if not self.client.secure_cookie:
            cookie_name = "http-" + cookie_name.removeprefix("__Host-")
        self.key = cookie_name.encode()
        self.flow = self.key + b"-flow"
        self.home, self.title = home, escape(title)
        self.lifetime, self.idle = lifetime, idle
        self.reactor = reactor
        self.pool = None
        self.busy = 0

    def _set_cookie(self, req, key, value, age):
        req.addCookie(key, value.encode(), path=b"/", secure=self.client.secure_cookie,
                      httpOnly=True, sameSite=b"lax", max_age=str(age).encode())

    def install(self, root, *, login_page=True):
        routes = {b"logout": self.logout, b"setup": self.setup, b"users": self.manage}
        if login_page:
            routes[b"login"] = self.login_page
        branch = Resource()
        for name, handler in [(b"login", self.start), (b"callback", self.callback), (b"slo", self.slo),
                              (b"session", self.session_info), (b"pending", self.pending),
                              (b"unbound", self.unbound), (b"disabled", self.disabled)]:
            branch.putChild(name, Leaf(handler))
        if any(k in root.children for k in [*routes, b"cas"]):
            raise ValueError("Remove conflicting legacy auth routes before installation")
        root.putChild(b"cas", branch)
        for name, handler in routes.items():
            root.putChild(name, Leaf(handler))

    def work(self, req, fn, done, api=False):
        if self.busy >= 32:
            return error(req, 503, "管理服务繁忙，请稍后重试", api)
        if self.pool is None:
            self.pool = ThreadPool(minthreads=0, maxthreads=6, name="cas-management")
            self.pool.start()
            self.reactor.addSystemEventTrigger("before", "shutdown", self.pool.stop)
        self.busy += 1
        d = deferToThreadPool(self.reactor, self.pool, fn)

        def finish(body):
            if body != NOT_DONE_YET and not req.finished:
                req.write(body)
                req.finish()

        def failed(failure):
            if req.finished or getattr(req, "_disconnected", False):
                return
            if failure.check(Denied):
                finish(error(req, 403, "身份或权限无效，请重新登录", api))
            else:
                finish(error(req, 503, "认证或管理服务暂不可用，请稍后重试", api))

        def release(value):
            self.busy -= 1
            return value

        d.addBoth(release)
        d.addCallback(lambda value: None if req.finished or getattr(req, "_disconnected", False)
                      else finish(done(value)))
        d.addErrback(failed)
        return NOT_DONE_YET

    def login_page(self, req):
        if req.method != b"GET":
            return error(req, 405, "请使用统一身份认证")
        return page(self.title, '<form action="/cas/login"><button>统一身份认证登录</button></form>')

    def start(self, req):
        if req.method != b"GET":
            return error(req, 405, "请求方法无效")
        def go(_):
            nonce = secrets.token_urlsafe(32)
            self._set_cookie(req, self.flow, nonce, 300)
            return redirect(req, self.client.login(digest(nonce)))
        return self.work(req, self.client.check, go)

    def callback(self, req):
        if req.method != b"GET":
            return error(req, 405, "请求方法无效")
        ticket, state = arg(req, "ticket"), arg(req, "state")
        if not re.fullmatch(r"ST-[A-Za-z0-9_-]{1,256}", ticket):
            return error(req, 400, "缺少有效登录票据")
        # A portal launch has no application nonce. Start a browser-bound SSO round trip.
        if b"state" not in req.args:
            return redirect(req, "/cas/login")
        nonce = cookie(req, self.flow)
        self._set_cookie(req, self.flow, "", 0)
        if not nonce or not secrets.compare_digest(state.encode(), digest(nonce).encode()):
            return error(req, 403, "登录请求已过期或不匹配")
        previous = cookie(req, self.key)
        def authenticate():
            identity = self.client.validate(ticket, state)
            if previous:
                self.users.logout(previous)
            return self.users.accept(identity, ticket, self.lifetime)

        def complete(result):
            status, sid = result
            self._set_cookie(req, self.key, sid or "", self.lifetime if sid else 0)
            if status == "setup":
                return redirect(req, "/setup")
            if status == "active":
                return redirect(req, self.home)
            if status == "unbound":
                return redirect(req, "/cas/unbound")
            return redirect(req, "/cas/pending" if status == "pending" else "/cas/disabled")
        return self.work(req, authenticate, complete)

    def unbound(self, req):
        return error(req, 403, "当前 CAS 账号尚未绑定人员档案，请联系管理员绑定")

    def pending(self, req):
        return error(req, 403, "已提交访问申请，请等待管理员审核")

    def disabled(self, req):
        return error(req, 403, "本系统账号已禁用，请联系管理员")

    def session_info(self, req):
        if req.method != b"GET":
            return error(req, 405, "请求方法无效", True)
        def show(user):
            req.setHeader(b"content-type", b"application/json; charset=utf-8")
            return json.dumps({key: user[key] for key in (
                "cas_user_id", "username", "display_name", "is_admin", "csrf"
            )}).encode()
        return self.authorized(req, show, api=True)

    def authorized(self, req, done, *, admin=False, api=False, setup=False, online=True):
        sid = cookie(req, self.key)
        if not sid:
            return error(req, 401, "请先登录", True) if api else redirect(req, "/login")
        writing = req.method not in (b"GET", b"HEAD", b"OPTIONS")
        # Twisted merges form fields and query args. Never take a secret from the URL.
        query = getattr(req, "uri", b"").partition(b"?")[2]
        token = req.getHeader("x-csrf-token") or ("" if query else arg(req, "csrf"))
        def check():
            if online:
                self.client.check()
            try:
                user = self.users.session(sid, self.idle, setup)
            except Denied:
                return None
            if (admin and not user["is_admin"]) or (writing and not secrets.compare_digest(
                    token.encode(), user["csrf"].encode())):
                raise Denied()
            return user
        def ready(user):
            if not user:
                return error(req, 401, "请重新登录", True) if api else redirect(req, "/login")
            req.cas_user = user
            return done(user)
        return self.work(req, check, ready, api)

    def protect(self, resource, *, admin=False, admin_write=False, api=False):
        if not resource.isLeaf:
            raise ValueError("Protect individual leaf resources, not routing branches")
        def handle(req):
            write = req.method not in (b"GET", b"HEAD", b"OPTIONS")
            return self.authorized(req, lambda _: resource.render(req),
                                   admin=admin or (admin_write and write), api=api)
        return Leaf(handle)

    def setup(self, req):
        if req.method not in (b"GET", b"POST"):
            return error(req, 405, "请求方法无效")
        if req.method == b"POST" and b"?" in getattr(req, "uri", b""):
            return error(req, 400, "请通过初始化表单提交")
        def show(user):
            if req.method == b"GET":
                return page("初始化首位管理员",
                            f'<p>当前账号 {escape(user["username"])} · {escape(user["display_name"])}</p>'
                            f'<form method="post"><input type="hidden" name="csrf" value="{user["csrf"]}">'
                            '<label>一次性初始化码 <input name="code" type="password" autocomplete="off" required></label>'
                            '<button>将当前账号设为首位管理员</button></form>')
            code = arg(req, "code")
            def complete(ok):
                if not ok:
                    return error(req, 403, "初始化码无效或初始化已完成")
                self._set_cookie(req, self.key, "", 0)
                return redirect(req, "/cas/login")
            return self.work(req, lambda: self.users.initialize(user, code), complete)
        return self.authorized(req, show, setup=True)

    def manage(self, req):
        if req.method not in (b"GET", b"POST"):
            return error(req, 405, "请求方法无效")
        def action(user):
            if req.method == b"POST":
                uid, operation = arg(req, "uid"), arg(req, "action")
                return self.work(req, lambda: self.users.change(user, uid, operation),
                                 lambda _: redirect(req, "/users"))
            def screen(rows):
                csrf = f'<input type="hidden" name="csrf" value="{user["csrf"]}">'
                parts = [f'<a href="{self.home}">返回首页</a>']
                for row in rows:
                    label = {"pending":"待审核", "active":"已启用", "disabled":"已禁用"}[row["status"]]
                    role = "管理员" if row["is_admin"] else "普通用户"
                    uid = escape(row["cas_user_id"])
                    parts.append(f'<article>{escape(row["display_name"])} · {escape(row["username"])}'
                                 f' · {label} · {role}<br><small>{uid}</small>'
                                 f'<form method="post">{csrf}<input type="hidden" name="uid" value="{uid}">'
                                 '<button name="action" value="approve">启用为普通用户</button>'
                                 '<button name="action" value="admin">启用为管理员</button>'
                                 '<button name="action" value="disable">禁用</button></form></article>')
                return page("用户审核与管理", "".join(parts))
            return self.work(req, self.users.users, screen)
        return self.authorized(req, action, admin=True)

    def logout(self, req):
        if req.method != b"POST":
            return error(req, 405, "请使用 POST 退出")
        sid = cookie(req, self.key)
        def complete(_):
            self._set_cookie(req, self.key, "", 0)
            return redirect(req, self.client.server + "/cas/logout")
        return self.authorized(req, lambda _: self.work(req, lambda: self.users.logout(sid), complete),
                               online=False)

    def slo(self, req):
        if req.method != b"POST":
            return error(req, 405, "请求方法无效")
        try:
            req.content.seek(0)
            ticket = logout_ticket(req.content.read(16385))
        except (ValueError, KeyError, ElementTree.ParseError, UnicodeError):
            return error(req, 400, "无效退出请求")
        return self.work(req, lambda: self.users.slo(ticket), lambda _: b"OK")
