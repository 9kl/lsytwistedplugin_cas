import io
import secrets
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode, urlsplit, parse_qs
import pytest

from lsytwistedplugin_cas import CasPlugin, Denied, SQLiteUsers, parse_identity
from lsytwistedplugin_cas.web import logout_ticket
from twisted.web.resource import Resource


@pytest.fixture
def store(tmp_path):
    return SQLiteUsers(tmp_path / "users.db")


def enter(store, uid):
    return store.accept((uid, "login", "name"), "ST-" + secrets.token_hex(8), 60)


def bootstrap(store):
    code = store.setup_code()
    state, sid = enter(store, "a")
    assert state == "setup"
    with pytest.raises(Denied):
        store.session(sid, 30)
    assert store.initialize(store.session(sid, 30, True), code)
    with pytest.raises(Denied):
        store.session(sid, 30, True)
    return store.session(enter(store, "a")[1], 30)


def test_concurrent_initialization(store):
    code = store.setup_code()
    users = [store.session(enter(store, uid)[1], 30, True) for uid in ("a", "b")]
    with ThreadPoolExecutor(2) as pool:
        assert sum(pool.map(lambda user: store.initialize(user, code), users)) == 1
    assert sum(u["is_admin"] for u in store.users()) == 1
    with pytest.raises(Denied):
        store.setup_code()


def test_setup_attempt_limit(store):
    code = store.setup_code()
    user = store.session(enter(store, "a")[1], 30, True)
    for _ in range(5):
        assert not store.initialize(user, "wrong")
    assert not store.initialize(user, code)
    assert store.initialize(user, store.setup_code())


def test_approval_and_revoke(store):
    admin = bootstrap(store)
    with pytest.raises(Denied):
        store.change(admin, "a", "disable")
    for _ in range(2):
        assert enter(store, "b") == ("pending", None)
    assert len(store.users()) == 2
    store.change(admin, "b", "approve")
    _, sid = enter(store, "b")
    assert not store.session(sid, 30)["is_admin"]
    with pytest.raises(Denied):
        store.change(store.session(sid, 30), "b", "admin")
    store.change(admin, "b", "disable")
    with pytest.raises(Denied):
        store.session(sid, 30)
    assert enter(store, "b") == ("disabled", None)


def test_slo(store):
    bootstrap(store)
    ticket = "ST-123"
    _, sid = store.accept(("a", "renamed", "Alice"), ticket, 60)
    assert store.session(sid, 30)["is_admin"]
    xml = ('<p:LogoutRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol">'
           '<p:SessionIndex>ST-123</p:SessionIndex></p:LogoutRequest>')
    for _ in range(2):
        store.slo(logout_ticket(urlencode({"logoutRequest": xml}).encode()))
    with pytest.raises(Denied):
        store.session(sid, 30)
    with pytest.raises(ValueError):
        logout_ticket(urlencode({"logoutRequest": "<!DOCTYPE foo>" + xml}).encode())


@pytest.mark.parametrize("ids", [[], ["a", "b"], "abc", [None], [""]])
def test_bad_attributes(ids):
    with pytest.raises(Denied):
        parse_identity({"serviceResponse":{"authenticationSuccess":{
            "user":"a","attributes":{"userId":ids}}}})


class Request:
    def __init__(self, cookies, method=b"GET", **params):
        self.jar = cookies
        self.args = {k.encode(): [v.encode()] for k,v in params.items()}
        self.method, self.status, self.headers = method, 200, {}
        self.postpath = []
        self.content = io.BytesIO()
    def getHeader(self, key):
        return None
    def setHeader(self, key, value):
        self.headers[key] = value
    def setResponseCode(self, code):
        self.status = code
    def getCookie(self, key):
        return self.jar.get(key)
    def addCookie(self, key, value, **options):
        assert options["secure"] and options["httpOnly"]
        self.jar[key] = value


def test_browser_flow(store):
    plugin = CasPlugin("https://cas.test", "https://app.test", store, reactor=object())
    root = Resource()
    plugin.install(root)
    def work(req, fn, done, api=False):
        try:
            return done(fn())
        except Denied:
            req.setResponseCode(403)
        except OSError:
            req.setResponseCode(503)
    plugin.work = work
    plugin.client.check = lambda: None
    plugin.client.validate = lambda ticket, state: ("1","bob","Bob")
    jar = {}
    assert "统一身份认证登录" in plugin.login_page(Request(jar)).decode()
    assert plugin.callback(Request(jar, ticket="ST-portal")) == b""
    def login(ticket):
        req = Request(jar)
        plugin.start(req)
        svc = parse_qs(urlsplit(req.headers[b"location"].decode()).query)["service"][0]
        state = parse_qs(urlsplit(svc).query)["state"][0]
        cb = Request(jar, ticket=ticket, state=state)
        plugin.callback(cb)
        assert cb.status == 303
        return cb.headers[b"location"]
    assert login("ST-1") == b"/setup"
    setup = Request(jar)
    assert b"csrf" in plugin.setup(setup)
    plugin.setup(Request(jar, b"POST", csrf=setup.cas_user["csrf"], code=store.setup_code()))
    assert login("ST-2") == b"/"
    assert "用户审核" in plugin.manage(Request(jar)).decode()
    req = Request(jar, b"POST", action="admin", uid="1")
    plugin.manage(req)
    assert req.status == 403
    def offline():
        raise OSError()
    plugin.client.check = offline
    req = Request(jar)
    plugin.manage(req)
    assert req.status == 503
    req = Request(jar)
    plugin.start(req)
    assert req.status == 503


@pytest.mark.parametrize("server,app,flag", [
    ("http://cas.test", "https://app.test", False),
    ("https://cas.test", "http://app.test", False),
    ("http://cas.test", "http://app.test", "false"),
    ("ftp://cas.test", "http://app.test", True),
    ("http://cas.test", "http://user:pass@app.test", True),
])
def test_http_requires_explicit_opt_in(server, app, flag):
    from lsytwistedplugin_cas import Client
    with pytest.raises(ValueError):
        Client(server, app, allow_http=flag)


@pytest.mark.parametrize("app,secure,key", [
    ("http://app.test:8080", False, b"http-gate"),
    ("https://app.test", True, b"__Host-gate"),
])
def test_cookie_policy_follows_public_origin(store, app, secure, key):
    from unittest.mock import Mock
    plugin = CasPlugin("http://cas.test", app, store, reactor=object(),
                       allow_http=True, cookie_name="__Host-gate")
    assert plugin.key == key
    assert plugin.flow == key + b"-flow"
    assert plugin.client.service("abc") == app + "/cas/callback?state=abc"
    req = Mock()
    for name in (plugin.key, plugin.flow):
        for value, age in (("123", 120), ("", 0)):
            plugin._set_cookie(req, name, value, age)
            req.addCookie.assert_called_with(name, value.encode(), path=b"/", secure=secure,
                                            httpOnly=True, sameSite=b"lax", max_age=str(age).encode())
