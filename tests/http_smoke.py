"""Standalone loopback check. CAS upstream is stubbed. Run python tests/http_smoke.py."""
from http.client import HTTPConnection
from http.cookies import SimpleCookie
from urllib.parse import urlencode, parse_qs, urlsplit
import sys
import tempfile
from pathlib import Path
import json
import re

from twisted.internet.task import react
from twisted.internet.threads import deferToThread
from twisted.web.resource import Resource
from twisted.web.server import Site
from lsytwistedplugin_cas import CasPlugin, SQLiteUsers


def exercise(port, code, client):
    cookies = {}
    def call(path, expected, form=None):
        c = HTTPConnection("127.0.0.1", port, timeout=6)
        headers = {"Cookie":"; ".join(f"{k}={v}" for k,v in cookies.items())}
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        c.request("GET" if form is None else "POST", path,
                  None if form is None else urlencode(form), headers)
        response = c.getresponse()
        for name, val in response.getheaders():
            if name.lower() == "set-cookie":
                jar = SimpleCookie(val)
                for key, morsel in jar.items():
                    assert bool(morsel["secure"]) == client.secure_cookie
                    assert key.startswith("__Host-" if client.secure_cookie else "http-")
                    assert morsel["httponly"] and morsel["samesite"] == "lax"
                    cookies[key] = morsel.value
        text = response.read().decode()
        c.close()
        assert response.status == expected, (path, response.status, text[:250])
        return response.getheader("location") or text

    def login(ticket):
        start = call("/cas/login",303)
        svc = parse_qs(urlsplit(start).query)["service"][0]
        return call("/cas/callback?" + urlsplit(svc).query + "&ticket=" + ticket,303)

    assert "统一身份认证登录" in call("/login",200)
    assert call("/cas/callback?ticket=ST-portal",303) == "/cas/login"
    assert login("ST-1") == "/setup"
    csrf = re.search('name="csrf" value="([^"]+)"',call("/setup",200))[1]
    call("/cas/session",401)
    assert call("/setup",303,{"code":code,"csrf":csrf}) == "/cas/login"
    assert login("ST-2") == "/"
    assert json.loads(call("/cas/session",200))["is_admin"] == 1
    assert "用户审核" in call("/users",200)
    call("/users",403,{"uid":"1","action":"approve"})
    assert call("/",200) == "bob"
    xml = ('<p:LogoutRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol">'
           '<p:SessionIndex>ST-2</p:SessionIndex></p:LogoutRequest>')
    call("/cas/slo",200,{"logoutRequest":xml})
    call("/cas/session",401)
    assert login("ST-3") == "/"
    csrf = json.loads(call("/cas/session",200))["csrf"]
    def offline():
        raise OSError()
    client.check = offline
    call("/",503)
    assert call("/logout",303,{"csrf":csrf}) == client.server + "/cas/logout"
    print("PASS: Twisted loopback login, setup, protected page, CSRF, SLO, outage and logout")


class Home(Resource):
    isLeaf = True
    def render_GET(self, request):
        return request.cas_user["username"].encode()


def main(reactor):
    users = SQLiteUsers(Path(directory) / "users.db")
    scheme = "http" if "--http" in sys.argv else "https"
    cas = CasPlugin(f"{scheme}://sso.test", f"{scheme}://app.test", users,
                    reactor=reactor, allow_http=scheme == "http")
    cas.client.check = lambda: None
    cas.client.validate = lambda ticket,state: ("1","bob","Bob")
    root = Resource()
    cas.install(root)
    root.putChild(b"",cas.protect(Home()))
    listener = reactor.listenTCP(0, Site(root), interface="127.0.0.1")
    return deferToThread(exercise,listener.getHost().port,users.setup_code(),cas.client)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        react(main)
