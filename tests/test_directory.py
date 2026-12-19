import json
from unittest.mock import Mock
import pytest

from lsytwistedplugin_cas import CasPlugin, CasDirectoryError


def plugin(**extra):
    options = dict(CAS_SERVER_URL="https://cas.test", CAS_AFTER_LOGIN_WEB_URL="https://app.test/#/overview",
                   CAS_SERVER_INTERNAL_URL="https://private.test", CAS_VALIDATE_TIMEOUT=8,
                   CAS_APP_KEY="video", CAS_APP_SECRET="secret")
    return CasPlugin.from_config({**options, **extra}, Mock())


def reply(cas, status=200, **fields):
    row = dict(userId="id", username="bob", displayName="Bob", status="active", phone="private")
    data = dict(items=[row], page=1, page_size=20, has_more=False)
    data.update(fields)
    resp = Mock(status=status, headers={"Retry-After": "5"})
    resp.read.return_value = json.dumps(dict(code=0, data=data)).encode()
    cas.client.pool.request = Mock(return_value=resp)
    return resp


def test_config_and_directory():
    cas = plugin()
    assert cas.client.login("nonce").startswith("https://cas.test/cas/login")
    assert cas.client.service("nonce") == "https://app.test/cas/callback?state=nonce"
    assert cas.home == "/#/overview"
    cas.users.bind.assert_called_once_with("https://cas.test")
    resp = reply(cas)
    user = cas.directory.search_users("bo").items[0]
    assert user.username == "bob" and "private" not in repr(user)
    args, kw = cas.client.pool.request.call_args
    assert args == ("POST", "https://private.test/cas/directory/users/search")
    assert kw["json"]["app_code"] == "video" and kw["json"]["app_secret"] == "secret"
    assert kw["redirect"] is False and kw["retries"] is False and kw["timeout"].read_timeout == 8
    resp.release_conn.assert_called_once()
    assert cas.directory.get_by_user_id("id") == user
    assert cas.directory.get_by_username("Bob") == user
    reply(cas, items=[])
    assert cas.directory.get_by_user_id("missing") is None


def test_validate_uses_backend():
    cas = plugin()
    resp = reply(cas)
    resp.read.return_value = b'{"code":0,"data":{"status":"ok"}}'
    cas.client.check()
    assert cas.client.pool.request.call_args.args[1] == "https://private.test/api/health"


@pytest.mark.parametrize("opts", [
    {"CAS_SERVER_INTERNAL_URL": "http://private.test"}, {"CAS_VALIDATE_TIMEOUT": False},
    {"CAS_AFTER_LOGIN_WEB_URL": "https://app.test//other"}, {"CAS_VALIDATE_TIMEOUT": -3},
    {"CAS_AFTER_LOGIN_WEB_URL": "https://app.test/#/a?b"}, {"CAS_SERVER_URL": ""},
])
def test_invalid_config(opts):
    with pytest.raises(ValueError):
        plugin(**opts)


@pytest.mark.parametrize("params", [{"keyword":"a"}, {"user_id":"id", "keyword":"bo"}, {"page":0, "keyword":"bo"}])
def test_invalid_query(params):
    with pytest.raises(ValueError):
        plugin().directory.search_users(**params)


@pytest.mark.parametrize("status", [302, 403, 429, 500])
def test_errors(status):
    cas = plugin()
    resp = reply(cas, status)
    with pytest.raises(CasDirectoryError) as exc:
        cas.directory.search_users("bo")
    assert "secret" not in str(exc.value)
    if status == 429:
        assert exc.value.retry_after == 5
    resp.release_conn.assert_called_once()


def test_recheck():
    cas = plugin()
    reply(cas)
    with pytest.raises(CasDirectoryError):
        cas.directory.get_by_user_id("another")
    reply(cas, page=2)
    with pytest.raises(CasDirectoryError):
        cas.directory.search_users("bo")
    with pytest.raises(CasDirectoryError):
        plugin(CAS_APP_SECRET="").directory.search_users("bo")
