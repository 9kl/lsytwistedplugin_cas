"""Server-side lnwork_cas directory. Call in a worker, never on the reactor."""
from dataclasses import dataclass
import json
import urllib3


class CasDirectoryError(Exception):
    def __init__(self, status, message, retry_after=None):
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


@dataclass(frozen=True)
class CasDirectoryUser:
    user_id: str
    username: str
    display_name: str
    status: str


@dataclass(frozen=True)
class CasDirectoryPage:
    items: tuple[CasDirectoryUser, ...]
    page: int
    page_size: int
    has_more: bool


def _account(row, mode, value):
    uid, name, status = row["userId"], row["username"], row["status"]
    display = row.get("displayName") or name
    if (not all(isinstance(v, str) and v.strip() and v.isprintable() for v in (uid, name, display))
            or len(uid) > 32 or len(name) > 64 or status not in ("active", "disabled")
            or (mode == "keyword" and status != "active")
            or (mode == "userId" and uid != value)
            or (mode == "username" and name.lower() != value.lower())):
        raise ValueError
    # Discard any phone numbers and extra fields even with extended directory rights.
    return CasDirectoryUser(uid, name, display, status)


class CasDirectoryClient:
    def __init__(self, client, app_key, app_secret):
        self._client = client
        self._key = app_key
        self._secret = app_secret

    def search_users(self, keyword=None, *, username=None, user_id=None, page=1, page_size=20):
        if not all(isinstance(v, str) and v.strip() for v in (self._key, self._secret)):
            raise CasDirectoryError(503, "请配置 CAS_APP_KEY 和 CAS_APP_SECRET")
        criteria = {k: v for k, v in (("keyword", keyword), ("username", username),
                                       ("userId", user_id)) if v is not None}
        if len(criteria) != 1:
            raise ValueError("请指定一个查询条件")
        mode, value = criteria.popitem()
        if not isinstance(value, str) or not value.isprintable():
            raise ValueError("无效的查询条件")
        value = value.strip()
        if not (2 if mode == "keyword" else 1) <= len(value) <= {"keyword": 128, "username": 64, "userId": 32}[mode]:
            raise ValueError("查询条件长度无效")
        if (type(page) is not int or not 1 <= page <= 100 or type(page_size) is not int
                or not 1 <= page_size <= 50 or (mode != "keyword" and page != 1)):
            raise ValueError("目录分页参数无效")
        payload = {"app_code": self._key, "app_secret": self._secret, mode: value,
                   "page": page, "page_size": page_size}
        try:
            body = self._post(payload)
        except (urllib3.exceptions.HTTPError, OSError):
            raise CasDirectoryError(503, "CAS 人员目录暂不可用") from None
        try:
            result = json.loads(body)
            data = result["data"]
            rows, more = data["items"], data["has_more"]
            if (type(result["code"]) is not int or result["code"] != 0
                    or type(data["page"]) is not int or data["page"] != page
                    or type(data["page_size"]) is not int or data["page_size"] != page_size
                    or not isinstance(rows, list) or len(rows) > page_size or type(more) is not bool
                    or (mode != "keyword" and (len(rows) > 1 or more))):
                raise ValueError
            items = tuple(_account(row, mode, value) for row in rows)
        except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
            raise CasDirectoryError(502, "CAS 人员目录响应无效") from None
        return CasDirectoryPage(items, page, page_size, more)

    def _post(self, payload):
        client = self._client
        response = client.pool.request(
            "POST", client.backend + "/cas/directory/users/search", json=payload,
            redirect=False, retries=False, preload_content=False,
            timeout=urllib3.Timeout(connect=min(3, client.timeout), read=client.timeout))
        try:
            if response.status == 429:
                delay = response.headers.get("Retry-After", "")
                retry = int(delay) if delay.isdecimal() and len(delay) <= 9 else None
                raise CasDirectoryError(429, "CAS 目录查询过于频繁，请稍后重试", retry)
            if response.status in (400, 401, 403):
                raise CasDirectoryError(503, "CAS 拒绝目录查询，请检查应用凭据和目录权限")
            if response.status != 200:
                raise CasDirectoryError(502, "CAS 人员目录异常")
            body = response.read(131073)
            if len(body) > 131072:
                raise CasDirectoryError(502, "CAS 人员目录响应过大")
            return body
        finally:
            response.close()
            response.release_conn()

    def get_by_user_id(self, user_id):
        rows = self.search_users(user_id=user_id).items
        return rows[0] if rows else None

    def get_by_username(self, username):
        rows = self.search_users(username=username).items
        return rows[0] if rows else None
