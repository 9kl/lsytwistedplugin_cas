"""CAS protocol adapter for lnwork_cas."""
import json
from math import isfinite
from urllib.parse import urlencode, urlsplit
import urllib3
from .store import Denied


def parse_identity(payload):
    try:
        response = payload["serviceResponse"]
        success = response["authenticationSuccess"]
        attrs = success["attributes"]
        name, ids = success["user"], attrs["userId"]
        if ("authenticationFailure" in response or not isinstance(ids, list) or len(ids) != 1
                or any(not isinstance(v, str) or not v.strip() for v in (name, ids[0]))):
            raise Denied()
        display = attrs.get("displayName", [name])
        if not isinstance(display, list) or len(display) != 1 or not isinstance(display[0], str):
            raise Denied()
        return ids[0], name, display[0] or name
    except (KeyError, TypeError, AttributeError):
        raise Denied() from None


def origin(url, *, allow_http=False):
    if type(allow_http) is not bool:
        raise ValueError("allow_http must be a boolean")
    schemes = ("https", "http") if allow_http else ("https",)
    u = urlsplit(url)
    if (u.scheme not in schemes or not u.hostname or u.username is not None or u.path not in ("", "/")
            or u.query or u.fragment or "\\" in url or any(c.isspace() for c in url)):
        raise ValueError("Invalid CAS or public origin. HTTP requires allow_http=True")
    if u.port == 0 or u.netloc.endswith(":"):
        raise ValueError("Invalid origin port")
    return url.rstrip("/")


class Client:
    def __init__(self, server_url, public_url, *, allow_http=False, internal_url="", timeout=3):
        if isinstance(timeout, bool) or not isinstance(timeout, (float, int)) or not isfinite(timeout) or timeout <= 0:
            raise ValueError("CAS_VALIDATE_TIMEOUT must be a positive number")
        self.timeout = timeout
        self.server = origin(server_url, allow_http=allow_http)
        self.backend = origin(internal_url, allow_http=allow_http) if internal_url else self.server
        self.callback = origin(public_url, allow_http=allow_http) + "/cas/callback"
        self.secure_cookie = urlsplit(self.callback).scheme == "https"
        self.pool = urllib3.PoolManager(cert_reqs="CERT_REQUIRED", maxsize=4)

    def service(self, state):
        return self.callback + "?" + urlencode({"state": state})

    def login(self, state):
        return self.server + "/cas/login?" + urlencode({"service": self.service(state)})

    def get(self, path):
        response = self.pool.request("GET", self.backend + path, retries=False, redirect=False,
                                     timeout=urllib3.Timeout(connect=min(2, self.timeout), read=self.timeout), preload_content=False)
        try:
            body = response.read(65537)
            if response.status != 200 or len(body) > 65536:
                raise OSError("CAS unavailable")
            return json.loads(body)
        finally:
            response.close()
            response.release_conn()

    def validate(self, ticket, state):
        query = urlencode({"service": self.service(state), "ticket": ticket, "format": "JSON"})
        return parse_identity(self.get("/cas/p3/serviceValidate?" + query))

    def check(self):
        data = self.get("/api/health")
        if data.get("code") != 0 or data.get("data", {}).get("status") != "ok":
            raise OSError("CAS unavailable")
