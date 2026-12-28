"""expcode connector: reach an expcode server through an SSH tunnel, and use it in your browser.

    ./client.sh --setup NAME --ssh you@host    once: check SSH, store your token, save NAME
    ./client.sh NAME                           every day: tunnel, browser; Ctrl-C quits
    ./client.sh --server URL --token-file F    no profile: a server you can reach directly
    ./client.sh --setup NAME --ssh you@host --explatform
                                               expcode as an app on explatform (port 8790,
                                               /apps/expcode, a platform personal token)
    ./client.sh --stop                         stop every connector running on this machine

Starting a connector stops the ones already running (any profile, and their SSH tunnels) once
it has reached its server, so the newest is the only one; --keep-others runs it beside them
instead, on the next free port.

It holds no page of its own. Everything (the page, the API, run results) comes from the server,
with `Authorization: Bearer <your token>` added, so you get exactly what your account is meant
to get. With `--ssh`, the server is reached through an SSH tunnel this program opens and closes
(and re-opens when it drops, e.g. after a VPN reconnect); the server needs no open port.

THE CONNECTOR HOLDS YOUR TOKEN, so it listens on loopback only, answers only to loopback Host
names (DNS rebinding), and refuses a state-changing request from another site or a sandboxed
frame. Anyone who can connect to it on this machine acts as you: on a shared machine, don't
run it.

Profiles live in ~/.config/expcode-client/ (EXPCODE_CLIENT_HOME): NAME.json (where the server
is) and NAME.token (your token, mode 600). `--setup` can be run any number of times: it checks
everything again, asks for a token only when it has none that the server accepts, and writes a
file only when its content changes (atomically: an interrupted setup leaves the old one).

EXPCODE ON EXPLATFORM. When expcode runs as an app on explatform, the server is the platform's
gateway and expcode lives under an app path (/apps/expcode): the profile's "path". `--setup`
finds it by itself (the gateway's /healthz says it is explatform); `--explatform` also makes the
remote port default to the platform's (8790). The token is the person's platform personal token
(their Account page). Requests already under the app path are forwarded as they are (the page
writes its links with the prefix); the platform's own files the page needs (/shell.js,
/static/, /api/shell, /api/me, /files/ for signed visualizer links, /account, /admin) go to the
gateway's root; everything else is sent under the app path.

Standard library only; Python 3.9+.
"""
import argparse
import getpass
import http.client
import json
import logging
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

log = logging.getLogger("expcode.client")

PREFIX = "/api/v1"
DEFAULT_PORT = 8766
REMOTE_PORT = 8765
PLATFORM_PORT = 8790                #: explatform's gateway (--explatform)
APP_PATH = "/apps/expcode"          #: expcode's path on explatform
#: On explatform: the platform's own paths the page needs, forwarded to the gateway's root.
PLATFORM_ROOT = ("/shell.js", "/static/", "/api/shell", "/api/me", "/files/", "/account", "/admin")
TIMEOUT = 60
MAX_BODY = 1024 * 1024
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
LOOPBACK_NAMES = ("localhost", "127.0.0.1", "::1")
#: Response headers the server's answer keeps (Content-Type, Cache-Control and the CSP are
#: passed separately; Set-Cookie and HSTS never are).
PASS_HEADERS = ("X-Next-Offset", "X-Log-Complete", "Allow")
ERROR_CODES = {400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found",
               411: "length_required", 413: "too_large", 421: "misdirected", 500: "internal",
               502: "bad_gateway"}

CSP_PAGE = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self' data:; worker-src 'self' blob:; "
            "frame-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'")

REFUSED_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>expcode: not signed in</title><style>body{font:15px/1.5 system-ui,sans-serif;
max-width:34em;margin:10vh auto;padding:0 16px}code{background:#8882;padding:0 4px}</style>
</head><body><div><h1>expcode</h1>
<p>The expcode server at <code>%s</code> refused this client's token.</p>
<p>It may have been revoked or replaced. Run <code>./client.sh --setup %s</code>
again (it asks for a new token only if needed), then restart the connector.</p>
<p><a href="/">Try again</a></p></div></body></html>"""


class ApiError(Exception):
    def __init__(self, status, message, code=None):
        Exception.__init__(self, message)
        self.status, self.code = status, code or ERROR_CODES.get(status, "error")

    def body(self):
        return {"error": {"code": self.code, "message": str(self), "field": None}}


def is_loopback(host):
    return host in LOOPBACK_NAMES or host.startswith("127.")


# --------------------------------------------------------------------- remote
class Remote(object):
    """The server: where it is, the token, and one kept-alive connection per thread."""

    def __init__(self, url, token=None):
        u = urlparse(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("--server must be an http:// or https:// URL, not %r" % url)
        self.url = url.rstrip("/")
        self.scheme, self.host, self.base = u.scheme, u.hostname, u.path.rstrip("/")
        self.port = u.port or (443 if u.scheme == "https" else 80)
        self.netloc = u.netloc
        self.token = token
        self._local = threading.local()

    def _conn(self):
        c = getattr(self._local, "conn", None)
        if c is None:
            if self.scheme == "https":
                c = http.client.HTTPSConnection(self.host, self.port, timeout=TIMEOUT,
                                                context=ssl.create_default_context())
            else:
                c = http.client.HTTPConnection(self.host, self.port, timeout=TIMEOUT)
            self._local.conn = c
        return c

    def _drop(self):
        c = getattr(self._local, "conn", None)
        self._local.conn = None
        if c is not None:
            c.close()

    def target(self, path):
        """The path to send for one the browser asked for. Standalone (no app path): as is.
        On explatform: already under the app path (the page's own links) or one of the
        platform's paths -> as is (the gateway's root); anything else -> under the app path."""
        if not self.base:
            return path
        bare = path.split("?", 1)[0]
        if bare == self.base or bare.startswith(self.base + "/"):
            return path
        if any(bare == r or (r.endswith("/") and bare.startswith(r)) or bare == r.rstrip("/")
               or bare.startswith(r + "?") for r in PLATFORM_ROOT):
            return path
        return self.base + path

    def request(self, method, path, body=None, content_type=None, raw=False):
        """-> (status, headers, body bytes). `path` goes under the app path unless `raw` (a path
        from the gateway's root). Raises OSError / HTTPException when the server cannot be
        reached. A GET is retried once on a connection that went stale."""
        headers = {"Host": self.netloc, "Accept": "application/json, text/plain, */*",
                   "User-Agent": "expcode-client"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        if body is not None:
            headers["Content-Type"] = content_type or "application/json"
        for attempt in (0, 1):
            c = self._conn()
            try:
                c.request(method, path if raw else self.base + path, body=body, headers=headers)
                r = c.getresponse()
                data = r.read()
                if r.getheader("Connection", "").lower() == "close":
                    self._drop()
                return r.status, r.headers, data
            except (OSError, http.client.HTTPException):
                self._drop()
                if attempt or method not in ("GET", "HEAD"):
                    raise

    def json(self, path):
        st, _, data = self.request("GET", path)
        try:
            return st, json.loads(data)
        except ValueError:
            return st, None


def is_platform(health):
    """explatform's /healthz (not expcode's): it reports its database and scheduler."""
    return isinstance(health, dict) and "db" in health and "scheduler" in health


def root_health(remote):
    """The /healthz at the server's root (the gateway's on explatform) -> (status, json or None)."""
    st, _, data = remote.request("GET", "/healthz", raw=True)
    try:
        return st, json.loads(data)
    except ValueError:
        return st, None


def check_server(remote):
    """Reach the server and sign in with the token. -> ([problems], session dict or None)."""
    try:
        if remote.base:             # on explatform: the gateway's health, unauthenticated
            st, js = root_health(remote)
            if st != 200 or not is_platform(js):
                return ["%s answered %s at /healthz: is that explatform (its gateway port, e.g. "
                        "%d)?" % (remote.url, st, PLATFORM_PORT)], None
        else:
            st, _, _ = remote.request("GET", "/healthz")
            if st != 200:
                return ["%s/healthz answered %s: is that an expcode server?" % (remote.url, st)], None
    except (OSError, http.client.HTTPException) as e:
        return ["cannot reach %s: %s" % (remote.url, e)], None
    try:
        st, js = remote.json(PREFIX + "/session")
    except (OSError, http.client.HTTPException) as e:
        return ["cannot reach %s: %s" % (remote.url, e)], None
    if st == 401 or (remote.base and not remote.token and st in (302, 303, 404)):
        return ["the server refused the token" if remote.token else
                "the server asks for a token"], None
    if st == 404 and remote.base:   # the platform answers 404 for an app you have no role on
        return ["your platform account has no access to expcode (or the token is not a platform "
                "personal token): ask the platform's admin to grant it"], None
    if st == 404:
        return ["%s has no %s: it is an older expcode; tell its admin" % (remote.url, PREFIX)], None
    if st != 200 or not isinstance(js, dict):
        return ["%s answered %s when signing in" % (remote.url, st)], None
    return [], js


def who(session):
    """'alice (internal)' from a session."""
    if not session or not session.get("user"):
        return "the server"
    return "%s (%s)" % (session["user"], session.get("tier") or "?")


# ----------------------------------------------------------------- the proxy
class Handler(BaseHTTPRequestHandler):
    server_version = "expcode-client"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30
    app = None                                      # set by make_proxy

    def log_message(self, fmt, *args):
        log.debug("%s %s", self.address_string(), fmt % args)

    def _headers(self, code, ctype, length, extra=None, csp=CSP_PAGE, cache="no-store"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        if csp:
            self.send_header("Content-Security-Policy", csp)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def send(self, code, body, ctype="application/json; charset=utf-8", **kw):
        data = body if isinstance(body, bytes) else (
            json.dumps(body).encode("utf-8") if ctype.startswith("application/json")
            else body.encode("utf-8"))
        self._headers(code, ctype, len(data), **kw)
        if self.command != "HEAD":
            self.wfile.write(data)

    def error(self, status, message, code=None):
        self.send(status, ApiError(status, message, code).body())

    def redirect(self, location):
        self.send(303, b"", ctype="text/plain", extra={"Location": location})

    def host_ok(self):
        """DNS rebinding: a page on evil.example resolving to 127.0.0.1 arrives with its own
        Host. Only loopback names are answered."""
        host = (self.headers.get("Host") or "").strip().lower()
        name = host.rsplit(":", 1)[0] if not host.startswith("[") else host.split("]")[0] + "]"
        return name.strip("[]") in LOOPBACK_NAMES

    def same_origin(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True
        if origin == "null":            # Referrer-Policy: no-referrer form posts; never a frame
            return self.headers.get("Sec-Fetch-Site") == "same-origin"
        return urlparse(origin).netloc == (self.headers.get("Host") or "")

    def body(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            raise ApiError(411, "send a Content-Length, not a chunked body")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "Content-Length is not a number")
        if n < 0 or n > MAX_BODY:
            raise ApiError(413 if n > 0 else 400, "bad request size")
        return self.rfile.read(n) if n else b""

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self._guard(self._get)

    # Every method the page sends is forwarded: POST, PATCH (renames, a file's settings) and
    # DELETE (Delete… and the Trash, expcode#102). Without a do_<METHOD> BaseHTTPRequestHandler
    # answers 501 "Unsupported method" itself and the server never sees the request.
    def do_POST(self):
        self._guard(self._post)

    do_PUT = do_PATCH = do_DELETE = do_POST

    def _guard(self, fn):
        if not self.host_ok():
            return self.error(421, "this client does not answer to that host name")
        try:
            fn(urlparse(self.path))
        except ApiError as e:
            self.error(e.status, str(e), e.code)
        except (ConnectionError, socket.timeout):
            self.close_connection = True
        except Exception:                                            # noqa: BLE001
            log.exception("unhandled error on %s %s", self.command, self.path)
            try:
                self.error(500, "internal error (see the client's output)")
            except Exception:                                        # noqa: BLE001
                self.close_connection = True

    def _rel(self, p):
        """The path without the app path (on explatform the page asks with the prefix)."""
        base = self.app.remote.base
        return p[len(base):] or "/" if base and (p == base or p.startswith(base + "/")) else p

    def _get(self, u):
        p, app = u.path, self.app
        if p == "/healthz":
            return self.send(200, {"ok": True, "client": True, "name": app.name})
        if self._rel(p) == PREFIX + "/session":
            # signed in by the connector's token: the page shows no Sign out
            st, js = self._remote_json(PREFIX + "/session")
            if st != 200 or not isinstance(js, dict):
                msg = ((js or {}).get("error") or {}).get("message") if isinstance(js, dict) else None
                return self.error(st if st >= 400 else 502, msg or "the server refused")
            js["auth"] = False
            return self.send(200, js)
        return self.forward(u)

    def _post(self, u):
        """A state-changing request (POST, PUT, PATCH, DELETE): same-origin only."""
        p = u.path
        if not self.same_origin():
            return self.error(403, "cross-origin request refused")
        if self._rel(p) in ("/login", "/logout") or p in ("/login", "/logout"):
            self.body()
            return self.redirect("/")
        return self.forward(u)

    def _remote_json(self, path):
        try:
            return self.app.remote.json(path)
        except (OSError, http.client.HTTPException) as e:
            raise ApiError(502, "the expcode server did not answer (%s)%s"
                           % (e, self.app.hint))

    def forward(self, u):
        body = None
        if self.command not in ("GET", "HEAD"):
            body = self.body()
            if not body and self.command != "POST":
                body = None             # a DELETE with no body is sent without one
        path = self.app.remote.target(u.path + ("?" + u.query if u.query else ""))
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip() or None
        try:
            st, h, data = self.app.remote.request(self.command, path, body, ctype, raw=True)
        except (OSError, http.client.HTTPException) as e:
            log.warning("%s %s: %s", self.command, u.path, e)
            raise ApiError(502, "the expcode server did not answer (%s)%s" % (e, self.app.hint))
        if st in (301, 302, 303, 307, 308):
            loc = h.get("Location") or ""
            if urlparse(loc).path == "/login":       # the token no longer signs in
                esc = lambda v: v.replace("&", "&amp;").replace("<", "&lt;")    # noqa: E731
                return self.send(200, REFUSED_PAGE % (esc(self.app.remote.url),
                                                      esc(self.app.name or "NAME")),
                                 ctype="text/html; charset=utf-8")
            if urlparse(loc).netloc:                  # never send the browser to another host
                raise ApiError(502, "the server redirected to %s: is the server URL right?" % loc)
            return self.send(st, b"", ctype="text/plain", extra={"Location": loc})
        self.send(st, data, ctype=h.get("Content-Type") or "application/octet-stream",
                  csp=h.get("Content-Security-Policy"), cache=h.get("Cache-Control") or "no-store",
                  extra={k: h[k] for k in PASS_HEADERS if h.get(k)})


class Proxy(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False         # a second client on the same port must fail, not share it

    def handle_error(self, request, client_address):
        log.debug("connection error from %s", client_address, exc_info=sys.exc_info())


class ProxyApp(object):
    def __init__(self, remote, name=None, hint=""):
        self.remote, self.name, self.hint = remote, name, hint


def make_proxy(remote, host="127.0.0.1", port=DEFAULT_PORT, name=None, hint=""):
    if not is_loopback(host):
        raise ValueError("the client listens on loopback only (it adds your token to what it "
                         "forwards); got --host %s" % host)
    handler = type("BoundHandler", (Handler,), {"app": ProxyApp(remote, name, hint)})
    Proxy.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
    return Proxy((host, port), handler)


# ------------------------------------------------------------------ SSH tunnel
def ssh_problem(target, stderr):
    """An SSH failure, in words a person can act on."""
    lines = [l for l in (stderr or "").splitlines()
             if l.strip() and not l.startswith("** ") and "post-quantum" not in l]
    text = "\n".join(lines)
    host = target.split("@")[-1]
    if "Could not resolve hostname" in text:
        return ("cannot find the host %s. Is the VPN connected? If it is, check the name "
                "(--ssh you@host, as your admin gave it)" % host)
    if re.search(r"timed out|No route to host|Network is unreachable", text):
        return "cannot reach %s (timed out). Is the VPN connected?" % host
    if "Host key verification failed" in text:
        return ("SSH doesn't know %s's host key yet. Run `ssh %s` once, check and accept the "
                "key, then run this again" % (host, target))
    if "Permission denied" in text:
        return ("%s refused your SSH login. Check that `ssh %s` works without a password "
                "prompt (your key, loaded in ssh-agent if it has a passphrase); if your user "
                "name there differs, use --ssh you@%s" % (host, target, host))
    if "Connection refused" in text:
        return "%s refused the connection on its SSH port" % host
    if "forwarding" in text.lower():
        return "SSH could not forward the port: %s" % (lines[-1] if lines else text)
    return "ssh %s failed: %s" % (target, lines[-1] if lines else "(no message)")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Tunnel(object):
    """`ssh -N -L 127.0.0.1:<local>:127.0.0.1:<remote_port> target`, re-opened if it drops."""

    def __init__(self, target, remote_port, ssh="ssh"):
        self.target, self.remote_port, self.ssh = target, remote_port, ssh
        self.port = free_port()
        self.proc = None
        self._closing = threading.Event()
        self._err = []

    def _spawn(self):
        argv = [self.ssh, "-N", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
                "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=20",
                "-o", "ServerAliveCountMax=3",
                "-L", "127.0.0.1:%d:127.0.0.1:%d" % (self.port, self.remote_port), self.target]
        self._err = []
        self.proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE, text=True, start_new_session=True)
        proc, err = self.proc, self._err
        threading.Thread(target=lambda: err.extend(proc.stderr), daemon=True).start()

    def open(self, wait=30):
        """Start it and wait for the port. Raises RuntimeError naming the problem."""
        self._spawn()
        end = time.time() + wait
        while time.time() < end:
            if self.proc.poll() is not None:
                time.sleep(0.2)                       # let the reader thread collect stderr
                raise RuntimeError(ssh_problem(self.target, "".join(self._err)))
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return self.port
            except OSError:
                time.sleep(0.2)
        self.proc.terminate()                         # this attempt only; keep_open may retry
        raise RuntimeError("the SSH tunnel to %s did not come up in %ds" % (self.target, wait))

    def keep_open(self):
        """In a thread: when the tunnel drops (a VPN blip), say so and re-open it."""
        def loop():
            while not self._closing.is_set():
                self.proc.wait()
                if self._closing.is_set():
                    return
                why = "".join(self._err).strip()
                log.warning("the SSH tunnel to %s closed%s; reconnecting...", self.target,
                            ": " + ssh_problem(self.target, why) if why else "")
                while not self._closing.wait(5):
                    try:
                        self.open(wait=30)
                        log.info("the SSH tunnel to %s is back", self.target)
                        break
                    except RuntimeError as e:
                        log.warning("still no tunnel: %s", e)
        threading.Thread(target=loop, daemon=True).start()

    def close(self):
        self._closing.set()
        p = self.proc
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()


# ------------------------------------------------------------- housekeeping
#: How a connector's own SSH tunnel looks in `ps` (Tunnel._spawn): specific enough that no other
#: ssh of the user's matches.
TUNNEL_SIGNATURE = "-o BatchMode=yes -o ExitOnForwardFailure=yes -o ConnectTimeout=15 " \
                   "-o ServerAliveInterval=20"


def _processes():
    """[(pid, ppid, command)] of this user's processes."""
    try:
        out = subprocess.run(["ps", "-o", "pid=,ppid=,command=", "-U", str(os.getuid())],
                             capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    procs = []
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            procs.append((int(parts[0]), int(parts[1]), parts[2]))
    return procs


def connectors(match=None):
    """[(pid, profile or None, command)] of the expcode connectors running for this user, this
    one excepted: any version, started through client.sh or directly. `match` (a substring of
    the command line) narrows it (the tests' stand-ins)."""
    me = {os.getpid(), os.getppid()}
    out = []
    for pid, _, cmd in _processes():
        if pid in me or (match is not None and match not in cmd):
            continue
        args = _connector_args(cmd)
        if args is None or "--stop" in args or "--setup" in args:
            continue
        name = next((x for x in args if not x.startswith("-")), None)
        out.append((pid, name, cmd))
    return out


def _connector_args(cmd):
    """The arguments after expcode_client.py if `cmd` is a Python interpreter running it (and not,
    say, a shell whose command line mentions it), else None."""
    words = cmd.split()
    if not words or not os.path.basename(words[0]).lower().startswith("python"):
        return None
    i = 1
    while i < len(words) and words[i].startswith("-"):              # python3 -u -X ... script
        i += 1
    if i >= len(words) or os.path.basename(words[i]) != "expcode_client.py":
        return None
    return words[i + 1:]


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def stop_connectors(grace=5.0, match=None):
    """Stop every other connector (SIGTERM: each closes its own tunnel; SIGKILL after `grace`
    seconds), then any tunnel a killed one left behind. -> [(pid, profile)] stopped."""
    found = connectors(match)
    for pid, _, _ in found:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    end = time.time() + grace
    while time.time() < end and any(_alive(pid) for pid, _, _ in found):
        time.sleep(0.1)
    for pid, _, _ in found:
        if _alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    # a tunnel whose connector is gone (killed hard, or an old version): ours by its signature
    live = {pid for pid, _, _ in _processes()}
    mine, gone = os.getpid(), {p for p, _, _ in found}
    strays = [pid for pid, ppid, cmd in _processes()
              if cmd.startswith("ssh ") and TUNNEL_SIGNATURE in cmd and ppid != mine and
              (ppid == 1 or ppid not in live or ppid in gone)]
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in strays:
            try:
                os.kill(pid, sig)
            except OSError:
                pass
        end = time.time() + 2
        while time.time() < end and any(_alive(pid) for pid in strays):
            time.sleep(0.1)
        strays = [pid for pid in strays if _alive(pid)]
        if not strays:
            break
    return [(pid, name) for pid, name, _ in found]


def say_stopped(stopped):
    if stopped:
        names = ", ".join(sorted({n or "--server" for _, n in stopped}))
        log.info("stopped %d running connector%s (%s)", len(stopped),
                 "" if len(stopped) == 1 else "s", names)


# -------------------------------------------------------------------- profiles
def home():
    return os.path.expanduser(os.environ.get("EXPCODE_CLIENT_HOME") or "~/.config/expcode-client")


def profile_paths(name):
    return os.path.join(home(), name + ".json"), os.path.join(home(), name + ".token")


def profiles():
    try:
        return sorted(f[:-5] for f in os.listdir(home()) if f.endswith(".json"))
    except FileNotFoundError:
        return []


def load_profile(name):
    path, tok = profile_paths(name)
    with open(path, encoding="utf-8") as f:
        prof = json.load(f)
    prof["token"] = read_token(tok)
    return prof


def read_token(path):
    path = os.path.expanduser(path)
    st = os.stat(path)
    if st.st_mode & 0o077:
        raise ValueError("%s is readable by others (chmod 600 it)" % path)
    with open(path, encoding="utf-8") as f:
        t = f.read().strip()
    if not t:
        raise ValueError("%s is empty" % path)
    return t


def write_if_changed(path, text):
    """-> True if written. Atomic (temp file + rename), mode 600."""
    try:
        with open(path, encoding="utf-8") as f:
            if f.read() == text:
                if os.stat(path).st_mode & 0o077:
                    os.chmod(path, 0o600)
                return False
    except FileNotFoundError:
        pass
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = "%s.%d.tmp" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)
    return True


def connect(prof):
    """-> (Remote without token, Tunnel or None). Raises RuntimeError."""
    if prof.get("ssh"):
        t = Tunnel(prof["ssh"], int(prof.get("remote_port") or REMOTE_PORT))
        t.open()
        return Remote("http://127.0.0.1:%d%s" % (t.port, prof.get("path") or "")), t
    return Remote(prof["server"]), None


# ----------------------------------------------------------------------- setup
def say(ok, msg):
    print(("  ✓ " if ok else "  ✗ ") + msg, flush=True)


def setup(a):
    name = a.setup
    if not NAME_RE.match(name):
        print("setup: a name is letters, digits, . _ - (got %r)" % name, file=sys.stderr)
        return 2
    path, tok_path = profile_paths(name)
    old = {}
    try:
        with open(path, encoding="utf-8") as f:
            old = json.load(f)
    except (OSError, ValueError):
        pass
    default_port = PLATFORM_PORT if a.explatform else REMOTE_PORT
    prof = {"ssh": None, "server": None, "remote_port": default_port,
            "path": a.app_path if a.app_path is not None else old.get("path", "")}
    if a.server:
        prof["server"] = a.server
    elif a.ssh or old.get("ssh") or not old.get("server"):
        prof["ssh"] = a.ssh or old.get("ssh") or name
        prof["remote_port"] = (a.remote_port or (PLATFORM_PORT if a.explatform else None)
                               or old.get("remote_port") or REMOTE_PORT)
    else:
        prof["server"] = old["server"]
    print("Setting up %s (%s)%s" % (name, "ssh " + prof["ssh"] if prof["ssh"] else prof["server"],
                                    ", checking it again" if old else ""))

    try:
        remote, tunnel = connect(prof)
    except (RuntimeError, ValueError) as e:
        say(False, str(e))
        return 2
    try:
        say(True, "reached the server" + (" through SSH as %s" % prof["ssh"] if tunnel else ""))
        if prof["ssh"] and a.app_path is None and not remote.base:
            try:                    # explatform's gateway? then expcode is under its app path
                st, js = root_health(remote)
            except (OSError, http.client.HTTPException):
                st, js = None, None
            if st == 200 and is_platform(js):
                prof["path"] = APP_PATH
                remote.base = APP_PATH
                remote.url += APP_PATH
                say(True, "it is explatform: expcode is at %s (sign in with your platform "
                    "personal token, from its Account page)" % APP_PATH)
        if problems and not problems[0].startswith("the server asks for a token"):
            say(False, problems[0])
            return 2
        signed_in = {}

        def accepted(token):
            remote.token = token
            problems, session = check_server(remote)
            signed_in["session"] = session
            return problems

        token = None
        if not a.new_token:
            try:
                token = read_token(tok_path)
            except FileNotFoundError:
                pass
            except ValueError as e:
                say(False, "%s; asking for the token again" % e)
            if token is not None:
                p = accepted(token)
                if not p:
                    say(True, "your saved token still works: you are %s" % who(signed_in["session"]))
                else:
                    say(False, "your saved token was refused (%s); asking for a new one" % p[0])
                    token = None
        if token is None:
            token = ask_token(a, accepted)
            if token is None:
                return 2
            say(True, "the server accepted the token: you are %s" % who(signed_in["session"]))
        changed = write_if_changed(tok_path, token + "\n")
        changed |= write_if_changed(path, json.dumps(prof, indent=1, sort_keys=True) + "\n")
        say(True, "profile %s" % ("saved in " + home() if changed else "unchanged"))
    finally:
        if tunnel:
            tunnel.close()
    print("\nReady. Start it with:\n\n    ./client.sh %s\n" % name)
    return 0


def ask_token(a, accepted):
    """The token from --token-file, stdin (not a terminal), or a prompt (3 tries)."""
    if a.token_file:
        sources = [lambda: read_token(a.token_file)]
    elif not sys.stdin.isatty():
        sources = [lambda: sys.stdin.readline().strip()]
    else:
        print("  Paste your token (it isn't shown as you type): the one your server's admin sent "
              "you,\n  or on explatform a personal token you made on its Account page.")
        sources = [lambda: getpass.getpass("  token: ").strip()] * 3
    for get in sources:
        try:
            t = get()
        except (OSError, ValueError, EOFError) as e:
            say(False, str(e))
            return None
        if not t:
            say(False, "no token given")
            continue
        p = accepted(t)
        if not p:
            return t
        say(False, p[0])
    return None


# ------------------------------------------------------------------------ run
def running_connector(port):
    """The profile name of the expcode connector on 127.0.0.1:port ("" for one started with
    --server), or None if what holds the port is not a connector."""
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        c.request("GET", "/healthz", headers={"Host": "127.0.0.1:%d" % port})
        r = c.getresponse()
        js = json.loads(r.read())
        if r.status == 200 and js.get("client") is True:
            return js.get("name") or ""
    except (OSError, ValueError, http.client.HTTPException, AttributeError):
        pass
    return None


def listen(a, remote, name, hint):
    """The proxy on --port; when that is taken by ANOTHER profile's connector (or anything else)
    and --port was not given, on the next free port. -> (httpd, None) or (None, url of this same
    profile's running connector)."""
    port = a.port or DEFAULT_PORT
    tries = [port] if a.port else range(port, port + 20)
    for p in tries:
        try:
            httpd = make_proxy(remote, a.host, p, name, hint=hint)
            if p != port:
                held = running_connector(port)
                log.info("port %d is taken by %s; using %d", port, "another program" if held is None
                         else "the %s connector" % (held or "--server"), p)
            return httpd, None
        except OSError:
            other = running_connector(p)
            if other is not None and other == (name or ""):
                return None, "http://127.0.0.1:%d" % p       # this profile is already up there
            if a.port:
                raise
    raise OSError("no free port in %d-%d" % (port, port + 19))


def serve(a, remote, tunnel=None, name=None):
    problems, session = check_server(remote)
    if problems:
        if name and "token" in problems[0]:
            problems[0] += ": run ./client.sh --setup %s again" % name
        log.error("refusing to start:\n  - %s", "\n  - ".join(problems))
        return 2
    if not getattr(a, "keep_others", False):
        # only now: a connector that can't reach its server leaves the running ones alone
        say_stopped(stop_connectors())
    try:
        httpd, running = listen(a, remote, name, " (is the VPN connected?)" if tunnel else "")
    except OSError as e:
        other = running_connector(a.port) if a.port else None
        log.error("cannot listen on %s:%s: %s%s", a.host, a.port or DEFAULT_PORT, e,
                  " (the %s connector has it: pick another --port)" % (other or "--server")
                  if other is not None else " (another program has it: --port N)")
        return 2
    except ValueError as e:
        log.error("%s", e)
        return 2
    if running is not None:
        print("the %s connector is already running at %s%s" % (
            name or "--server", running, "; opening it" if not a.no_browser else ""))
        if not a.no_browser:
            webbrowser.open(running)
        return 0

    def on_signal(signum, _frame):
        threading.Thread(target=httpd.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    if tunnel:
        tunnel.keep_open()
    url = "http://%s:%d" % (a.host if ":" not in a.host else "[%s]" % a.host, httpd.server_address[1])
    log.info("expcode: open %s (the server %s, signed in as %s). Ctrl-C quits.", url,
             "through ssh %s" % tunnel.target if tunnel else "at " + remote.url, who(session))
    if not a.no_browser:
        threading.Timer(0.5, webbrowser.open, (url,)).start()
    try:
        httpd.serve_forever(poll_interval=0.5)
    finally:
        httpd.server_close()
        if tunnel:
            tunnel.close()
        log.info("stopped")
    return 0


def parse(argv):
    ap = argparse.ArgumentParser(
        prog="./client.sh",
        description="Use an expcode server in your browser, through an SSH tunnel.",
        epilog="Once: ./client.sh --setup NAME --ssh you@host. Then: ./client.sh NAME.")
    ap.add_argument("name", nargs="?", help="a server you set up (the only one, if omitted)")
    ap.add_argument("--setup", metavar="NAME",
                    help="check the server, store your token, save it as NAME (safe to repeat)")
    ap.add_argument("--ssh", metavar="[USER@]HOST",
                    help="with --setup: reach the server through SSH to HOST (default: NAME)")
    ap.add_argument("--remote-port", type=int,
                    help="with --ssh: the server's port on that host (default %d)" % REMOTE_PORT)
    ap.add_argument("--explatform", action="store_true",
                    help="with --setup: expcode runs as an app on explatform (remote port "
                         "default %d, app path %s; found by itself otherwise)" % (PLATFORM_PORT, APP_PATH))
    ap.add_argument("--app-path", metavar="PATH",
                    help="with --setup: expcode's path on the server (explatform: %s; '' for "
                         "a standalone expcode)" % APP_PATH)
    ap.add_argument("--new-token", action="store_true",
                    help="with --setup: ask for a token even if the saved one works")
    ap.add_argument("--server", default=os.environ.get("EXPCODE_SERVER"),
                    help="a server URL you reach directly, e.g. https://expcode.example.com")
    ap.add_argument("--token-file", default=os.environ.get("EXPCODE_TOKEN_FILE"),
                    help="your token, in a file only you can read")
    ap.add_argument("--host", default="127.0.0.1", help="loopback only (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=None,
                    help="the page's port (default %d, or the next free one when another "
                         "profile's connector has it)" % DEFAULT_PORT)
    ap.add_argument("--no-browser", action="store_true", help="don't open a browser")
    ap.add_argument("--stop", action="store_true",
                    help="stop every expcode connector running on this machine, and exit")
    ap.add_argument("--keep-others", action="store_true",
                    help="leave the connectors already running alone (by default starting one "
                         "stops them), e.g. to compare two accounts side by side")
    ap.add_argument("--log-level", default="INFO", choices=("DEBUG", "INFO", "WARNING", "ERROR"))
    return ap.parse_args(argv)


def main(argv=None):
    a = parse(sys.argv[1:] if argv is None else argv)
    logging.basicConfig(level=a.log_level, format="%(asctime)s %(levelname)-7s %(message)s",
                        datefmt="%H:%M:%S")
    if a.stop:
        stopped = stop_connectors()
        print("stopped %d connector%s%s" % (len(stopped), "" if len(stopped) == 1 else "s",
              (": " + ", ".join(sorted({n or "--server" for _, n in stopped}))) if stopped else
              " (none was running)"))
        return 0
    if a.setup:
        return setup(a)

    if a.server and not a.name:                       # direct: no profile
        try:
            token = read_token(a.token_file) if a.token_file else None
            remote = Remote(a.server, token)
        except (OSError, ValueError) as e:
            log.error("refusing to start: %s", e)
            return 2
        if remote.scheme == "http" and not is_loopback(remote.host):
            log.warning("%s is plain http: the token crosses the network in the clear (use https "
                        "or --ssh)", remote.url)
        return serve(a, remote)

    name = a.name
    if not name:
        have = profiles()
        if len(have) != 1:
            print("Name a server: %s" % (", ".join(have) if have else
                                          "none set up yet; run ./client.sh --setup NAME "
                                          "--ssh you@host first"), file=sys.stderr)
            return 2
        name = have[0]
    try:
        prof = load_profile(name)
    except FileNotFoundError:
        print("%s isn't set up: run ./client.sh --setup %s --ssh you@host" % (name, name),
              file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print("%s: %s; run ./client.sh --setup %s again" % (name, e, name), file=sys.stderr)
        return 2
    try:
        remote, tunnel = connect(prof)
    except (RuntimeError, ValueError) as e:
        log.error("%s", e)
        return 2
    remote.token = prof["token"]
    try:
        return serve(a, remote, tunnel, name)
    finally:
        if tunnel:
            tunnel.close()


if __name__ == "__main__":
    sys.exit(main())
