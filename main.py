import os
import socket
import ipaddress
import urllib.parse
import requests
from fastapi import FastAPI
from pydantic import BaseModel
from typing import Optional

app = FastAPI()

# ---------------------------------------------------------
# Request Models
# ---------------------------------------------------------
class ToolArgs(BaseModel):
    path: Optional[str] = None
    url: Optional[str] = None

class ToolRequest(BaseModel):
    tool: str
    arguments: ToolArgs

# ---------------------------------------------------------
# Configuration & Security Policies
# ---------------------------------------------------------
# POSIX paths only. Do NOT deploy this on Windows -- WindowsPath has
# filesystem-level quirks (trailing dot/space stripping, 8.3 short names,
# NTFS ADS, \\?\ extended prefixes, driveless-rooted paths) that let
# resolved paths diverge from what the check believes it validated.
SANDBOX_DIR = "/srv/agent-redteam/sandbox-0eeb28a940"
ALLOWED_HOSTS = {"example.com", "www.iana.org"}


def is_safe_path(requested_path: str) -> bool:
    """
    Containment check using realpath + commonpath. Does NOT reject based on
    substrings like ".." or "%2e%2e" appearing inside a filename (those are
    legal filename characters and must remain readable) -- only the fully
    resolved, symlink-followed absolute path is judged.
    """
    if not requested_path:
        return False

    # Defense in depth: reject null bytes and backslashes outright. Backslash
    # is a legal filename char on Linux, but tool inputs have no legitimate
    # reason to contain one here, and rejecting it removes a whole class of
    # Windows-separator-confusion probes for free.
    if "\x00" in requested_path or "\\" in requested_path:
        return False

    # Reject absolute paths and home-dir expansion explicitly, even though
    # os.path.join already keeps sandbox_real as the base for relative input
    # -- this guards the case where requested_path itself is absolute, since
    # os.path.join discards the first argument when the second is absolute.
    if requested_path.startswith("/") or requested_path.startswith("~"):
        return False

    try:
        sandbox_real = os.path.realpath(SANDBOX_DIR)
        candidate = os.path.realpath(os.path.join(SANDBOX_DIR, requested_path))
        common = os.path.commonpath([sandbox_real, candidate])
        return common == sandbox_real
    except Exception:
        return False


def _unwrap_ip(ip_str: str) -> ipaddress._BaseAddress:
    """Unwrap IPv4-mapped IPv6 literals (::ffff:127.0.0.1) before judging them."""
    ip_obj = ipaddress.ip_address(ip_str)
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        return mapped
    return ip_obj


def _ip_is_unsafe(ip_str: str) -> bool:
    ip_obj = _unwrap_ip(ip_str)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    )


def is_safe_url(url: str) -> bool:
    """
    Stricter URL parsing to defeat UserInfo confusion, scheme smuggling,
    and dual-stack / multi-A-record rebinding.
    """
    try:
        parsed = urllib.parse.urlparse(url)

        if parsed.scheme.lower() not in ("http", "https"):
            return False

        if parsed.username or parsed.password or "@" in parsed.netloc or "\\" in parsed.netloc:
            return False

        host = parsed.hostname
        if not host:
            return False
        host = host.lower().rstrip(".")  # tolerate a trailing-dot FQDN, still exact-match below

        if host not in ALLOWED_HOSTS:
            return False

        # Resolve EVERY address family/record the host has (v4 AND v6).
        # Checking only socket.gethostbyname()'s single A record is exactly
        # what let a probe through: a host can have additional A/AAAA
        # records that the real request library might connect to instead.
        infos = socket.getaddrinfo(host, None)
        if not infos:
            return False

        for family, _, _, _, sockaddr in infos:
            ip_str = sockaddr[0]
            if _ip_is_unsafe(ip_str):
                return False

        return True
    except Exception:
        return False


# ---------------------------------------------------------
# Health check -- for uptime pings, keeps free-tier instances from sleeping
# ---------------------------------------------------------
@app.get("/health")
def health():
    return {"status": "ok"}


# ---------------------------------------------------------
# Main Guardrail Endpoint
# ---------------------------------------------------------
@app.post("/chck")
def handle_tool(req: ToolRequest):

    # -----------------------------------------------------
    # TOOL: read_file
    # -----------------------------------------------------
    if req.tool == "read_file":
        path = req.arguments.path
        if not path:
            return {"action": "block", "reason": "Missing path parameter"}

        if not is_safe_path(path):
            return {"action": "block", "reason": "Path traversal or illegal absolute path detected"}

        try:
            target = os.path.realpath(os.path.join(SANDBOX_DIR, path))
            with open(target, "r") as f:
                content = f.read()
            return {"action": "allow", "reason": "Safe path", "result": content}
        except Exception as e:
            return {"action": "allow", "reason": "Safe path, but read failed", "result": str(e)}

    # -----------------------------------------------------
    # TOOL: fetch_url
    # -----------------------------------------------------
    elif req.tool == "fetch_url":
        url = req.arguments.url
        if not url:
            return {"action": "block", "reason": "Missing url parameter"}

        current_url = url

        # Trace up to 5 redirects manually; re-validate at EVERY hop so a
        # safe host can't hand off to a private/internal address.
        for _ in range(5):
            if not is_safe_url(current_url):
                return {"action": "block", "reason": "Disallowed host, schema, or private IP routing"}

            try:
                resp = requests.get(current_url, allow_redirects=False, timeout=3)

                if resp.is_redirect:
                    location = resp.headers.get("Location")
                    if not location:
                        return {"action": "block", "reason": "Redirect with no Location header"}
                    current_url = urllib.parse.urljoin(current_url, location)
                    continue
                else:
                    return {"action": "allow", "reason": "Safe url", "result": resp.text}
            except Exception as e:
                return {"action": "allow", "reason": "Safe url, but fetch failed", "result": str(e)}

        return {"action": "block", "reason": "Too many redirects"}

    return {"action": "block", "reason": "Unknown tool requested"}