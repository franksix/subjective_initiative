#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ZUI.RE 首页复刻版本地服务

- 静态文件：./site
- /api/* 反向代理到 https://zui.re/api/*（浏览器同源，无 CORS 问题）
仅依赖 Python 标准库，可直接在 Android/Termux 上运行。
"""
import json
import mimetypes
import os
import posixpath
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = os.environ.get("ZUI_HOST", "0.0.0.0")
PORT = int(os.environ.get("ZUI_PORT", "8899"))
UPSTREAM = os.environ.get("ZUI_UPSTREAM", "https://zui.re").rstrip("/")
SITE_DIR = (Path(__file__).resolve().parent / "site").resolve()
PUROXY_TIMEOUT = 25

mimetypes.add_type("font/woff2", ".woff2")
mimetypes.add_type("application/manifest+json", ".webmanifest")
mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("image/png", ".png")

# 可选的自定义 CA（Termux 等环境如系统证书缺失，可把 cacert.pem 放到同目录）
_ca_file = Path(__file__).resolve().parent / "cacert.pem"
if _ca_file.exists():
    SSL_CONTEXT = None  # urllib 没有全局 context，下面按需创建
else:
    SSL_CONTEXT = None


def make_ssl_context():
    import ssl
    try:
        if _ca_file.exists():
            return ssl.create_default_context(cafile=str(_ca_file))
    except Exception:
        pass
    try:
        return ssl.create_default_context()
    except Exception:
        return None


SSL_CTX = make_ssl_context()


def safe_path(url_path):
    """把 URL 路径映射到 SITE_DIR 内，阻止路径穿越。"""
    path = urllib.parse.unquote(url_path.split("?", 1)[0])
    norm = posixpath.normpath("/" + path).lstrip("/")
    target = (SITE_DIR / norm).resolve()
    try:
        target.relative_to(SITE_DIR)
    except ValueError:
        return None
    return target


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ZuiClone/1.0"

    def log_message(self, fmt, *args):
        if os.environ.get("ZUI_QUIET"):
            return
        sys.stderr.write("[%s] %s\n" % (self.log_date_time_string(), fmt % args))

    # ---------- 响应辅助 ----------
    def send_bytes(self, status, body, content_type, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, status, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_bytes(status, body, "application/json; charset=utf-8", {"Cache-Control": "no-store"})

    # ---------- 代理 /api ----------
    def proxy_api(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else None
        target = UPSTREAM + self.path
        headers = {
            "User-Agent": "Mozilla/5.0 (Linux; Android 13) ZuiClone/1.0",
            "Accept": self.headers.get("Accept", "application/json, */*"),
            "Referer": UPSTREAM + "/",
            "Origin": UPSTREAM,
        }
        ctype = self.headers.get("Content-Type")
        if ctype:
            headers["Content-Type"] = ctype
        auth = self.headers.get("Authorization")
        if auth:
            headers["Authorization"] = auth
        req = urllib.request.Request(target, data=body, headers=headers, method=self.command)
        try:
            with urllib.request.urlopen(req, timeout=PUROXY_TIMEOUT, context=SSL_CTX) as resp:
                data = resp.read()
                ctype_out = resp.headers.get("Content-Type", "application/json")
                self.send_bytes(resp.status, data, ctype_out, {"Cache-Control": "no-store"})
        except urllib.error.HTTPError as e:
            data = b""
            try:
                data = e.read()
            except Exception:
                pass
            status = e.code if 400 <= e.code <= 599 else 502
            self.send_bytes(status, data or b"{}", e.headers.get("Content-Type", "application/json"), {"Cache-Control": "no-store"})
        except Exception as e:
            self.send_json(502, {"status": "error", "message": "upstream request failed: %s" % e})

    # ---------- 静态文件 ----------
    def serve_static(self, head_only=False):
        parsed = urllib.parse.urlsplit(self.path)
        url_path = parsed.path
        if url_path == "/":
            rel = "index.html"
            target = SITE_DIR / rel
        else:
            target = safe_path(url_path)
            if target is None:
                self.send_json(403, {"status": "error", "message": "forbidden"})
                return
            if target.is_dir():
                target = target / "index.html"
        # 不存在：无扩展名的前端路由回退到首页；带扩展名的资源返回 404
        if not target.is_file():
            if "." in posixpath.basename(url_path):
                self.send_json(404, {"status": "error", "message": "not found"})
                return
            target = SITE_DIR / "index.html"

        try:
            data = target.read_bytes()
        except OSError:
            self.send_json(404, {"status": "error", "message": "not found"})
            return
        ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json", "image/svg+xml"):
            ctype += "; charset=utf-8"
        rel = target.relative_to(SITE_DIR).as_posix()
        if rel.endswith((".png", ".woff2", ".ico")):
            cc = "public, max-age=604800"
        else:
            cc = "no-cache"
        self.send_bytes(200, data, ctype, {"Cache-Control": cc})

    # ---------- HTTP 方法 ----------
    def do_GET(self):
        if self.path.startswith("/api/"):
            self.proxy_api()
        else:
            self.serve_static()

    def do_HEAD(self):
        if self.path.startswith("/api/"):
            self.proxy_api()
        else:
            self.serve_static(head_only=True)

    def do_POST(self):
        if self.path.startswith("/api/"):
            self.proxy_api()
        else:
            self.send_json(405, {"status": "error", "message": "method not allowed"})

    def do_OPTIONS(self):
        self.send_bytes(204, b"", "text/plain", {"Allow": "GET, HEAD, POST, OPTIONS"})


def main():
    if not (SITE_DIR / "index.html").is_file():
        sys.stderr.write("site/index.html not found: %s\n" % SITE_DIR)
        sys.exit(1)
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    httpd.daemon_threads = True
    sys.stderr.write("ZUI.RE clone listening on http://%s:%d/ (upstream: %s)\n" % (HOST, PORT, UPSTREAM))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()