#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""热点域名网关：让连上本机热点的设备用 https://si.com 访问 ZUI.RE 复刻站

功能（需 root 运行，监听 80/443/5354 并维护 iptables 规则）：
1. 443 端口：HTTPS 反向代理 -> 127.0.0.1:8899（证书为 si.com，由本地 CA 签发）
2. 80 端口：HTTP 反向代理 -> 127.0.0.1:8899（直接可用，无需信任证书）
3. 5354 端口：DNS 服务，si.com / www.si.com 解析到当前热点网关 IP；
   其它域名转发给系统原有 DNS（127.0.0.1:53）
4. iptables：把热点网卡（wlan2）上客户端发往 53 端口的 UDP/TCP DNS 请求
   重定向到本机 5354 端口，并定期检查补回被系统清掉的规则
"""
import http.client
import os
import re
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HTTPS_PORT = int(os.environ.get("ZUI_HTTPS_PORT", "443"))
HTTP_PORT = int(os.environ.get("ZUI_HTTP_PORT", "80"))
DNS_PORT = int(os.environ.get("ZUI_DNS_PORT", "5354"))
BACKEND_HOST = os.environ.get("ZUI_BACKEND_HOST", "127.0.0.1")
BACKEND_PORT = int(os.environ.get("ZUI_BACKEND_PORT", "8899"))
HOTSPOT_IF = os.environ.get("ZUI_HOTSPOT_IF", "wlan2")
DEFAULT_HOTSPOT_IP = os.environ.get("ZUI_HOTSPOT_IP", "192.168.180.203")
DOMAINS = {"si.com", "www.si.com"}

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CERT_FILE = os.environ.get("ZUI_TLS_CERT", os.path.join(BASE_DIR, "si.com.fullchain.crt"))
KEY_FILE = os.environ.get("ZUI_TLS_KEY", os.path.join(BASE_DIR, "si.com.key"))
IPTABLES = shutil.which("iptables") or "/system/bin/iptables"
IP_BIN = "/system/bin/ip" if os.path.exists("/system/bin/ip") else (shutil.which("ip") or "ip")

_current_ip = DEFAULT_HOTSPOT_IP
_verbose = bool(os.environ.get("ZUI_GATEWAY_VERBOSE"))


def log(msg):
    ts = time.strftime("%m-%d %H:%M:%S")
    try:
        sys.stderr.write("[%s] %s\n" % (ts, msg))
        sys.stderr.flush()
    except Exception:
        pass


def detect_hotspot_ip():
    try:
        out = subprocess.check_output([IP_BIN, "-4", "addr", "show", HOTSPOT_IF], stderr=subprocess.DEVNULL, timeout=3).decode("utf-8", "ignore")
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


def get_hotspot_ip():
    return _current_ip


# ---------------- DNS ----------------
def parse_qname(data, offset):
    labels = []
    while offset < len(data):
        ln = data[offset]
        if ln == 0:
            return ".".join(labels), offset + 1
        if ln & 0xC0:
            if offset + 1 < len(data):
                ptr = ((ln & 0x3F) << 8) | data[offset + 1]
                sub, _ = parse_qname(data, ptr)
                if sub:
                    labels.append(sub)
            return ".".join(labels), offset + 2
        if offset + 1 + ln > len(data):
            break
        labels.append(data[offset + 1:offset + 1 + ln].decode("latin-1"))
        offset += 1 + ln
    return ".".join(labels), offset


def handle_dns_query(data):
    if len(data) < 12:
        return None
    qid = data[:2]
    flags = struct.unpack(">H", data[2:4])[0]
    rd = flags & 0x0100
    qname, off = parse_qname(data, 12)
    if off + 4 > len(data):
        return None
    qtype, qclass = struct.unpack(">HH", data[off:off + 4])
    qend = off + 4
    question = data[12:qend]
    lname = qname.rstrip(".").lower()

    if lname in DOMAINS:
        if qtype == 1 and qclass == 1:
            resp_flags = 0x8400 | rd | 0x0080
            header = qid + struct.pack(">HHHHH", resp_flags, 1, 1, 0, 0)
            rdata = socket.inet_aton(get_hotspot_ip())
            answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + rdata
            return header + question + answer
        # AAAA / HTTPS(SVCB) 等：返回空答案，让客户端走 IPv4 直连
        resp_flags = 0x8400 | rd | 0x0080
        header = qid + struct.pack(">HHHHH", resp_flags, 1, 0, 0, 0)
        return header + question

    # 其它域名：转发给系统原有 DNS
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(data, ("127.0.0.1", 53))
        resp, _ = s.recvfrom(4096)
        return resp
    except Exception:
        resp_flags = 0x8082 | rd
        header = qid + struct.pack(">HHHHH", resp_flags, 1, 0, 0, 0)
        return header + question
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


class DnsUDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        try:
            resp = handle_dns_query(data)
            if resp:
                sock.sendto(resp, self.client_address)
        except Exception:
            pass


class DnsUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True
    daemon_threads = True


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


class DnsTCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(6)
        try:
            while True:
                hdr = recv_exact(sock, 2)
                if not hdr:
                    break
                ln = struct.unpack(">H", hdr)[0]
                if ln == 0 or ln > 4096:
                    break
                data = recv_exact(sock, ln)
                if not data:
                    break
                resp = handle_dns_query(data)
                if not resp:
                    break
                sock.sendall(struct.pack(">H", len(resp)) + resp)
        except Exception:
            pass


class DnsTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


# ---------------- HTTP / HTTPS 反向代理 ----------------
HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade",
}


class QuietHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, TimeoutError, ssl.SSLError, OSError)):
            return
        log("server error: %r" % (exc,))


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ZuiGateway/1.0"

    def log_message(self, fmt, *args):
        if _verbose:
            log(fmt % args)

    def log_error(self, fmt, *args):
        if _verbose:
            log(fmt % args)

    def _proxy(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else None
        headers = {}
        for k, v in self.headers.items():
            lk = k.lower()
            if lk in HOP_HEADERS or lk in ("host", "content-length", "accept-encoding"):
                continue
            headers[k] = v
        headers["Host"] = "%s:%d" % (BACKEND_HOST, BACKEND_PORT)
        headers["Accept-Encoding"] = "identity"
        headers["X-Forwarded-Proto"] = "https" if isinstance(self.connection, ssl.SSLSocket) else "http"
        conn = http.client.HTTPConnection(BACKEND_HOST, BACKEND_PORT, timeout=25)
        try:
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                lk = k.lower()
                if lk in HOP_HEADERS or lk in ("content-length", "server", "date"):
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        except Exception as e:
            if isinstance(e, (BrokenPipeError, ConnectionResetError)):
                return
            msg = ("Bad Gateway: %s" % e).encode("utf-8", "ignore")
            try:
                self.send_response(502)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(msg)
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def do_GET(self):
        self._proxy()

    def do_HEAD(self):
        self._proxy()

    def do_POST(self):
        self._proxy()

    def do_OPTIONS(self):
        self._proxy()

    def do_PUT(self):
        self._proxy()

    def do_DELETE(self):
        self._proxy()


# ---------------- iptables ----------------
def ensure_rules():
    added = False
    for proto in ("udp", "tcp"):
        check = ["-t", "nat", "-C", "PREROUTING", "-i", HOTSPOT_IF, "-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-ports", str(DNS_PORT)]
        r = subprocess.run([IPTABLES] + check, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode != 0:
            ins = ["-t", "nat", "-I", "PREROUTING", "1", "-i", HOTSPOT_IF, "-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-ports", str(DNS_PORT)]
            r2 = subprocess.run([IPTABLES] + ins, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if r2.returncode == 0:
                added = True
            else:
                log("failed to add %s dns redirect rule" % proto)
    if added:
        log("installed DNS redirect rules for %s -> :%d" % (HOTSPOT_IF, DNS_PORT))


def serve_http():
    srv = QuietHTTPServer(("0.0.0.0", HTTP_PORT), ProxyHandler)
    log("HTTP proxy listening on :%d" % HTTP_PORT)
    srv.serve_forever()


def serve_https():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    srv = QuietHTTPServer(("0.0.0.0", HTTPS_PORT), ProxyHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    log("HTTPS proxy listening on :%d" % HTTPS_PORT)
    srv.serve_forever()


def serve_dns_udp():
    srv = DnsUDPServer(("0.0.0.0", DNS_PORT), DnsUDPHandler)
    log("DNS (UDP) listening on :%d" % DNS_PORT)
    srv.serve_forever()


def serve_dns_tcp():
    srv = DnsTCPServer(("0.0.0.0", DNS_PORT), DnsTCPHandler)
    log("DNS (TCP) listening on :%d" % DNS_PORT)
    srv.serve_forever()


def main():
    global _current_ip
    ip = detect_hotspot_ip()
    if ip:
        _current_ip = ip
    log("starting zui hotspot gateway (iface=%s ip=%s backend=%s:%d)" % (HOTSPOT_IF, _current_ip, BACKEND_HOST, BACKEND_PORT))

    threads = [
        threading.Thread(target=serve_http, name="http", daemon=True),
        threading.Thread(target=serve_https, name="https", daemon=True),
        threading.Thread(target=serve_dns_udp, name="dns-udp", daemon=True),
        threading.Thread(target=serve_dns_tcp, name="dns-tcp", daemon=True),
    ]
    for t in threads:
        t.start()

    ensure_rules()
    while True:
        time.sleep(5)
        nip = detect_hotspot_ip()
        if nip and nip != _current_ip:
            _current_ip = nip
            log("hotspot ip changed -> %s" % nip)
        ensure_rules()


if __name__ == "__main__":
    main()