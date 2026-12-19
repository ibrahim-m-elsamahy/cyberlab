#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CyberLab Link — أداة اللاب اللي بتربط تطبيق CyberLab على الفون باللاب.

بتشغّل سيرفر صغير على شبكتك المحلية (نفس الواي فاي). التطبيق يبعت لها
طلب فحص، هي تشغّل Nmap على اللاب وترجع النتيجة XML للتطبيق على طول.

التشغيل:
    python3 cyberlab_link.py            (لينكس / ماك)
    py cyberlab_link.py                 (ويندوز)

هيطبع عنوان اللاب وكود ربط طويل (token). حطهم في التطبيق:
قسم فحص الشبكة -> ربط اللاب.

الأمان:
- كل طلب لازم يبعت الكود الصح، من غيره السيرفر بيرفض.
- الهدف بيتم التحقق منه (IP أو شبكة CIDR أو hostname بس)،
  وأوامر Nmap ثابتة من غير shell، فمفيش حقن أوامر.
- الكود بيتولد جديد كل مرة تشغّل فيها الأداة.
- افحص بس أجهزة وشبكات بتاعتك أو مصرح لك رسميًا تختبرها.
"""

import argparse
import hmac
import ipaddress
import json
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8765

# أهداف مسموحة: IPv4، أو CIDR، أو hostname بسيط. أي حاجة تانية تترفض.
TARGET_RE = re.compile(
    r"^("
    r"(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?"          # 192.168.56.101 أو 192.168.56.0/24
    r"|[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*"  # hostname
    r")$"
)

# بروفايلات فحص ثابتة — التطبيق بيختار اسم بس، مش أوامر حرة.
PROFILES = {
    "quick": ["-sV", "--top-ports", "100"],
    "full": ["-sV", "-O"],
    "ping": ["-sn"],
}

TOKEN = ""
TOKEN_EXPIRES_AT = 0.0
ALLOW_PUBLIC = False
LAST_SCAN = {"xml": "", "target": ""}
SCAN_LOCK = threading.Lock()
FAILURES = {}
FAILURE_LOCK = threading.Lock()
MAX_FAILURES = 5
LOCKOUT_SECONDS = 300
MAX_BODY_BYTES = 16384


def _is_private_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def valid_target(target, allow_public=None):
    if allow_public is None:
        allow_public = ALLOW_PUBLIC
    if not target or len(target) > 253 or not TARGET_RE.match(target):
        return False
    ip_part, _, prefix = target.partition("/")
    if prefix:
        # Never let one request scan more than a /24.
        if not prefix.isdigit() or not (24 <= int(prefix) <= 32):
            return False
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            return False
        return allow_public or network.is_private or network.is_loopback
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", ip_part):
        if not all(0 <= int(o) <= 255 for o in ip_part.split(".")):
            return False
        return allow_public or _is_private_ip(ip_part)
    if allow_public:
        return True
    # Hostnames must resolve only to private/local addresses. This is a
    # safety rail, not a complete DNS-rebinding defense.
    try:
        infos = socket.getaddrinfo(target, None)
    except OSError:
        return False
    addresses = {info[4][0] for info in infos}
    return bool(addresses) and all(_is_private_ip(a) for a in addresses)


def record_failure(ip):
    now = time.time()
    with FAILURE_LOCK:
        recent = [t for t in FAILURES.get(ip, [])
                  if now - t < LOCKOUT_SECONDS]
        recent.append(now)
        FAILURES[ip] = recent
        return len(recent) >= MAX_FAILURES


def is_locked_out(ip):
    now = time.time()
    with FAILURE_LOCK:
        recent = [t for t in FAILURES.get(ip, [])
                  if now - t < LOCKOUT_SECONDS]
        FAILURES[ip] = recent
        return len(recent) >= MAX_FAILURES


def clear_failures(ip):
    with FAILURE_LOCK:
        FAILURES.pop(ip, None)


def run_nmap(target, profile):
    """يشغّل Nmap ويرجع (xml, error)."""
    if shutil.which("nmap") is None:
        return None, "nmap-not-installed"
    args = ["nmap"] + PROFILES[profile] + ["-oX", "-", target]
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, timeout=300
        )
    except subprocess.TimeoutExpired:
        return None, "scan-timeout"
    if proc.returncode != 0 or "<nmaprun" not in proc.stdout:
        return None, "scan-failed: " + (proc.stderr or "").strip()[:300]
    return proc.stdout, None


class Handler(BaseHTTPRequestHandler):
    server_version = "CyberLabLink"
    timeout = 10

    def log_message(self, fmt, *args):  # سجل مختصر في التيرمينال
        sys.stderr.write("[CyberLab] %s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, code, body, content_type="application/json; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def _authorized(self):
        ip = self.client_address[0] if self.client_address else "unknown"
        if is_locked_out(ip):
            return False
        given = self.headers.get("X-CyberLab-Token", "")
        ok = (bool(TOKEN) and time.time() < TOKEN_EXPIRES_AT and
              hmac.compare_digest(given, TOKEN))
        if ok:
            clear_failures(ip)
        else:
            record_failure(ip)
        return ok

    def _reject_unauthorized(self):
        ip = self.client_address[0] if self.client_address else "unknown"
        if is_locked_out(ip):
            self._send(429, json.dumps({"ok": False,
                                        "error": "too-many-attempts"}))
        else:
            self._send(401, json.dumps({"ok": False,
                                        "error": "bad-token"}))

    def do_OPTIONS(self):
        # No CORS: the native app does not need it, and browsers on the
        # LAN should not be able to probe this service cross-origin.
        self._send(405, json.dumps({"ok": False, "error": "method"}))

    def do_GET(self):
        if not self._authorized():
            self._reject_unauthorized()
            return
        if self.path == "/":
            self._send(200, STATUS_PAGE, "text/html; charset=utf-8")
            return
        if self.path == "/ping":
            self._send(200, json.dumps({
                "ok": True, "app": "cyberlab-link",
                "nmap": shutil.which("nmap") is not None,
            }))
        elif self.path == "/last":
            if LAST_SCAN["xml"]:
                self._send(200, LAST_SCAN["xml"], "text/xml; charset=utf-8")
            else:
                self._send(404, json.dumps({"ok": False, "error": "no-scan-yet"}))
        else:
            self._send(404, json.dumps({"ok": False, "error": "not-found"}))

    def do_POST(self):
        if not self._authorized():
            self._reject_unauthorized()
            return
        if self.path != "/scan":
            self._send(404, json.dumps({"ok": False, "error": "not-found"}))
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0 or length > MAX_BODY_BYTES:
                self._send(413, json.dumps({"ok": False,
                                            "error": "body-too-large"}))
                return
            payload = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(payload, dict):
                raise ValueError("payload must be an object")
        except (ValueError, TypeError):
            self._send(400, json.dumps({"ok": False, "error": "bad-json"}))
            return
        target = str(payload.get("target", "")).strip()
        profile = str(payload.get("profile", "full")).strip()
        if profile not in PROFILES:
            self._send(400, json.dumps({"ok": False, "error": "bad-profile"}))
            return
        if not valid_target(target):
            self._send(400, json.dumps({"ok": False, "error": "bad-target"}))
            return
        if not SCAN_LOCK.acquire(blocking=False):
            self._send(409, json.dumps({"ok": False,
                                        "error": "scan-busy"}))
            return
        try:
            print("[CyberLab] فحص %s (%s) ..." % (target, profile),
                  flush=True)
            xml, error = run_nmap(target, profile)
        finally:
            SCAN_LOCK.release()
        if error:
            self._send(500, json.dumps({"ok": False, "error": error}))
            return
        LAST_SCAN["xml"] = xml
        LAST_SCAN["target"] = target
        print("[CyberLab] خلص فحص %s" % target, flush=True)
        self._send(200, xml, "text/xml; charset=utf-8")


STATUS_PAGE = """<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>CyberLab Link</title></head>
<body style="font-family:sans-serif;background:#04120b;color:#eafff4;padding:32px">
<h1>🛡️ CyberLab Link شغالة</h1>
<p>دي أداة اللاب. افتح تطبيق CyberLab على الفون، قسم فحص الشبكة،
وحط عنوان اللاب وكود الربط اللي ظاهرين في التيرمينال.</p>
<p>افحص بس أجهزة وشبكات بتاعتك أو مصرح لك رسميًا تختبرها.</p>
</body></html>"""


def lan_ip():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except OSError:
        return "127.0.0.1"


def main():
    global TOKEN, TOKEN_EXPIRES_AT, ALLOW_PUBLIC
    parser = argparse.ArgumentParser(description="CyberLab Link — laptop companion")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--bind", default="",
                        help="عنوان الربط (الافتراضي عنوان اللاب على الشبكة المحلية)")
    parser.add_argument("--token", default="",
                        help="كود ربط ثابت 16 حرف على الأقل (اختياري)")
    parser.add_argument("--ttl-minutes", type=int, default=120,
                        help="صلاحية كود الربط بالدقائق (الافتراضي 120)")
    parser.add_argument("--allow-public", action="store_true",
                        help="اسمح بأهداف عامة مصرح بها رسميًا (خطر، مش افتراضي)")
    parser.add_argument("--tls-cert", default="",
                        help="شهادة TLS اختيارية (PEM)")
    parser.add_argument("--tls-key", default="",
                        help="مفتاح TLS الخاص (PEM)")
    args = parser.parse_args()
    if args.token and len(args.token) < 16:
        parser.error("--token لازم يكون 16 حرف على الأقل")
    if not (1 <= args.port <= 65535):
        parser.error("--port غير صالح")
    if not (5 <= args.ttl_minutes <= 1440):
        parser.error("--ttl-minutes لازم بين 5 و1440")
    TOKEN = args.token or secrets.token_hex(16)  # 32 hex chars, 128-bit
    TOKEN_EXPIRES_AT = time.time() + args.ttl_minutes * 60
    ALLOW_PUBLIC = bool(args.allow_public)
    ip = lan_ip()
    bind = args.bind or ip
    print("=" * 52)
    print("  🛡️  CyberLab Link — أداة اللاب")
    print("=" * 52)
    print("  عنوان اللاب :  %s:%d" % (ip, args.port))
    print("  كود الربط   :  %s" % TOKEN)
    print("  صلاحية الكود:  %d دقيقة" % args.ttl_minutes)
    print("  حطهم في تطبيق الفون: فحص الشبكة -> ربط اللاب")
    print("  ⚠️  شغّل الأداة على شبكة موثوقة بس، واقفلها بعد ما تخلص.")
    if ALLOW_PUBLIC:
        print("  ⚠️  وضع الأهداف العامة شغال: افحص بس أهداف مصرح لك بيها رسميًا.")
    if shutil.which("nmap") is None:
        print("  ⚠️  Nmap مش متثبت على اللاب ده، الفحص مش هيشتغل")
        print("      ثبّته الأول وبعدين شغّل الأداة تاني")
    print("  للإيقاف: Ctrl+C")
    print("=" * 52, flush=True)

    server = ThreadingHTTPServer((bind, args.port), Handler)
    server.daemon_threads = True
    if args.tls_cert or args.tls_key:
        if not (args.tls_cert and args.tls_key):
            parser.error("TLS محتاج --tls-cert و--tls-key مع بعض")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(args.tls_cert, args.tls_key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        print("[CyberLab] TLS شغال بشهادة مقدمة منك", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[CyberLab] اتقفلت. سلام 👋")


if __name__ == "__main__":
    main()
