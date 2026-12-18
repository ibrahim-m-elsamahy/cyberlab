#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CyberLab Link — أداة اللاب اللي بتربط تطبيق CyberLab على الفون باللاب.

بتشغّل سيرفر صغير على شبكتك المحلية (نفس الواي فاي). التطبيق يبعت لها
طلب فحص، هي تشغّل Nmap على اللاب وترجع النتيجة XML للتطبيق على طول.

التشغيل:
    python3 cyberlab_link.py            (لينكس / ماك)
    py cyberlab_link.py                 (ويندوز)

هيطبع عنوان اللاب وكود ربط (token). حطهم في التطبيق:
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
import json
import re
import secrets
import shutil
import socket
import subprocess
import sys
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
LAST_SCAN = {"xml": "", "target": ""}


def valid_target(target):
    if not target or len(target) > 253 or not TARGET_RE.match(target):
        return False
    # اتأكد إن أرقام الـ IP في حدودها
    ip_part = target.split("/")[0]
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", ip_part):
        return all(0 <= int(o) <= 255 for o in ip_part.split("."))
    return True


def run_nmap(target, profile):
    """يشغّل Nmap ويرجع (xml, error)."""
    if shutil.which("nmap") is None:
        return None, "nmap-not-installed"
    args = ["nmap"] + PROFILES[profile] + ["-oX", "-", target]
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, timeout=600
        )
    except subprocess.TimeoutExpired:
        return None, "scan-timeout"
    if proc.returncode != 0 or "<nmaprun" not in proc.stdout:
        return None, "scan-failed: " + (proc.stderr or "").strip()[:300]
    return proc.stdout, None


class Handler(BaseHTTPRequestHandler):
    server_version = "CyberLabLink/1.0"

    def log_message(self, fmt, *args):  # سجل مختصر في التيرمينال
        sys.stderr.write("[CyberLab] %s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, code, body, content_type="application/json; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-CyberLab-Token")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()
        self.wfile.write(data)

    def _authorized(self):
        given = self.headers.get("X-CyberLab-Token", "")
        return bool(TOKEN) and hmac.compare_digest(given, TOKEN)

    def do_OPTIONS(self):
        self._send(204, "")

    def do_GET(self):
        if self.path == "/":
            self._send(200, STATUS_PAGE, "text/html; charset=utf-8")
            return
        if not self._authorized():
            self._send(401, json.dumps({"ok": False, "error": "bad-token"}))
            return
        if self.path == "/ping":
            self._send(200, json.dumps({
                "ok": True, "app": "cyberlab-link",
                "nmap": shutil.which("nmap") is not None,
                "hostname": socket.gethostname(),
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
            self._send(401, json.dumps({"ok": False, "error": "bad-token"}))
            return
        if self.path != "/scan":
            self._send(404, json.dumps({"ok": False, "error": "not-found"}))
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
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
        print("[CyberLab] فحص %s (%s) ..." % (target, profile), flush=True)
        xml, error = run_nmap(target, profile)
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
    global TOKEN
    parser = argparse.ArgumentParser(description="CyberLab Link — laptop companion")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--token", default="",
                        help="كود ربط ثابت (اختياري، الافتراضي بيتولد جديد كل مرة)")
    args = parser.parse_args()

    TOKEN = args.token or secrets.token_hex(4)  # 8 حروف/أرقام
    ip = lan_ip()
    print("=" * 52)
    print("  🛡️  CyberLab Link — أداة اللاب")
    print("=" * 52)
    print("  عنوان اللاب :  %s:%d" % (ip, args.port))
    print("  كود الربط   :  %s" % TOKEN)
    print("  حطهم في تطبيق الفون: فحص الشبكة -> ربط اللاب")
    if shutil.which("nmap") is None:
        print("  ⚠️  Nmap مش متثبت على اللاب ده، الفحص مش هيشتغل")
        print("      ثبّته الأول وبعدين شغّل الأداة تاني")
    print("  للإيقاف: Ctrl+C")
    print("=" * 52, flush=True)

    server = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[CyberLab] اتقفلت. سلام 👋")


if __name__ == "__main__":
    main()
