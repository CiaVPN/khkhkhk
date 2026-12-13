# -*- coding: utf-8 -*-
"""
BMT Remote — دسترسی امن کارکنان به پورتال شرکت از بیرون شبکه  (نسخهٔ تک‌فایل)

همهٔ بخش‌های برنامه (پروتکل و رمزنگاری، WebSocket، نشست، دروازهٔ محلی، رابط گرافیکی) در همین یک فایل است.
فقط کتابخانهٔ استاندارد پایتون + Tkinter؛ هیچ بسته‌ای نصب نمی‌شود و هیچ فایل دیگری لازم نیست.

اجرا (آزمایش):
  python bmt_remote.py                                   پنجرهٔ گرافیکی
  python bmt_remote.py --headless --code "BMT1...."      خط فرمان (لینک ورود را چاپ می‌کند)
  python bmt_remote.py --selftest --code "BMT1...."      خودآزمایی؛ کد خروج: 0 سالم، 1 وصل نشد، 2 کد خراب، 3 پاسخ سالم نبود

ساخت BMT Remote.exe (ویندوز، Python 3.8 یا بالاتر با گزینهٔ Add python.exe to PATH):
  pip install pyinstaller
  python bmt_remote.py --make-assets
  pyinstaller --noconfirm --clean --onefile --windowed --noupx --name "BMT Remote" --icon bmt_remote.ico --version-file version_info.txt --hidden-import tkinter bmt_remote.py
  خروجی: dist\\BMT Remote.exe      (درستی فایل: certutil -hashfile "dist\\BMT Remote.exe" SHA256)
  مرحلهٔ --make-assets اختیاری است (فقط آیکن و اطلاعات نسخهٔ exe را می‌سازد)؛ بدون آن دو گزینهٔ --icon و --version-file را از دستور حذف کنید.

لاگ: %APPDATA%\\BMT Remote\\client.log — فقط زمان، تغییر وضعیت و نوع مسیر؛ هرگز کد، راز، توکن، کوکی، آدرس رله یا محتوای HTTP.
"""
import argparse
import base64
import binascii
import collections
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import logging.handlers
import os
import queue
import random
import re
import secrets
import selectors
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import uuid
import webbrowser
from urllib.parse import parse_qs, urlsplit


####################################################################################################
# بخش 1 از 7 — پروتکل کد اتصال، TLS سرتاسری و mux (intranet_tproto)
####################################################################################################
#
# intranet_tproto.py — پروتکل تونل «دسترسی از بیرون شبکه» (BMT-30)
#
# فقط کتابخانهٔ استاندارد (ssl، hmac، hashlib، secrets/os.urandom، struct، json). هیچ I/O ندارد: هر تابع/کلاس بایت می‌گیرد و بایت یا رویداد
# تحویل می‌دهد؛ پس به‌سادگی و بدون شبکه آزمون‌پذیر است و عامل ARM و کلاینت BMT Remote دقیقاً یک کد را به‌کار می‌برند.
#
# لایه‌ها (از بیرون به داخل):
#   ۰/۱  حامل: WebSocket به یک «رله» (Cloudflare Worker یا رلهٔ VPS خودِ شما) یا اتصال TCP مستقیم (پورت‌فورواردینگ)  ← بیرون از این ماژول
#   ۲    TLS سرتاسری بین کلاینت و عامل (TlsPipe): گواهی خودامضای عامل، با «پین اثرانگشت» در کد اتصال
#   ۳    فریم‌های mux داخل TLS (MuxSession): یک stream برای هر اتصال مرورگر، با کنترل جریان
#
# رمزنگاری: فقط ssl/hmac/hashlib. هیچ الگوریتم خودساخته‌ای نیست. HKDF طبق RFC 5869 (SHA-256).
#
# کد اتصال (یک رشته برای همهٔ روش‌ها):  BMT1.<base64url(JSON)>.<crc8hex>
#   JSON: v=1 | s=server_id | k=client_secret | f=اثرانگشت گواهی تونل | n=نام | r=فهرست مسیرها به ترتیب اولویت:
#         {"m":"cf","u":"https://…"}                     رلهٔ Cloudflare
#         {"m":"vps","u":"https://…","p":"<پین گواهی>"}   رلهٔ VPS (p فقط برای گواهی خودامضا)
#         {"m":"dir","h":"میزبان","t":پورت}              اتصال مستقیم (پورت‌فورواردینگ)
#

PROTO_V = 1
CODE_PREFIX = 'BMT1'
MAX_CODE_LEN = 4096
MAX_ROUTES = 7

# انواع فریم (داخل TLS)
T_HELLO, T_AUTH_CHALLENGE, T_AUTH_RESPONSE, T_AUTH_OK, T_AUTH_FAIL = 0x01, 0x02, 0x03, 0x04, 0x05
T_OPEN, T_DATA, T_CLOSE, T_RESET, T_WINDOW = 0x10, 0x11, 0x12, 0x13, 0x14
T_PING, T_PONG = 0x20, 0x21
_KNOWN_TYPES = frozenset((T_HELLO, T_AUTH_CHALLENGE, T_AUTH_RESPONSE, T_AUTH_OK, T_AUTH_FAIL, T_OPEN, T_DATA, T_CLOSE,
                          T_RESET, T_WINDOW, T_PING, T_PONG))
_HDR = struct.Struct('>IBI')                  # len:uint32، type:uint8، sid:uint32
HDR_LEN = 9
MAX_FRAME = 16384                             # حداکثر payload هر فریم
MAX_CREDIT = 0x7FFFFFFF
DEFAULT_WIN = 262144                          # پنجرهٔ هر stream
DEFAULT_SESS = 2097152                        # پنجرهٔ کل نشست
DEFAULT_MS = 32                               # حداکثر stream هم‌زمان
RESET_REFUSED, RESET_INTERNAL, RESET_TIMEOUT, RESET_PROTOCOL = 1, 2, 3, 4

SERVER_ID_RE = re.compile(r'^[a-z2-7]{26}$')
_B64U_RE = re.compile(r'^[A-Za-z0-9_-]*$')
_HOST_RE = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9\-\.]{0,251}[A-Za-z0-9])?$')


class ProtocolError(Exception):
    """تخلف از پروتکل (طرف مقابل خراب یا مخرب است): فقط همان نشست بسته می‌شود."""


class StreamLimit(Exception):
    """سقف stream هم‌زمان پر است."""


class TlsError(Exception):
    pass


class CodeError(ValueError):
    """کد اتصال نامعتبر. reason: toolong | format | crc | b64 | json | version | field | route"""

    def __init__(self, reason, msg=''):
        ValueError.__init__(self, msg or reason)
        self.reason = reason


# ─────────────────────────── base64url و HKDF ───────────────────────────
def b64u_enc(b):
    return base64.urlsafe_b64encode(bytes(b)).rstrip(b'=').decode('ascii')


def b64u_dec(s):
    """base64url بدون padding (سخت‌گیر: نویسهٔ غیرمجاز → ValueError)."""
    if isinstance(s, bytes):
        s = s.decode('ascii', 'strict')
    if not isinstance(s, str) or not _B64U_RE.match(s):
        raise ValueError('invalid base64url')
    try:
        return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
    except (binascii.Error, ValueError):
        raise ValueError('invalid base64url')


def hkdf_sha256(ikm, info=b'', length=32, salt=b''):
    """HKDF-SHA256 طبق RFC 5869 (salt خالی = صفرهای ۳۲ بایتی)."""
    if length > 255 * 32:
        raise ValueError('length too large')
    if not salt:
        salt = b'\x00' * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b'', b'', 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def new_server_id():
    """۱۶ بایت تصادفی به‌صورت base32 با حروف کوچک و بدون padding (۲۶ نویسه)."""
    return base64.b32encode(os.urandom(16)).decode('ascii').lower().rstrip('=')


def new_secret():
    return os.urandom(32)


def new_token():
    """توکن تصادفی ۳۲ بایتی به‌صورت base64url (برای agent_token)."""
    return b64u_enc(os.urandom(32))


def derive_client_token(client_secret, kind):
    """توکن دسترسی کلاینت به رله. برای هر نوع رله (cf | vps) جدا؛ رلهٔ آلوده نمی‌تواند از آن در رلهٔ دیگر استفاده کند."""
    return b64u_enc(hkdf_sha256(client_secret, b'bmt1/relay-client-token/' + kind.encode('ascii')))


def derive_e2e_key(client_secret):
    """کلید اثبات دانستن راز، داخل کانال رمزنگاری‌شده (هرگز به رله نمی‌رسد)."""
    return hkdf_sha256(client_secret, b'bmt1/e2e-auth')


def token_hash_hex(token):
    """رله فقط SHA-256 توکن (رشتهٔ ASCII همان‌طور که در Authorization می‌آید) را نگه می‌دارد."""
    return hashlib.sha256(str(token).encode('ascii')).hexdigest()


def auth_response(e2e_key, nonce, fp):
    return hmac.new(e2e_key, b'bmt1/auth' + bytes(nonce) + bytes(fp), hashlib.sha256).digest()


def cert_fp_from_der(der):
    return hashlib.sha256(der).digest()


_PEM_RE = re.compile(r'-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----', re.S)


def cert_fp_from_pem(pem_text):
    """اثرانگشت (۳۲ بایت) از متن PEM (اولین گواهی)."""
    m = _PEM_RE.search(pem_text)
    if not m:
        raise ValueError('no certificate in PEM text')
    return cert_fp_from_der(ssl.PEM_cert_to_DER_cert(m.group(0)))


# ─────────────────────────── آدرس‌ها و مسیرها ───────────────────────────
def normalize_https_url(u):
    """«https://host[:port]» → همان با حروف کوچک و بدون / پایانی. مسیر، query، userinfo و آدرس غیر https رد می‌شود. → str"""
    u = str(u or '').strip()
    if not u.lower().startswith('https://'):
        raise ValueError('آدرس باید با https:// شروع شود.')
    p = urlsplit(u)
    if p.path not in ('', '/') or p.query or p.fragment or p.username or p.password or ';' in p.path:
        raise ValueError('آدرس باید فقط «https://میزبان[:پورت]» باشد (بدون مسیر، پرسش و نام کاربری).')
    host = p.hostname
    if not host:
        raise ValueError('میزبان آدرس خالی است.')
    try:
        port = p.port
    except ValueError:
        raise ValueError('پورت آدرس نامعتبر است.')
    try:
        ipaddress.ip_address(host)
        h = '[%s]' % host if ':' in host else host
    except ValueError:
        if not _HOST_RE.match(host):
            raise ValueError('نام میزبان نامعتبر است.')
        h = host.lower()
    return 'https://' + h + ((':%d' % port) if port else '')


def is_host(h):
    h = str(h or '').strip()
    if not h:
        return False
    try:
        ipaddress.ip_address(h.strip('[]'))
        return True
    except ValueError:
        return bool(_HOST_RE.match(h))


def normalize_route(r):
    """یک مسیر را اعتبارسنجی و نرمال می‌کند (برای ساخت و خواندن کد). خطا → ValueError (متن فارسی)."""
    if not isinstance(r, dict):
        raise ValueError('مسیر نامعتبر است.')
    m = r.get('m')
    if m in ('cf', 'vps'):
        out = {'m': m, 'u': normalize_https_url(r.get('u'))}
        p = r.get('p')
        if p:
            if m != 'vps':
                raise ValueError('پین گواهی فقط برای رلهٔ VPS معنی دارد.')
            try:
                if len(b64u_dec(p)) != 32:
                    raise ValueError()
            except ValueError:
                raise ValueError('پین گواهی رله باید اثرانگشت SHA-256 (۴۳ نویسه base64url) باشد.')
            out['p'] = str(p)
        return out
    if m == 'dir':
        h = str(r.get('h', '')).strip().lower().strip('[]')
        if not is_host(h):
            raise ValueError('آدرس مستقیم (IP یا نام) نامعتبر است.')
        try:
            t = int(r.get('t'))
        except (TypeError, ValueError):
            raise ValueError('پورت مستقیم نامعتبر است.')
        if not 1 <= t <= 65535:
            raise ValueError('پورت مستقیم باید ۱ تا ۶۵۵۳۵ باشد.')
        return {'m': 'dir', 'h': h, 't': t}
    raise ValueError('نوع مسیر ناشناخته است.')


# ─────────────────────────── سیاست دسترسی (کشور / شبکه) ───────────────────────────
_CC_RE = re.compile(r'^(?:[A-Z]{2}|T1|XX)$')


def parse_countries(text):
    """«IR, de ; us» → frozenset({'IR','DE','US'}). هر مورد دو حرف لاتین (یا T1 و XX که Cloudflare برای Tor/ناشناخته می‌دهد). خطا → ValueError."""
    out = set()
    for part in str(text or '').replace('؛', ',').replace(';', ',').replace('،', ',').replace('\n', ',').replace(' ', ',').split(','):
        p = part.strip().upper()
        if not p:
            continue
        if not _CC_RE.match(p):
            raise ValueError('«%s» کد کشور دوحرفی معتبر نیست (مثل IR یا DE).' % part.strip())
        out.add(p)
    return frozenset(out)


def parse_cidrs(text):
    """فهرست IP/CIDR جداشده با ویرگول/فاصله/خط جدید → tuple از ip_network. خالی → (). خطا → ValueError."""
    out = []
    for part in str(text or '').replace('؛', ',').replace(';', ',').replace('،', ',').replace('\n', ',').replace(' ', ',').split(','):
        p = part.strip()
        if not p:
            continue
        try:
            out.append(ipaddress.ip_network(p, strict=False))
        except ValueError:
            raise ValueError('«%s» یک IP یا شبکهٔ (CIDR) معتبر نیست.' % p)
    return tuple(out)


def ip_in_networks(ip, nets):
    """آیا ip (متن) در یکی از شبکه‌هاست؟ IPv4-mapped IPv6 به IPv4 تبدیل می‌شود. IP نامعتبر → False."""
    try:
        a = ipaddress.ip_address(str(ip).split('%')[0])
    except ValueError:
        return False
    if getattr(a, 'ipv4_mapped', None):
        a = a.ipv4_mapped
    return any(a in n for n in nets)


# ─────────────────────────── کد اتصال ───────────────────────────
def build_code(routes, server_id, client_secret, fp, name=''):
    """→ 'BMT1.<b64url(json)>.<crc>'. routes: فهرست مسیر (به ترتیب اولویت)؛ client_secret و fp: bytes."""
    rs = [normalize_route(r) for r in routes]
    if not rs or len(rs) > MAX_ROUTES:
        raise ValueError('تعداد مسیرها باید ۱ تا %d باشد.' % MAX_ROUTES)
    if not SERVER_ID_RE.match(str(server_id or '')):
        raise ValueError('server_id نامعتبر است.')
    if len(client_secret) != 32 or len(fp) != 32:
        raise ValueError('راز یا اثرانگشت نامعتبر است.')
    name = ''.join(c for c in str(name or '') if ord(c) >= 32 and ord(c) != 127)[:40]
    obj = {'v': PROTO_V, 's': server_id, 'k': b64u_enc(client_secret), 'f': b64u_enc(fp), 'r': rs}
    if name:
        obj['n'] = name
    raw = json.dumps(obj, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return '%s.%s.%s' % (CODE_PREFIX, b64u_enc(raw), hashlib.sha256(raw).hexdigest()[:8])


def parse_code(text):
    """
    کد اتصال را می‌خواند و می‌سنجد. همهٔ فاصله‌ها و خط‌های جدید حذف می‌شود.
    → {'v','server_id','secret'(bytes),'fp'(bytes),'name','routes'}؛ خطا → CodeError(reason).
    """
    t = ''.join(str(text or '').split())
    if len(t) > MAX_CODE_LEN:
        raise CodeError('toolong')
    parts = t.split('.')
    if len(parts) != 3 or parts[0] != CODE_PREFIX or not parts[1] or not re.match(r'^[0-9a-f]{8}$', parts[2]):
        raise CodeError('format')
    try:
        raw = b64u_dec(parts[1])
    except ValueError:
        raise CodeError('b64')
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest()[:8], parts[2]):
        raise CodeError('crc')
    try:
        obj = json.loads(raw.decode('utf-8'))
    except Exception:
        raise CodeError('json')
    if not isinstance(obj, dict):
        raise CodeError('json')
    if obj.get('v') != PROTO_V:
        raise CodeError('version')
    try:
        sid = obj.get('s')
        if not isinstance(sid, str) or not SERVER_ID_RE.match(sid):
            raise ValueError()
        secret, fp = b64u_dec(obj.get('k')), b64u_dec(obj.get('f'))
        if len(secret) != 32 or len(fp) != 32:
            raise ValueError()
        name = obj.get('n', '')
        if not isinstance(name, str) or len(name) > 40:
            raise ValueError()
    except (ValueError, TypeError):
        raise CodeError('field')
    rs = obj.get('r')
    if not isinstance(rs, list) or not 1 <= len(rs) <= MAX_ROUTES:
        raise CodeError('route')
    try:
        routes = [normalize_route(r) for r in rs]
    except ValueError:
        raise CodeError('route')
    return {'v': PROTO_V, 'server_id': sid, 'secret': secret, 'fp': fp, 'name': name, 'routes': routes}


# ─────────────────────────── TLS در حافظه ───────────────────────────
def make_server_ctx(cert_path, key_path):
    """زمینهٔ TLS سمت عامل: گواهی خودامضا، TLS 1.3 اگر پشتیبانی شود (وگرنه 1.2)، بدون session ticket."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3 if ssl.HAS_TLSv1_3 else ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_path, key_path)
    if hasattr(ctx, 'num_tickets'):
        try:
            ctx.num_tickets = 0
        except Exception:
            pass
    return ctx


def make_client_ctx():
    """زمینهٔ TLS سمت کلاینت: اعتبارسنجی عادی خاموش (پین اثرانگشت را E2ESession می‌سنجد)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3 if ssl.HAS_TLSv1_3 else ssl.TLSVersion.TLSv1_2
    return ctx


class TlsPipe(object):
    """
    TLS روی MemoryBIO (بدون سوکت). feed(بایت‌های شبکه) → [متن‌های رمزگشایی‌شده]؛ write(متن) رمز می‌کند؛ take_out() بایت‌های آمادهٔ ارسال.
    پس از هر feed و write همیشه take_out() را بگیرید (در TLS 1.3 بعد از دست‌دهی هم بایت تولید می‌شود).
    """

    def __init__(self, ctx, server_side):
        self._in = ssl.MemoryBIO()
        self._out = ssl.MemoryBIO()
        self._obj = ctx.wrap_bio(self._in, self._out, server_side=bool(server_side))
        self.server_side = bool(server_side)
        self.handshake_done = False
        self.closed = False                 # طرف مقابل close_notify فرستاد (یا اتصال بسته شد)

    def feed(self, data=b''):
        out = []
        if data:
            self._in.write(data)
        try:
            if not self.handshake_done:
                try:
                    self._obj.do_handshake()
                    self.handshake_done = True
                except ssl.SSLWantReadError:
                    return out
            while True:
                try:
                    chunk = self._obj.read(65536)
                except ssl.SSLWantReadError:
                    break
                except ssl.SSLZeroReturnError:
                    self.closed = True
                    break
                if not chunk:
                    self.closed = True
                    break
                out.append(chunk)
        except ssl.SSLError as e:
            raise TlsError('TLS: %s' % (getattr(e, 'reason', None) or e.__class__.__name__))
        return out

    def write(self, data):
        if not data:
            return
        try:
            self._obj.write(data)
        except ssl.SSLError as e:
            raise TlsError('TLS: %s' % (getattr(e, 'reason', None) or e.__class__.__name__))

    def take_out(self):
        return self._out.read()

    def peer_cert_der(self):
        try:
            return self._obj.getpeercert(binary_form=True)
        except Exception:
            return None

    def shutdown(self):
        """close_notify را در خروجی می‌گذارد (بعدش take_out)."""
        try:
            self._obj.unwrap()
        except (ssl.SSLError, OSError, ValueError):
            pass


# ─────────────────────────── فریم‌ها ───────────────────────────
def pack_frame(ftype, sid, payload=b''):
    return _HDR.pack(len(payload), ftype, sid) + payload


class FrameParser(object):
    """پارسر افزایشی فریم‌های mux. feed(bytes) → [(type, sid, payload)]. تخلف → ProtocolError."""

    def __init__(self, max_len=MAX_FRAME):
        self._buf = bytearray()
        self.max_len = int(max_len)

    def feed(self, data):
        buf = self._buf
        buf += data
        out, pos, n = [], 0, len(buf)
        while n - pos >= HDR_LEN:
            ln, ft, sid = _HDR.unpack_from(buf, pos)
            if ln > self.max_len:
                raise ProtocolError('frame too large')
            if ft not in _KNOWN_TYPES:
                raise ProtocolError('unknown frame type')
            if n - pos - HDR_LEN < ln:
                break
            out.append((ft, sid, bytes(buf[pos + HDR_LEN:pos + HDR_LEN + ln])))
            pos += HDR_LEN + ln
        if pos:
            del buf[:pos]
        return out


class _Stream(object):
    __slots__ = ('sid', 'send_win', 'recv_pending', 'ack_pending', 'local_fin', 'remote_fin', 'opened')

    def __init__(self, sid, send_win):
        self.sid, self.send_win = sid, send_win
        self.recv_pending = 0               # بایت‌های رسیده که هنوز به مصرف‌کننده نرسیده
        self.ack_pending = 0                # بایت‌های مصرف‌شده که هنوز WINDOW برایشان نرفته
        self.local_fin = self.remote_fin = False
        self.opened = time.monotonic()


class MuxSession(object):
    """
    ماشین حالت mux (بدون I/O). role: 'agent' (سمت سرور؛ stream را فقط می‌پذیرد) | 'client' (سمت کاربر؛ stream باز می‌کند).
    handle_frame(type, sid, payload) → رویدادها: ('open', sid) | ('data', sid, bytes) | ('close', sid, code) | ('reset', sid, reason) |
                                      ('window', sid) | ('ping',) | ('pong', payload)
    خروجی (فریم‌های آماده) با take_out() گرفته می‌شود.
    کنترل جریان: فرستنده از اعتبار باقی‌مانده (stream و نشست) بیشتر DATA نمی‌فرستد؛ گیرنده پس از «مصرف» (consumed) نصف پنجره WINDOW می‌دهد.
    """

    def __init__(self, role, win=DEFAULT_WIN, sess=DEFAULT_SESS, max_streams=DEFAULT_MS):
        if role not in ('agent', 'client'):
            raise ValueError('role')
        self.role = role
        self.streams = {}
        self._max_sid = 0
        self._next_sid = 1
        self.out = bytearray()
        self.rx_bytes = self.tx_bytes = 0
        self.configure(win, sess, max_streams)
        self.send_sess = self.sess_win
        self.recv_sess_pending = 0
        self.ack_sess = 0

    def configure(self, win, sess, max_streams):
        self.win, self.sess_win, self.max_streams = int(win), int(sess), int(max_streams)
        if not (4096 <= self.win <= 8 * 1024 * 1024 and self.win <= self.sess_win <= 64 * 1024 * 1024 and 1 <= self.max_streams <= 256):
            raise ProtocolError('invalid window or stream limits')
        if not self.streams:
            self.send_sess = self.sess_win

    def _emit(self, ft, sid, payload=b''):
        self.out += _HDR.pack(len(payload), ft, sid) + payload

    def take_out(self):
        if not self.out:
            return b''
        data = bytes(self.out)
        del self.out[:]
        return data

    def _is_late(self, sid):
        return sid != 0 and sid % 2 == 1 and sid <= self._max_sid

    # ---- عملیات برنامه ----
    def open_stream(self):
        if self.role != 'client':
            raise ProtocolError('only the client opens streams')
        if len(self.streams) >= self.max_streams:
            raise StreamLimit()
        sid = self._next_sid
        self._next_sid += 2
        self._max_sid = sid
        self.streams[sid] = _Stream(sid, self.win)
        self._emit(T_OPEN, sid)
        return sid

    def can_send(self, sid):
        st = self.streams.get(sid)
        if st is None or st.local_fin:
            return 0
        return max(0, min(st.send_win, self.send_sess))

    def send(self, sid, data):
        """→ تعداد بایتِ پذیرفته‌شده (حداکثر MAX_FRAME؛ ۰ = اعتبار تمام است، منتظر ('window', …) بمانید)."""
        n = min(len(data), self.can_send(sid), MAX_FRAME)
        if n <= 0:
            return 0
        st = self.streams[sid]
        st.send_win -= n
        self.send_sess -= n
        self._emit(T_DATA, sid, bytes(data[:n]))
        self.tx_bytes += n
        return n

    def consumed(self, sid, n):
        """n بایت از دادهٔ این stream به مصرف‌کننده (سوکت) رسید؛ در صورت لزوم WINDOW تولید می‌شود."""
        st = self.streams.get(sid)
        if st is None or n <= 0:
            return
        take = min(int(n), st.recv_pending)
        st.recv_pending -= take
        st.ack_pending += take
        self.recv_sess_pending -= take
        self.ack_sess += take
        if st.ack_pending >= max(1, self.win // 2):
            self._emit(T_WINDOW, sid, struct.pack('>I', st.ack_pending))
            st.ack_pending = 0
        self._flush_sess_ack()

    def _flush_sess_ack(self):
        if self.ack_sess >= max(1, self.sess_win // 2):
            self._emit(T_WINDOW, 0, struct.pack('>I', self.ack_sess))
            self.ack_sess = 0

    def _remove(self, sid):
        st = self.streams.pop(sid, None)
        if st is not None and st.recv_pending:          # دادهٔ نرسیده به مصرف‌کننده: اعتبار نشست را پس بده
            self.recv_sess_pending -= st.recv_pending
            self.ack_sess += st.recv_pending
            st.recv_pending = 0
            self._flush_sess_ack()

    def close(self, sid, full=True):
        """full=True: بستن کامل؛ full=False: FIN (دیگر نمی‌نویسم ولی می‌خوانم)."""
        st = self.streams.get(sid)
        if st is None:
            return
        if full:
            self._emit(T_CLOSE, sid, b'\x01')
            self._remove(sid)
        elif not st.local_fin:
            st.local_fin = True
            self._emit(T_CLOSE, sid, b'\x00')
            if st.remote_fin:
                self._remove(sid)

    def reset(self, sid, reason=RESET_INTERNAL):
        if sid in self.streams:
            self._remove(sid)
        self._emit(T_RESET, sid, bytes([reason & 0xFF]))

    def ping(self):
        tok = os.urandom(8)
        self._emit(T_PING, 0, tok)
        return tok

    # ---- فریم دریافتی ----
    def handle_frame(self, ft, sid, payload):
        ev = []
        if ft == T_OPEN:
            if self.role != 'agent' or sid == 0 or sid % 2 == 0 or sid <= self._max_sid or payload:
                raise ProtocolError('bad OPEN')
            self._max_sid = sid
            if len(self.streams) >= self.max_streams:
                self._emit(T_RESET, sid, bytes([RESET_REFUSED]))
                return ev
            self.streams[sid] = _Stream(sid, self.win)
            ev.append(('open', sid))
        elif ft == T_DATA:
            st = self.streams.get(sid)
            if st is None:
                if not self._is_late(sid):
                    raise ProtocolError('DATA for unknown stream')
                self.ack_sess += len(payload)                # فریم دیرهنگام: دور ریخته ولی اعتبار نشست برگردانده می‌شود
                self._flush_sess_ack()
                return ev
            ln = len(payload)
            if st.remote_fin:
                raise ProtocolError('DATA after FIN')
            if ln == 0:
                return ev
            if st.recv_pending + ln > self.win:
                raise ProtocolError('stream window exceeded')
            if self.recv_sess_pending + ln > self.sess_win:
                raise ProtocolError('session window exceeded')
            st.recv_pending += ln
            self.recv_sess_pending += ln
            self.rx_bytes += ln
            ev.append(('data', sid, payload))
        elif ft == T_CLOSE:
            if len(payload) != 1 or payload[0] not in (0, 1):
                raise ProtocolError('bad CLOSE')
            st = self.streams.get(sid)
            if st is None:
                if not self._is_late(sid):
                    raise ProtocolError('CLOSE for unknown stream')
                return ev
            if payload[0] == 0:
                st.remote_fin = True
                ev.append(('close', sid, 0))
                if st.local_fin:
                    self._remove(sid)
            else:
                self._remove(sid)
                ev.append(('close', sid, 1))
        elif ft == T_RESET:
            if len(payload) != 1:
                raise ProtocolError('bad RESET')
            if sid in self.streams:
                self._remove(sid)
                ev.append(('reset', sid, payload[0]))
            elif not self._is_late(sid):
                raise ProtocolError('RESET for unknown stream')
        elif ft == T_WINDOW:
            if len(payload) != 4:
                raise ProtocolError('bad WINDOW')
            inc = struct.unpack('>I', payload)[0]
            if inc == 0 or inc > MAX_CREDIT:
                raise ProtocolError('bad WINDOW increment')
            if sid == 0:
                if self.send_sess + inc > MAX_CREDIT:
                    raise ProtocolError('session credit overflow')
                self.send_sess += inc
                ev.append(('window', 0))
            else:
                st = self.streams.get(sid)
                if st is None:
                    if not self._is_late(sid):
                        raise ProtocolError('WINDOW for unknown stream')
                    return ev
                if st.send_win + inc > MAX_CREDIT:
                    raise ProtocolError('stream credit overflow')
                st.send_win += inc
                ev.append(('window', sid))
        elif ft == T_PING:
            if len(payload) != 8:
                raise ProtocolError('bad PING')
            self._emit(T_PONG, 0, payload)
            ev.append(('ping',))
        elif ft == T_PONG:
            if len(payload) != 8:
                raise ProtocolError('bad PONG')
            ev.append(('pong', payload))
        else:
            raise ProtocolError('unexpected frame type %d' % ft)
        return ev


class E2ESession(object):
    """
    نشست سرتاسری: TlsPipe + احراز هویت (پین اثرانگشت + HMAC) + MuxSession، بدون I/O.
      role='agent'  (TLS سرور)  : پس از TLS چالش می‌فرستد؛ با پاسخ درست AUTH_OK و HELLO می‌دهد.
      role='client' (TLS کلاینت): اثرانگشت گواهی را با fp می‌سنجد (ناهمخوان ⇒ ('pin_fail',) پیش از ارسال هر راز)، به چالش جواب می‌دهد.
    feed(بایت‌های شبکه) → رویدادها: ('ready', info) | ('auth_fail',) | ('pin_fail',) | ('error', متن) | ('closed',) + رویدادهای mux.
    take_out() → بایت‌های آمادهٔ ارسال روی حامل. start() فقط برای کلاینت لازم است (ClientHello).
    """

    def __init__(self, role, ctx, e2e_key, fp, win=DEFAULT_WIN, sess=DEFAULT_SESS, max_streams=DEFAULT_MS, name=''):
        if role not in ('agent', 'client'):
            raise ValueError('role')
        self.role = role
        self.tls = TlsPipe(ctx, server_side=(role == 'agent'))
        self.key, self.fp = bytes(e2e_key), bytes(fp)
        self.mux = MuxSession(role, win, sess, max_streams)
        self.parser = FrameParser()
        self.state = 'tls'
        self.nonce = None
        self.name = str(name or '')[:40]
        self.closed = False
        self.error = ''
        self.info = None
        self.created = time.monotonic()
        self.bytes_in = self.bytes_out = 0

    def start(self):
        try:
            self.tls.feed(b'')
        except TlsError as e:
            self._fail(str(e))

    def _fail(self, msg):
        self.closed = True
        self.error = self.error or msg
        return [('error', msg)]

    def _send(self, ft, sid=0, payload=b''):
        self.tls.write(pack_frame(ft, sid, payload))

    # ---- دریافت ----
    def feed(self, data):
        ev = []
        if self.closed:
            return ev
        self.bytes_in += len(data)
        try:
            plains = self.tls.feed(data)
            if self.tls.handshake_done and self.state == 'tls':
                ev.extend(self._tls_up())
            for chunk in plains:
                if self.closed:
                    break
                for ft, sid, payload in self.parser.feed(chunk):
                    ev.extend(self._frame(ft, sid, payload))
                    if self.closed:
                        break
            if self.tls.closed and not self.closed:
                self.closed = True
                ev.append(('closed',))
        except (ProtocolError, TlsError) as e:
            ev.extend(self._fail(str(e)))
        return ev

    def _tls_up(self):
        if self.role == 'client':
            der = self.tls.peer_cert_der()
            if not der or not hmac.compare_digest(cert_fp_from_der(der), self.fp):
                self.closed = True
                self.error = 'pin'
                return [('pin_fail',)]
            self.state = 'auth'
            return []
        self.nonce = os.urandom(32)
        self._send(T_AUTH_CHALLENGE, 0, self.nonce)
        self.state = 'auth'
        return []

    def _frame(self, ft, sid, payload):
        st = self.state
        if self.role == 'agent':
            if st == 'auth':
                if ft != T_AUTH_RESPONSE or len(payload) != 32:
                    raise ProtocolError('expected AUTH_RESPONSE')
                if hmac.compare_digest(payload, auth_response(self.key, self.nonce, self.fp)):
                    self._send(T_AUTH_OK)
                    self._send(T_HELLO, 0, json.dumps({'v': PROTO_V, 'ms': self.mux.max_streams, 'win': self.mux.win,
                                                       'sess': self.mux.sess_win, 'name': self.name},
                                                      separators=(',', ':'), ensure_ascii=False).encode('utf-8'))
                    self.state = 'ready'
                    self.info = {'name': self.name}
                    return [('ready', self.info)]
                self._send(T_AUTH_FAIL)
                self.closed = True
                self.error = 'auth'
                return [('auth_fail',)]
        else:
            if st == 'auth':
                if ft != T_AUTH_CHALLENGE or len(payload) != 32:
                    raise ProtocolError('expected AUTH_CHALLENGE')
                self._send(T_AUTH_RESPONSE, 0, auth_response(self.key, payload, self.fp))
                self.state = 'auth2'
                return []
            if st == 'auth2':
                if ft == T_AUTH_FAIL:
                    self.closed = True
                    self.error = 'auth'
                    return [('auth_fail',)]
                if ft != T_AUTH_OK:
                    raise ProtocolError('expected AUTH_OK')
                self.state = 'hello'
                return []
            if st == 'hello':
                if ft != T_HELLO:
                    raise ProtocolError('expected HELLO')
                try:
                    h = json.loads(payload.decode('utf-8'))
                    if not isinstance(h, dict) or h.get('v') != PROTO_V:
                        raise ValueError('version')
                    self.mux.configure(int(h['win']), int(h['sess']), int(h['ms']))
                    self.name = str(h.get('name', ''))[:40]
                except ProtocolError:
                    raise
                except (ValueError, KeyError, TypeError):
                    raise ProtocolError('bad HELLO')
                self.state = 'ready'
                self.info = {'name': self.name, 'ms': self.mux.max_streams, 'win': self.mux.win, 'sess': self.mux.sess_win}
                return [('ready', self.info)]
        if st != 'ready':
            raise ProtocolError('frame before authentication')
        return self.mux.handle_frame(ft, sid, payload)

    # ---- ارسال ----
    def take_out(self):
        if self.closed and not self.tls.handshake_done:
            return b''
        try:
            data = self.mux.take_out()
            if data and self.tls.handshake_done:
                self.tls.write(data)
            out = self.tls.take_out()
        except TlsError as e:
            self._fail(str(e))
            return b''
        self.bytes_out += len(out)
        return out

    def shutdown(self):
        """close_notify (پس از آن take_out را بگیرید)."""
        self.tls.shutdown()
        self.closed = True

    @property
    def ready(self):
        return self.state == 'ready' and not self.closed

    # ---- میان‌بر mux ----
    def open_stream(self):
        return self.mux.open_stream()

    def send(self, sid, data):
        return self.mux.send(sid, data) if self.ready else 0

    def can_send(self, sid):
        return self.mux.can_send(sid) if self.ready else 0

    def consumed(self, sid, n):
        self.mux.consumed(sid, n)

    def close_stream(self, sid, full=True):
        self.mux.close(sid, full)

    def reset_stream(self, sid, reason=RESET_INTERNAL):
        self.mux.reset(sid, reason)

    def ping(self):
        return self.mux.ping()


####################################################################################################
# بخش 2 از 7 — WebSocket کوچک RFC 6455 (intranet_ws)
####################################################################################################
#
# intranet_ws.py — WebSocket کوچک (RFC 6455) برای «دسترسی از بیرون شبکه» (BMT-30)
#
# فقط کتابخانهٔ استاندارد پایتون (بدون هیچ وابستگی)؛ هم عامل تونل داخل ARM و هم برنامهٔ BMT Remote (کلاینت ویندوز) از همین فایل استفاده
# می‌کنند. این ماژول سه کار می‌کند:
#
#   • WsParser          پارسر افزایشی فریم‌ها (بدون I/O): هر تکه بایت را بگیر، پیام‌های کامل را تحویل بگیر. هر دو سمت (کلاینت/سرور)،
#                       قطعه‌قطعه‌بودن پیام، ping/pong/close، سقف اندازهٔ پیام و بررسی ماسک طبق RFC.
#   • build_frame       ساخت فریم (با ماسک برای کلاینت).
#   • open_ws           اتصال مسدودکننده (با مهلت): DNS + TCP + TLS (عادی یا «پین‌شده با اثرانگشت گواهی») + ارتقا به WebSocket.
#                       خروجی: (سوکت TLS، بایت‌های اضافهٔ بعد از سرایند، سرایندهای پاسخ).
#   • health_check      آزمایش GET /health یک رله (بدون دنبال‌کردن redirect، حداکثر ۴ KiB).
#
# نکتهٔ امنیتی: اعتبارسنجی گواهی رله دو حالت دارد: (۱) گواهی معتبر عمومی (Cloudflare یا دامنه با Let's Encrypt) با create_default_context، یا (۲) رلهٔ
# خودامضا روی VPS: اعتبارسنجی عادی خاموش و «اثرانگشت SHA-256 گواهی» (pin) با hmac.compare_digest سنجیده می‌شود.
#

GUID = b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
OP_CONT, OP_TEXT, OP_BIN, OP_CLOSE, OP_PING, OP_PONG = 0, 1, 2, 8, 9, 10
MAX_HEADER = 16384
DEFAULT_MAX_MESSAGE = 65536 + 64          # سقف ۶۴ KiB برای هر پیام (+ سرریز کوچک برای پیشوند cid)


class WsError(Exception):
    """خطای پروتکل WebSocket. code = کد بستن پیشنهادی (RFC 6455 §7.4)."""

    def __init__(self, msg, code=1002):
        Exception.__init__(self, msg)
        self.code = code


class WsHandshakeError(WsError):
    """پاسخ غیر 101 به درخواست ارتقا. status = کد HTTP، error = مقدار کلید error در بدنهٔ JSON (اگر بود)."""

    def __init__(self, status, body='', error=''):
        WsError.__init__(self, 'HTTP %s' % status, 1002)
        self.status = int(status)
        self.body = body
        self.error = error


class PinError(WsError):
    """اثرانگشت گواهی رله با «پین» نمی‌خواند."""

    def __init__(self):
        WsError.__init__(self, 'relay certificate pin mismatch', 1002)


# ─────────────────────────── ابزارهای کوچک ───────────────────────────
def _b64u_dec(s):
    if isinstance(s, str):
        s = s.encode('ascii')
    return base64.urlsafe_b64decode(s + b'=' * (-len(s) % 4))


def accept_key(key):
    """مقدار Sec-WebSocket-Accept برای کلید داده‌شده."""
    if isinstance(key, str):
        key = key.encode('ascii')
    return base64.b64encode(hashlib.sha1(key + GUID).digest()).decode('ascii')


def mask_bytes(data, mask):
    """XOR با کلید ۴ بایتی (سریع: با عدد بزرگ پایتون، نه حلقهٔ بایتی)."""
    n = len(data)
    if n == 0:
        return b''
    key = (mask * (n // 4 + 1))[:n]
    return (int.from_bytes(data, 'big') ^ int.from_bytes(key, 'big')).to_bytes(n, 'big')


def build_frame(opcode, payload=b'', mask=False, fin=True):
    """یک فریم کامل می‌سازد. کلاینت باید mask=True بدهد؛ سرور mask=False."""
    n = len(payload)
    b0 = (0x80 if fin else 0) | (opcode & 0x0F)
    mbit = 0x80 if mask else 0
    if n < 126:
        hdr = struct.pack('>BB', b0, mbit | n)
    elif n < 65536:
        hdr = struct.pack('>BBH', b0, mbit | 126, n)
    else:
        hdr = struct.pack('>BBQ', b0, mbit | 127, n)
    if mask:
        mk = os.urandom(4)
        return hdr + mk + mask_bytes(payload, mk)
    return hdr + payload


def close_payload(code=1000, reason=''):
    return struct.pack('>H', int(code)) + str(reason or '').encode('utf-8')[:120]


class WsParser(object):
    """
    پارسر افزایشی فریم‌های WebSocket.
      server_side=False : این سمت «کلاینت» است و فریم‌های بی‌ماسک از سرور می‌گیرد؛
      server_side=True  : این سمت «سرور» است و فریم‌های ماسک‌دار از کلاینت می‌گیرد.
    feed(bytes) → فهرست (نوع، مقدار): ('text', str) | ('binary', bytes) | ('ping', bytes) | ('pong', bytes) | ('close', (code, reason)).
    هر تخلف WsError می‌اندازد (code = کد بستن مناسب)؛ پس از آن نباید feed را ادامه داد.
    """

    def __init__(self, server_side=False, max_message=DEFAULT_MAX_MESSAGE):
        self.server_side = bool(server_side)
        self.max_message = int(max_message)
        self._buf = bytearray()
        self._frag_op = None
        self._frag = bytearray()

    def feed(self, data=b''):
        buf = self._buf
        if data:
            buf += data
        out = []
        pos, n = 0, len(buf)
        while True:
            if n - pos < 2:
                break
            b0, b1 = buf[pos], buf[pos + 1]
            if b0 & 0x70:
                raise WsError('RSV bits are not supported', 1002)
            fin = bool(b0 & 0x80)
            op = b0 & 0x0F
            masked = bool(b1 & 0x80)
            ln = b1 & 0x7F
            hl = 2
            if ln == 126:
                if n - pos < 4:
                    break
                ln, hl = (buf[pos + 2] << 8) | buf[pos + 3], 4
            elif ln == 127:
                if n - pos < 10:
                    break
                ln, hl = struct.unpack_from('>Q', buf, pos + 2)[0], 10
                if ln >> 63:
                    raise WsError('invalid 64-bit length', 1002)
            if self.server_side and not masked:
                raise WsError('client frames must be masked', 1002)
            if not self.server_side and masked:
                raise WsError('server frames must not be masked', 1002)
            if op >= 8:
                if not fin or ln > 125:
                    raise WsError('invalid control frame', 1002)
            elif ln > self.max_message:
                raise WsError('message too big', 1009)
            ml = 4 if masked else 0
            total = hl + ml + ln
            if n - pos < total:
                break
            start = pos + hl + ml
            if masked:
                payload = mask_bytes(bytes(buf[start:start + ln]), bytes(buf[pos + hl:pos + hl + 4]))
            else:
                payload = bytes(buf[start:start + ln])
            pos += total
            if op == OP_CONT:
                if self._frag_op is None:
                    raise WsError('unexpected continuation frame', 1002)
                self._frag += payload
                if len(self._frag) > self.max_message:
                    raise WsError('message too big', 1009)
                if fin:
                    out.append(self._finish(self._frag_op, bytes(self._frag)))
                    self._frag_op, self._frag = None, bytearray()
            elif op in (OP_TEXT, OP_BIN):
                if self._frag_op is not None:
                    raise WsError('data frame inside fragmented message', 1002)
                if fin:
                    out.append(self._finish(op, payload))
                else:
                    self._frag_op, self._frag = op, bytearray(payload)
            elif op == OP_PING:
                out.append(('ping', payload))
            elif op == OP_PONG:
                out.append(('pong', payload))
            elif op == OP_CLOSE:
                if len(payload) == 0:
                    out.append(('close', (1005, '')))
                elif len(payload) == 1:
                    raise WsError('invalid close payload', 1002)
                else:
                    out.append(('close', (struct.unpack('>H', payload[:2])[0], payload[2:].decode('utf-8', 'replace'))))
            else:
                raise WsError('unknown opcode', 1002)
        if pos:
            del buf[:pos]
        return out

    @staticmethod
    def _finish(op, data):
        if op == OP_TEXT:
            try:
                return ('text', data.decode('utf-8'))
            except UnicodeDecodeError:
                raise WsError('invalid UTF-8 in text message', 1007)
        return ('binary', data)


# ─────────────────────────── اتصال مسدودکننده ───────────────────────────
def tls_context(pinned=False):
    """pinned=True: اعتبارسنجی عادی خاموش (اثرانگشت را خود فراخواننده می‌سنجد). وگرنه اعتبارسنجی کامل با ریشه‌های سیستم (و certifi اگر هست)."""
    if pinned:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        except Exception:
            pass
        return ctx
    ctx = ssl.create_default_context()
    try:
        import certifi
        ctx.load_verify_locations(certifi.where())
    except Exception:
        pass
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except Exception:
        pass
    return ctx


def pin_matches(tls_sock, pin):
    """pin: اثرانگشت SHA-256 گواهی (DER) به‌صورت base64url (۴۳ نویسه) یا ۳۲ بایت خام."""
    want = pin if isinstance(pin, (bytes, bytearray)) else _b64u_dec(pin)
    der = tls_sock.getpeercert(binary_form=True)
    if not der:
        return False
    return hmac.compare_digest(hashlib.sha256(der).digest(), bytes(want))


def _parse_url(url, allow_insecure=False):
    u = urlsplit(str(url or '').strip())
    scheme = (u.scheme or '').lower()
    if scheme in ('https', 'wss'):
        tls = True
    elif scheme in ('http', 'ws') and allow_insecure:
        tls = False
    else:
        raise ValueError('only https:// addresses are accepted')
    host = u.hostname
    if not host:
        raise ValueError('address has no host')
    try:
        port = u.port or (443 if tls else 80)
    except ValueError:
        raise ValueError('invalid port')
    return tls, host, port, (u.path or '/') + (('?' + u.query) if u.query else '')


def _host_header(host, port, tls):
    h = '[%s]' % host if ':' in host else host
    default = 443 if tls else 80
    return h if port == default else '%s:%d' % (h, port)


def _connect(host, port, tls, timeout, pin):
    raw = socket.create_connection((host, port), timeout=timeout)
    if not tls:
        return raw
    try:
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    ctx = tls_context(pinned=bool(pin))
    try:
        s = ctx.wrap_socket(raw, server_hostname=host)
    except Exception:
        raw.close()
        raise
    try:
        if pin and not pin_matches(s, pin):
            raise PinError()
    except Exception:
        s.close()
        raise
    s.settimeout(timeout)
    return s


def _read_head(sock, deadline):
    buf = b''
    while b'\r\n\r\n' not in buf:
        if len(buf) > MAX_HEADER:
            raise WsError('response header too large')
        left = deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout('timed out reading response')
        sock.settimeout(min(left, 10))
        chunk = sock.recv(4096)
        if not chunk:
            raise WsError('connection closed during handshake')
        buf += chunk
    head, _, rest = buf.partition(b'\r\n\r\n')
    return head, rest


def _parse_head(head):
    lines = head.decode('latin-1').split('\r\n')
    parts = lines[0].split(' ', 2)
    if len(parts) < 2 or not parts[0].startswith('HTTP/'):
        raise WsError('bad HTTP response')
    try:
        status = int(parts[1])
    except ValueError:
        raise WsError('bad HTTP status')
    hdrs = {}
    for ln in lines[1:]:
        k, sep, v = ln.partition(':')
        if sep:
            hdrs[k.strip().lower()] = v.strip()
    return status, hdrs


def _read_body(sock, hdrs, rest, deadline, limit=4096):
    body = rest
    try:
        want = min(int(hdrs.get('content-length', '0') or 0), limit)
    except ValueError:
        want = 0
    try:
        while len(body) < want:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            sock.settimeout(min(left, 5))
            chunk = sock.recv(4096)
            if not chunk:
                break
            body += chunk
    except (socket.timeout, OSError):
        pass
    return body[:limit].decode('utf-8', 'replace')


def _json_error(text):
    try:
        v = json.loads(text)
        return str(v.get('error', ''))[:60] if isinstance(v, dict) else ''
    except Exception:
        return ''


def open_ws(url, headers=None, timeout=8.0, pin=None, allow_insecure=False):
    """
    اتصال WebSocket مسدودکننده. → (sock، leftover، response_headers)
      url   : wss://میزبان[:پورت]/مسیر  (https:// هم پذیرفته می‌شود)
      pin   : (اختیاری) اثرانگشت SHA-256 گواهی رله (base64url). اگر داده شود اعتبارسنجی عادی خاموش و فقط پین سنجیده می‌شود.
      خطاها: WsHandshakeError (پاسخ غیر 101)، PinError، WsError، ssl.SSLError، OSError، socket.timeout، ValueError (آدرس بد).
    """
    tls, host, port, path = _parse_url(url, allow_insecure)
    deadline = time.monotonic() + float(timeout) * 2
    sock = _connect(host, port, tls, timeout, pin)
    try:
        key = base64.b64encode(os.urandom(16)).decode('ascii')
        lines = ['GET %s HTTP/1.1' % path, 'Host: %s' % _host_header(host, port, tls), 'Upgrade: websocket',
                 'Connection: Upgrade', 'Sec-WebSocket-Key: %s' % key, 'Sec-WebSocket-Version: 13', 'User-Agent: BMT']
        for k, v in (headers or {}).items():
            v = str(v)
            if '\r' in v or '\n' in v or '\r' in str(k) or '\n' in str(k):
                raise ValueError('invalid header')
            lines.append('%s: %s' % (k, v))
        sock.settimeout(timeout)
        sock.sendall(('\r\n'.join(lines) + '\r\n\r\n').encode('ascii'))
        head, rest = _read_head(sock, deadline)
        status, hdrs = _parse_head(head)
        if status != 101:
            body = _read_body(sock, hdrs, rest, deadline)
            raise WsHandshakeError(status, body, _json_error(body))
        if 'websocket' not in hdrs.get('upgrade', '').lower() or 'upgrade' not in hdrs.get('connection', '').lower():
            raise WsError('server did not upgrade the connection')
        if not hmac.compare_digest(hdrs.get('sec-websocket-accept', ''), accept_key(key)):
            raise WsError('bad Sec-WebSocket-Accept')
        return sock, rest, hdrs
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def health_check(url, pin=None, timeout=8.0):
    """
    GET /health روی رله (بدون دنبال‌کردن redirect، حداکثر ۴ KiB از پاسخ).
    → {'status': کد HTTP، 'json': dict|None، 'ms': میلی‌ثانیه، 'location': مقصد redirect (اگر بود)}
    """
    tls, host, port, _ = _parse_url(url)
    t0 = time.monotonic()
    deadline = t0 + float(timeout) * 2
    sock = _connect(host, port, tls, timeout, pin)
    try:
        req = 'GET /health HTTP/1.1\r\nHost: %s\r\nUser-Agent: BMT\r\nAccept: application/json\r\nConnection: close\r\n\r\n' % \
              _host_header(host, port, tls)
        sock.settimeout(timeout)
        sock.sendall(req.encode('ascii'))
        head, rest = _read_head(sock, deadline)
        status, hdrs = _parse_head(head)
        body = rest
        try:
            while len(body) < 4096:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                sock.settimeout(min(left, 5))
                chunk = sock.recv(4096)
                if not chunk:
                    break
                body += chunk
        except (socket.timeout, OSError):
            pass
        text = body[:4096].decode('utf-8', 'replace')
        try:
            data = json.loads(text)
            if not isinstance(data, dict):
                data = None
        except Exception:
            data = None
        return {'status': status, 'json': data, 'ms': int((time.monotonic() - t0) * 1000), 'location': hdrs.get('location', '')}
    finally:
        try:
            sock.close()
        except Exception:
            pass


####################################################################################################
# بخش 3 از 7 — ذخیرهٔ کدهای اتصال با DPAPI (profiles)
####################################################################################################
#
# profiles.py — ذخیرهٔ کدهای اتصال در BMT Remote
#
# کد اتصال «راز» است. روی ویندوز فقط با DPAPI (حساب ویندوزِ همین کاربر، entropy ثابت «bmt-remote-v1») رمز و در
# %APPDATA%\BMT Remote\profiles.json ذخیره می‌شود؛ متن ساده هرگز روی دیسک نمی‌ماند. هر جا DPAPI نباشد یا کار نکند (مثلاً غیر ویندوز) «به خاطر سپردن»
# انجام نمی‌شود و کد فقط در حافظهٔ همین اجرا می‌ماند (و به کاربر گفته می‌شود). اگر «به خاطر بسپار» خاموش باشد هیچ‌چیز (حتی نام) ذخیره نمی‌شود.
# ردیف‌ها: {id, name, saved_at, blob, revoked, last_route} — revoked یعنی سرور این کد را نپذیرفت (باطل‌شده)؛ last_route راز نیست.
#

APP_NAME = 'BMT Remote'
_ENTROPY = b'bmt-remote-v1'


class ProfileError(Exception):
    pass


def app_dir(base=None):
    root = base or os.environ.get('APPDATA') or os.path.join(os.path.expanduser('~'), '.config')
    d = os.path.join(root, APP_NAME)
    os.makedirs(d, exist_ok=True)
    return d


def _dpapi(data, protect):
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]

    def mk(b):
        buf = ctypes.create_string_buffer(b, len(b))
        return Blob(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    blob_in, keep1 = mk(data)
    ent, keep2 = mk(_ENTROPY)
    out = Blob()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if not fn(ctypes.byref(blob_in), None, ctypes.byref(ent), None, None, 0, ctypes.byref(out)):
        raise ProfileError('DPAPI failed')
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


class DpapiProtector(object):
    """DPAPI ویندوز. روی سیستم‌های دیگر available=False است و ذخیره انجام نمی‌شود."""
    available = sys.platform == 'win32'

    def protect(self, text):
        if not self.available:
            raise ProfileError('ذخیرهٔ امن (DPAPI) فقط روی ویندوز ممکن است؛ کد فقط در همین اجرا نگه داشته می‌شود.')
        try:
            return base64.b64encode(_dpapi(text.encode('utf-8'), True)).decode('ascii')
        except Exception:
            raise ProfileError('ذخیرهٔ امن با حساب ویندوز ممکن نشد؛ کد فقط در همین اجرا نگه داشته می‌شود.')

    def unprotect(self, blob):
        try:
            return _dpapi(base64.b64decode(blob), False).decode('utf-8')
        except Exception:
            raise ProfileError('کد ذخیره‌شده خوانده نشد (شاید با حساب ویندوز دیگری ذخیره شده)؛ کد را دوباره وارد کنید.')


class Store(object):
    """protector قابل‌تزریق است (آزمون‌ها یک protector ساختگی می‌دهند)."""

    def __init__(self, base=None, protector=None):
        self.protector = protector or DpapiProtector()
        self.path = os.path.join(app_dir(base), 'profiles.json')
        self.data = {'v': 1, 'last': '', 'items': []}
        self._mem = {}                                  # name → کد (فقط در حافظه؛ وقتی ذخیرهٔ امن ممکن نیست)
        self.load()

    # ---- فایل ----
    def load(self):
        try:
            with open(self.path, 'r', encoding='utf-8') as f:
                d = json.load(f)
            if isinstance(d, dict) and isinstance(d.get('items'), list):
                self.data = {'v': 1, 'last': str(d.get('last', '')), 'items': [i for i in d['items'] if isinstance(i, dict) and i.get('name')]}
        except (OSError, ValueError):
            pass

    def save(self):
        tmp = self.path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(self.data, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # ---- ردیف‌ها ----
    def _find(self, name):
        for p in self.data['items']:
            if p['name'] == name:
                return p
        return None

    def names(self):
        out = [p['name'] for p in self.data['items']]
        return out + [n for n in self._mem if n not in out]

    def is_revoked(self, name):
        p = self._find(name)
        return bool(p and p.get('revoked'))

    def put(self, name, code, remember=True):
        """→ (نام نهایی، یادداشت برای کاربر یا ''). remember=False: هیچ‌چیز ذخیره نمی‌شود."""
        name = (name or '').strip()[:40] or 'اتصال'
        if not remember:
            return name, ''
        try:
            blob = self.protector.protect(code)
        except ProfileError as e:
            self._mem[name] = code
            return name, str(e)
        p = self._find(name)
        if p is None:
            p = {'id': uuid.uuid4().hex, 'name': name}
            self.data['items'].append(p)
        p.update(saved_at=time.strftime('%Y-%m-%dT%H:%M:%S'), blob=blob, revoked=False, last_route=p.get('last_route', ''))
        self._mem.pop(name, None)
        self.data['last'] = name
        self.save()
        return name, ''

    def get_code(self, name):
        if name in self._mem:
            return self._mem[name]
        p = self._find(name)
        if not p or not p.get('blob'):
            return ''
        return self.protector.unprotect(p['blob'])

    def mark_revoked(self, name, flag=True):
        p = self._find(name)
        if p is not None and bool(p.get('revoked')) != bool(flag):
            p['revoked'] = bool(flag)
            self.save()

    def last_route(self, name):
        return (self._find(name) or {}).get('last_route', '')

    def set_last_route(self, name, key):
        p = self._find(name)
        if p is not None and p.get('last_route') != key:
            p['last_route'] = key
            self.save()

    def delete(self, name):
        self._mem.pop(name, None)
        self.data['items'] = [p for p in self.data['items'] if p['name'] != name]
        if self.data.get('last') == name:
            self.data['last'] = ''
        self.save()

    def last(self):
        return self.data.get('last', '')


####################################################################################################
# بخش 4 از 7 — نشست رمزنگاری‌شده و مسیرها (remote_session)
####################################################################################################
#
# remote_session.py — نشست BMT Remote (کلاینت ویندوز «دسترسی از بیرون شبکه»)
#
# یک «نشست» یک اتصال رمزنگاری‌شدهٔ سرتاسری به ARM است. مسیرهای کد اتصال را به ترتیب (یا با اولویت آخرین مسیر موفق) امتحان می‌کند:
#    cf  → رلهٔ Cloudflare،   vps → رلهٔ VPS،   dir → اتصال مستقیم (پورت‌فورواردینگ)
# هر مسیری که شکست بخورد، مسیر بعدی امتحان می‌شود؛ اگر همه شکست بخورند دلیلِ آگاهی‌بخش‌ترین خطا به کاربر گزارش می‌شود.
#
# یک thread (نشست) مالک حامل، TLS و mux است. هر اتصال مرورگر (در local_gate) یک StreamHandle می‌گیرد و فقط از راه آن حرف می‌زند؛ پس هیچ
# قفل مشترکی روی وضعیت mux نیست. اگر ارتباط قطع شود نشست خودش با تأخیر فزاینده دوباره وصل می‌شود (مگر خطای قطعی مثل کد باطل‌شده).
#

CONNECT_TIMEOUT = 8.0
HANDSHAKE_TIMEOUT = 8.0
WS_PING_EVERY = 25.0
E2E_PING_EVERY = 30.0
DEAD_AFTER = 80.0
WS_PIECE = 60000

# اولویت نمایش دلیل شکست وقتی همهٔ مسیرها شکست می‌خورند (کوچک‌تر = آگاهی‌بخش‌تر)
_PRIORITY = ['pin', 'auth', 'relay_pin', 'busy', 'agent_offline', 'denied', 'ratelimit', 'tls', 'relay', 'proto', 'net']
_FATAL = frozenset(['auth', 'pin', 'relay_pin'])

REASON_FA = {
    'auth': 'سرور کد اتصال را نپذیرفت (احتمالاً باطل شده). کد تازه را از مدیر بگیرید.',
    'pin': 'هویت سرور تأیید نشد؛ کد قدیمی است یا کسی در مسیر دخالت می‌کند. اتصال قطع شد؛ از مدیر کد تازه بگیرید.',
    'relay_pin': 'گواهی رله با «پین» داخل کد نمی‌خواند؛ کد قدیمی است یا کسی در مسیر دخالت می‌کند. از مدیر کد تازه بگیرید.',
    'agent_offline': 'سرور سازمان فعلاً به رله وصل نیست (برنامهٔ ربات بسته است یا اینترنت سرور قطع است).',
    'busy': 'ظرفیت کاربران بیرونی پر است؛ چند دقیقه بعد دوباره امتحان کنید.',
    'denied': 'سرور اتصال را رد کرد (شبکه یا کشور شما مجاز نیست، تلاش ناموفق زیاد بوده، یا ظرفیت پر است).',
    'ratelimit': 'رله موقتاً درخواست‌ها را محدود کرده است؛ کمی صبر کنید.',
    'tls': 'خطای امنیتی TLS در اتصال به رله (گواهی نامعتبر یا اتصال دستکاری‌شده).',
    'relay': 'پاسخ ناشناخته از رله؛ نشانی رله درست است؟',
    'proto': 'نسخهٔ این برنامه با سرور سازگار نیست. نسخهٔ تازهٔ BMT Remote را از مدیر بگیرید.',
    'net': 'اینترنت یا دسترسی به رله برقرار نیست.',
    'lost': 'اتصال قطع شد؛ در حال اتصال مجدد…',
    'agent_gone': 'سرور شرکت قطع یا عوض شد؛ در حال اتصال مجدد…',
    'kicked': 'مدیر ارتباط شما را قطع کرد.',
    'timeout': 'پاسخی از سرور نیامد؛ در حال اتصال مجدد…',
}
ROUTE_FA = {'cf': 'Cloudflare', 'vps': 'سرور مجازی (VPS)', 'dir': 'اتصال مستقیم'}


class RouteFailure(Exception):
    """شکست یک مسیر. conclusive=True یعنی «خودِ عامل ARM» (پس از تأیید پین گواهی) گفته کد نادرست است؛ مسیر دیگری هم جواب نمی‌دهد."""

    def __init__(self, reason, detail='', fatal=None, conclusive=False):
        Exception.__init__(self, reason)
        self.reason, self.detail = reason, detail
        self.fatal = (reason in _FATAL) if fatal is None else fatal
        self.conclusive = conclusive


class CarrierClosed(Exception):
    def __init__(self, why='lost', code=0):
        Exception.__init__(self, why)
        self.why, self.code = why, code


class StreamClosed(Exception):
    pass


class Unavailable(Exception):
    def __init__(self, reason='offline'):
        Exception.__init__(self, reason)
        self.reason = reason


def route_key(r):
    return '%s|%s' % (r['m'], r.get('u') or '%s:%s' % (r.get('h'), r.get('t')))


def route_label(r):
    if r['m'] == 'dir':
        return '%s (%s:%s)' % (ROUTE_FA['dir'], r['h'], r['t'])
    host = r['u'].split('://', 1)[-1]
    return '%s (%s)' % (ROUTE_FA[r['m']], host)


# ─────────────────────────── حامل‌ها ───────────────────────────
class _Carrier(object):
    kind = ''

    def __init__(self, sock):
        self.sock = sock
        self.out = bytearray()
        sock.setblocking(False)

    def fileno(self):
        return self.sock.fileno()

    def want_write(self):
        return bool(self.out)

    def pending(self):
        p = getattr(self.sock, 'pending', None)
        return bool(p and p())

    def _recv(self):
        try:
            d = self.sock.recv(65536)
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError, InterruptedError):
            return None
        except (OSError, ssl.SSLError):
            raise CarrierClosed('net')
        if not d:
            raise CarrierClosed('eof')
        return d

    def flush(self):
        while self.out:
            try:
                n = self.sock.send(self.out[:65536])
            except (ssl.SSLWantWriteError, ssl.SSLWantReadError, BlockingIOError, InterruptedError):
                return
            except (OSError, ssl.SSLError):
                raise CarrierClosed('net')
            if n <= 0:
                return
            del self.out[:n]

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class _TcpCarrier(_Carrier):
    kind = 'tcp'

    def read(self):
        d = self._recv()
        return [] if d is None else [d]

    def send(self, data):
        self.out += data
        self.flush()

    def keepalive(self):
        pass


class _WsCarrier(_Carrier):
    kind = 'ws'

    def __init__(self, sock, leftover=b''):
        _Carrier.__init__(self, sock)
        self.parser = WsParser(server_side=False)
        try:
            self._early = self.parser.feed(leftover) if leftover else []
        except WsError:
            raise CarrierClosed('proto')

    def read(self):
        d = self._recv()
        try:
            msgs = self._early + (self.parser.feed(d) if d else [])
        except WsError:
            raise CarrierClosed('proto')
        self._early = []
        out = []
        for kind, val in msgs:
            if kind == 'binary':
                out.append(val)
            elif kind == 'ping':
                self.out += build_frame(OP_PONG, val, mask=True)
            elif kind == 'close':
                raise CarrierClosed('ws-close', val[0])
        return out

    def send(self, data):
        for i in range(0, len(data), WS_PIECE):
            self.out += build_frame(OP_BIN, data[i:i + WS_PIECE], mask=True)
        self.flush()

    def keepalive(self):
        self.out += build_frame(OP_TEXT, b'ping', mask=True)
        self.flush()


# ─────────────────────────── دستگیرهٔ stream ───────────────────────────
class StreamHandle(object):
    """سر هر اتصال مرورگر. تمام متدها از thread هندلر (local_gate) صدا زده می‌شوند و thread-safe‌اند."""
    OUT_CAP = 512 * 1024

    def __init__(self, sess, sid):
        self.sess, self.sid = sess, sid
        self._cv = threading.Condition()
        self._in = collections.deque()
        self._out = bytearray()
        self.eof = False                 # طرف مقابل تمام کرد
        self.closed = False              # این سمت بسته شد یا stream/نشست از بین رفت
        self.error = ''
        self.got_data = False

    def send(self, data, timeout=120.0):
        end = time.monotonic() + timeout
        with self._cv:
            while len(self._out) >= self.OUT_CAP and not self.closed:
                left = end - time.monotonic()
                if left <= 0:
                    raise StreamClosed('timeout')
                self._cv.wait(min(left, 1.0))
            if self.closed:
                raise StreamClosed(self.error or 'closed')
            self._out += data
        self.sess._wake()

    def recv(self, timeout=None):
        """→ bytes | b'' (پایان) | None (مهلت)."""
        end = None if timeout is None else time.monotonic() + timeout
        with self._cv:
            while not self._in and not self.eof and not self.closed:
                left = None if end is None else end - time.monotonic()
                if left is not None and left <= 0:
                    return None
                self._cv.wait(1.0 if left is None else min(left, 1.0))
            if self._in:
                return self._in.popleft()
            return b''

    def consumed(self, n):
        self.sess._post(('consumed', self.sid, n))

    def fin(self):
        self.sess._post(('fin', self.sid))

    def close(self):
        with self._cv:
            if self.closed:
                return
            self.closed = True
            self._out = bytearray()
            self._cv.notify_all()
        self.sess._post(('close', self.sid))

    # ---- از thread نشست ----
    def _push(self, data):
        with self._cv:
            self._in.append(data)
            self.got_data = True
            self._cv.notify_all()

    def _set_eof(self):
        with self._cv:
            self.eof = True
            self._cv.notify_all()

    def _kill(self, err):
        with self._cv:
            self.closed = True
            self.eof = True
            self.error = self.error or err
            self._out = bytearray()
            self._cv.notify_all()


# ─────────────────────────── نشست ───────────────────────────
class RemoteSession(object):
    """
    info: خروجی tproto.parse_code. on_state(state, info_dict) از thread نشست صدا زده می‌شود:
      state: connecting | online | reconnecting | failed | stopped ؛ info_dict: reason, detail, route, retry_in
    prefer: کلید مسیرِ آخرین اتصال موفق (اولویت اول). on_route(key) پس از اتصال موفق.
    """

    def __init__(self, info, on_state=None, log=None, prefer='', on_route=None):
        self.info = info
        self.routes = list(info['routes'])
        self.on_state = on_state or (lambda s, d: None)
        self._log = log or (lambda m: None)
        self.prefer = prefer
        self.on_route = on_route or (lambda k: None)
        self.e2e_key = derive_e2e_key(info['secret'])
        self._cmd = queue.SimpleQueue()
        self._stop = threading.Event()
        self._cv = threading.Condition()
        self._thread = None
        self._streams = {}
        self._wake_r = self._wake_w = None
        self.state = 'idle'
        self.reason = self.detail = ''
        self.route = None
        self.since = 0.0
        self.stats = {'rx': 0, 'tx': 0, 'connects': 0}
        self.rtt_ms = 0

    # ---- واسط عمومی ----
    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        a, b = socket.socketpair()
        a.setblocking(False)
        b.setblocking(False)
        self._wake_r, self._wake_w = a, b
        self._thread = threading.Thread(target=self._run, name='remote-session', daemon=True)
        self._thread.start()

    def stop(self, timeout=5.0):
        self._stop.set()
        self._wake()
        t = self._thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout)

    def wait_online(self, timeout):
        end = time.monotonic() + timeout
        with self._cv:
            while self.state != 'online':
                left = end - time.monotonic()
                if left <= 0 or self.state in ('failed', 'stopped'):
                    return False
                self._cv.wait(min(left, 0.5))
            return True

    def open_stream(self, timeout=10.0):
        if self.state != 'online':
            raise Unavailable(self.reason or 'offline')
        box = {'ev': threading.Event(), 'h': None, 'err': ''}
        self._post(('open', box))
        if not box['ev'].wait(timeout):
            raise Unavailable('timeout')
        if box['err']:
            raise Unavailable(box['err'])
        return box['h']

    def snapshot(self):
        return {'state': self.state, 'reason': self.reason, 'detail': self.detail, 'route': self.route, 'since': self.since,
                'streams': len(self._streams), 'rx': self.stats['rx'], 'tx': self.stats['tx']}

    # ---- داخلی ----
    def _post(self, cmd):
        self._cmd.put(cmd)
        self._wake()

    def _wake(self):
        w = self._wake_w
        if w is not None:
            try:
                w.send(b'x')
            except (BlockingIOError, OSError):
                pass

    def _set_state(self, state, reason='', detail='', route=None, retry_in=0):
        with self._cv:
            self.state, self.reason, self.detail = state, reason, detail
            if route is not None:
                self.route = route
            if state == 'online':
                self.since = time.time()
            self._cv.notify_all()
        try:
            self.on_state(state, {'reason': reason, 'detail': detail, 'route': self.route, 'retry_in': retry_in})
        except Exception:
            pass

    def _ordered_routes(self):
        rs = list(self.routes)
        if self.prefer:
            rs.sort(key=lambda r: 0 if route_key(r) == self.prefer else 1)          # sort پایدار است
        return rs

    def _run(self):
        backoff, first = 1.0, True
        try:
            while not self._stop.is_set():
                self._set_state('connecting' if first else 'reconnecting', self.reason if not first else '')
                try:
                    car, e2e, route = self._connect_any()
                except RouteFailure as rf:
                    if self._stop.is_set():
                        break
                    if rf.fatal:
                        self._set_state('failed', rf.reason, rf.detail)
                        break
                    wait = backoff * random.uniform(0.85, 1.15)
                    self._set_state('reconnecting', rf.reason, rf.detail, retry_in=int(wait))
                    backoff = min(30.0, backoff * 2)
                    first = False
                    self._stop.wait(wait)
                    continue
                backoff, first = 1.0, False
                self.stats['connects'] += 1
                self._set_state('online', route=route)
                try:
                    self.on_route(route_key(route))
                except Exception:
                    pass
                cause = self._serve(car, e2e)
                car.close()
                self._kill_streams(cause)
                if self._stop.is_set():
                    break
                self._set_state('reconnecting', cause)
                self._stop.wait(3.0 if cause == 'kicked' else 0.5)
        finally:
            self._kill_streams('stopped')
            if self.state != 'failed':
                self._set_state('stopped', self.reason, self.detail)
            for s in (self._wake_r, self._wake_w):
                try:
                    if s is not None:
                        s.close()
                except OSError:
                    pass
            self._wake_r = self._wake_w = None

    def _kill_streams(self, why):
        for h in list(self._streams.values()):
            h._kill(why)
        self._streams.clear()
        while True:                                            # درخواست‌های open که منتظر مانده‌اند
            try:
                cmd = self._cmd.get_nowait()
            except queue.Empty:
                break
            if cmd[0] == 'open':
                cmd[1]['err'] = why
                cmd[1]['ev'].set()

    # ---- اتصال ----
    def _connect_any(self):
        fails, answered = [], {}
        for r in self._ordered_routes():
            if self._stop.is_set():
                raise RouteFailure('lost', fatal=True)
            if r['m'] in answered:                              # همان رله پیش‌تر جواب قطعی داده؛ نشانی‌های دیگرش همان جواب را می‌دهند
                fails.append((r, answered[r['m']]))
                continue
            try:
                return self._connect_route(r)
            except RouteFailure as rf:
                self._log('مسیر %s ناموفق: %s' % (r['m'], rf.reason))
                if rf.conclusive:
                    raise RouteFailure(rf.reason, '%s: %s' % (route_label(r), REASON_FA.get(rf.reason, rf.reason)), fatal=True)
                if r['m'] in ('cf', 'vps') and rf.reason in ('auth', 'agent_offline', 'busy', 'ratelimit'):
                    answered[r['m']] = rf
                fails.append((r, rf))
        best = min(fails, key=lambda x: _PRIORITY.index(x[1].reason) if x[1].reason in _PRIORITY else 99)[1]
        detail = '؛ '.join('%s: %s' % (route_label(r), REASON_FA.get(f.reason, f.reason)) for r, f in fails)
        return_fatal = all(f.fatal for _, f in fails)
        raise RouteFailure(best.reason, detail, fatal=return_fatal)

    def _connect_route(self, r):
        sid = self.info['server_id']
        kind = r['m']
        t0 = time.monotonic()
        try:
            if kind in ('cf', 'vps'):
                tok = derive_client_token(self.info['secret'], kind)
                sock, left, _ = open_ws('%s/c/%s' % (r['u'], sid), headers={'Authorization': 'Bearer ' + tok}, timeout=CONNECT_TIMEOUT,
                                            pin=r.get('p'))
                try:
                    car = _WsCarrier(sock, left)
                except CarrierClosed:
                    sock.close()
                    raise RouteFailure('proto')
            else:
                sock = socket.create_connection((r['h'], r['t']), timeout=CONNECT_TIMEOUT)
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                car = _TcpCarrier(sock)
        except RouteFailure:
            raise
        except PinError:
            raise RouteFailure('relay_pin')
        except WsHandshakeError as e:
            if e.status == 401:
                raise RouteFailure('auth')
            if e.status == 503 and e.error == 'agent_offline':
                raise RouteFailure('agent_offline')
            if e.status == 503 and e.error == 'busy':
                raise RouteFailure('busy')
            if e.status == 429:
                raise RouteFailure('ratelimit')
            raise RouteFailure('relay')
        except ssl.SSLError:
            raise RouteFailure('tls')
        except WsError:
            raise RouteFailure('relay')
        except (OSError, ValueError):
            raise RouteFailure('net')
        e2e = E2ESession('client', make_client_ctx(), self.e2e_key, self.info['fp'])
        try:
            self._handshake(car, e2e)
        except CarrierClosed as c:
            car.close()
            if c.code == 4008 or (kind == 'dir' and c.why == 'eof'):
                raise RouteFailure('denied')
            if c.code == 4002:
                raise RouteFailure('agent_offline')
            raise RouteFailure('net' if c.why == 'net' else 'proto')
        except RouteFailure:
            car.close()
            raise
        self.rtt_ms = int((time.monotonic() - t0) * 1000)
        return car, e2e, r

    def _handshake(self, car, e2e):
        e2e.start()
        sel = selectors.DefaultSelector()
        sel.register(car.sock, selectors.EVENT_READ)
        deadline = time.monotonic() + HANDSHAKE_TIMEOUT
        try:
            while True:
                if self._stop.is_set():
                    raise RouteFailure('lost', fatal=True)
                out = e2e.take_out()
                if out:
                    car.send(out)
                while car.want_write():
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise RouteFailure('net', 'timeout')
                    sel.modify(car.sock, selectors.EVENT_READ | selectors.EVENT_WRITE)
                    for _, mask in sel.select(min(left, 1.0)):
                        if mask & selectors.EVENT_WRITE:
                            car.flush()
                    sel.modify(car.sock, selectors.EVENT_READ)
                if e2e.ready:
                    return
                left = deadline - time.monotonic()
                if left <= 0:
                    raise RouteFailure('proto', 'timeout')
                if not (car.pending() or sel.select(min(left, 1.0))):
                    continue
                while True:
                    for chunk in car.read():
                        for ev in e2e.feed(chunk):
                            k = ev[0]
                            if k == 'pin_fail':
                                raise RouteFailure('pin')
                            if k == 'auth_fail':
                                raise RouteFailure('auth', conclusive=True)
                            if k in ('error', 'closed'):
                                raise RouteFailure('proto')
                    if not car.pending():
                        break
        finally:
            sel.close()

    # ---- سرویس‌دهی ----
    def _serve(self, car, e2e):
        sel = selectors.DefaultSelector()
        sel.register(car.sock, selectors.EVENT_READ, 'car')
        sel.register(self._wake_r, selectors.EVENT_READ, 'wake')
        wev = False
        now = time.monotonic()
        last_rx = last_ws = last_e2e = now
        cause = 'lost'
        try:
            while not self._stop.is_set():
                for key, mask in sel.select(1.0):
                    if key.data == 'wake':
                        try:
                            while self._wake_r.recv(4096):
                                pass
                        except (BlockingIOError, OSError):
                            pass
                        continue
                    if mask & selectors.EVENT_READ:
                        while True:
                            for chunk in car.read():
                                last_rx = time.monotonic()
                                self.stats['rx'] += len(chunk)
                                self._on_events(e2e.feed(chunk))
                            if not car.pending():
                                break
                    if mask & selectors.EVENT_WRITE:
                        car.flush()
                self._commands(e2e)
                self._pump(e2e)
                out = e2e.take_out()
                if out:
                    self.stats['tx'] += len(out)
                    car.send(out)
                if e2e.closed:
                    raise CarrierClosed('e2e')
                now = time.monotonic()
                if now - last_rx > DEAD_AFTER:
                    cause = 'timeout'
                    break
                if now - last_e2e >= E2E_PING_EVERY:
                    last_e2e = now
                    e2e.ping()
                if car.kind == 'ws' and now - last_ws >= WS_PING_EVERY:
                    last_ws = now
                    car.keepalive()
                want = car.want_write()
                if want != wev:
                    wev = want
                    sel.modify(car.sock, selectors.EVENT_READ | (selectors.EVENT_WRITE if want else 0), 'car')
        except CarrierClosed as c:
            cause = {4002: 'agent_gone', 4003: 'kicked', 4008: 'denied'}.get(c.code, 'lost')
        finally:
            sel.close()
        return cause

    def _on_events(self, events):
        for ev in events:
            k = ev[0]
            if k == 'data':
                h = self._streams.get(ev[1])
                if h is not None:
                    h._push(ev[2])
            elif k == 'close':
                h = self._streams.get(ev[1])
                if h is not None:
                    h._set_eof()
                    if ev[2] == 1:
                        self._streams.pop(ev[1], None)
            elif k == 'reset':
                h = self._streams.pop(ev[1], None)
                if h is not None:
                    h._kill('reset')
            elif k in ('error', 'closed'):
                raise CarrierClosed('e2e')

    def _commands(self, e2e):
        while True:
            try:
                cmd = self._cmd.get_nowait()
            except queue.Empty:
                return
            op = cmd[0]
            if op == 'open':
                box = cmd[1]
                try:
                    sid = e2e.open_stream()
                except StreamLimit:
                    box['err'] = 'busy'
                except Exception:
                    box['err'] = 'lost'
                else:
                    h = StreamHandle(self, sid)
                    self._streams[sid] = h
                    box['h'] = h
                box['ev'].set()
            elif op == 'consumed':
                e2e.consumed(cmd[1], cmd[2])
            elif op == 'fin':
                e2e.close_stream(cmd[1], full=False)
            elif op == 'close':
                e2e.close_stream(cmd[1], full=True)
                self._streams.pop(cmd[1], None)

    def _pump(self, e2e):
        for sid, h in list(self._streams.items()):
            if not h._out:
                continue
            with h._cv:
                while h._out:
                    n = e2e.send(sid, bytes(h._out[:MAX_FRAME]))
                    if n <= 0:
                        break
                    del h._out[:n]
                    h._cv.notify_all()


####################################################################################################
# بخش 5 از 7 — دروازهٔ محلی 127.0.0.1 (local_gate)
####################################################################################################
#
# local_gate.py — «دروازهٔ محلی» BMT Remote
#
# روی 127.0.0.1 (فقط همین کامپیوتر) یک پورت می‌گشاید و مرورگر کاربر را به پورتال شرکت می‌رساند. این دروازه HTTP را «تفسیر» نمی‌کند؛ فقط
# اولین درخواست هر اتصال را می‌سنجد و بعد بایت‌ها را بدون تغییر از راه یک stream رمزنگاری‌شده به ARM می‌رساند (پورتال هر اتصال را پس از یک
# پاسخ می‌بندد، پس سنجش «اولین درخواست» یعنی سنجش همهٔ درخواست‌ها).
#
# دفاع‌ها:
#   • فقط 127.0.0.1 و فقط مبدأ 127.0.0.1؛ سرایند Host باید دقیقاً 127.0.0.1:پورت یا localhost:پورت باشد وگرنه ۴۲۱ (ضد DNS-rebinding).
#   • برنامه‌ای یا سایتی که فقط به این پورت دسترسی دارد بدون کوکی دروازه چیزی نمی‌بیند: ورود فقط با «لینک راه‌اندازی یک‌بارمصرف»
#     (۱۲۸ بیت تصادفی، ۶۰ ثانیه اعتبار) که خودِ BMT Remote در مرورگر باز می‌کند؛ آن لینک کوکی bmt_gate_<port> (HttpOnly، SameSite=Strict) را می‌گذارد.
#   • کوکی دروازه پیش از رسیدن به پورتال از درخواست حذف می‌شود (پورتال هرگز آن را نمی‌بیند). Host و بقیهٔ سرایندها دست‌نخورده می‌روند.
#   • خط درخواست باید «METHOD /مسیر HTTP/1.1» باشد؛ CONNECT، نشانی کامل (absolute-form) و Upgrade/WebSocket رد می‌شوند.
#   • سرایند حداکثر ۱۶ KiB و ۱۰ ثانیه (ضد slowloris)؛ مسیر /__bmt/ فقط برای خود دروازه است و هرگز به پورتال نمی‌رود.
#

MAX_HEAD = 16384
HEAD_TIMEOUT = 10.0
MAX_CONN = 64
LAUNCH_PATH = '/__bmt/launch'
LAUNCH_TTL = 60.0


class GateError(Exception):
    pass


_REASONS = {200: 'OK', 302: 'Found', 400: 'Bad Request', 403: 'Forbidden', 421: 'Misdirected Request', 502: 'Bad Gateway',
            503: 'Service Unavailable'}


def _page(status, title, body, extra=''):
    html = ('<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><title>%s</title>'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<style>body{font-family:Tahoma,Segoe UI,sans-serif;background:#f4f6f8;margin:0;padding:40px;color:#222}'
            '.c{max-width:560px;margin:60px auto;background:#fff;border-radius:12px;padding:28px 32px;box-shadow:0 2px 12px #0002}'
            'h1{font-size:19px;margin:0 0 12px}p{line-height:1.9;margin:6px 0}</style></head>'
            '<body><div class="c"><h1>%s</h1><p>%s</p></div></body></html>' % (title, title, body)).encode('utf-8')
    head = ('HTTP/1.1 %d %s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: no-store\r\n'
            'Connection: close\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n%s\r\n'
            % (status, _REASONS.get(status, 'Error'), len(html), extra))
    return head.encode('latin-1') + html


class LocalGate(object):
    def __init__(self, session, port=0, log=None):
        self.session = session
        self.want_port = int(port)
        self.port = 0
        self._log = log or (lambda m: None)
        self._sock = None
        self._thread = None
        self._running = False
        self._secret = secrets.token_urlsafe(32)
        self._launch = {}
        self._lock = threading.Lock()
        self._conns = set()
        self.cookie_name = ''
        self.stats = {'conns': 0, 'denied': 0, 'errors': 0}

    # ---- چرخهٔ حیات ----
    def start(self):
        s = None
        tries = [self.want_port] if self.want_port == 0 else list(range(self.want_port, self.want_port + 30))
        for p in tries:
            c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                if os.name != 'nt':
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                c.bind(('127.0.0.1', p))
                c.listen(64)
                s = c
                break
            except OSError:
                c.close()
        if s is None:
            raise GateError('هیچ پورت آزادی نزدیک %d روی این کامپیوتر پیدا نشد.' % self.want_port)
        self._sock = s
        self.port = s.getsockname()[1]
        self.cookie_name = 'bmt_gate_%d' % self.port
        self._running = True
        self._thread = threading.Thread(target=self._accept_loop, name='gate-accept', daemon=True)
        self._thread.start()
        return self.port

    def stop(self):
        self._running = False
        s = self._sock
        if s is not None:
            try:
                s.shutdown(socket.SHUT_RDWR)                  # accept() در حال انتظار را بیدار می‌کند (لینوکس)؛ در ویندوز خطای بی‌ضرر
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        with self._lock:
            conns = list(self._conns)
        for c in conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                c.close()
            except OSError:
                pass

    def launch_url(self):
        """لینک یک‌بارمصرف (۶۰ ثانیه) که با باز شدن در مرورگر کوکی دروازه را می‌گذارد و به صفحهٔ اول پورتال می‌رود."""
        tok = secrets.token_urlsafe(16)                      # ۱۲۸ بیت
        now = time.monotonic()
        with self._lock:
            for k in [k for k, v in self._launch.items() if v < now]:
                del self._launch[k]
            self._launch[tok] = now + LAUNCH_TTL
        return 'http://127.0.0.1:%d%s?t=%s' % (self.port, LAUNCH_PATH, tok)

    def _take_token(self, tok):
        now = time.monotonic()
        with self._lock:
            exp = self._launch.pop(tok, 0)
        return exp > now

    # ---- پذیرش ----
    def _accept_loop(self):
        s = self._sock
        s.settimeout(1.0)
        while self._running:
            try:
                c, addr = s.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if addr[0] != '127.0.0.1':                         # فقط خودِ همین کامپیوتر
                try:
                    c.close()
                except OSError:
                    pass
                continue
            with self._lock:
                busy = len(self._conns) >= MAX_CONN
                if not busy:
                    self._conns.add(c)
            if busy:
                try:
                    c.close()
                except OSError:
                    pass
                continue
            threading.Thread(target=self._handle, args=(c,), name='gate-conn', daemon=True).start()

    # ---- یک اتصال مرورگر ----
    def _read_head(self, cs):
        buf = b''
        end = time.monotonic() + HEAD_TIMEOUT
        while b'\r\n\r\n' not in buf:
            if len(buf) > MAX_HEAD:
                return None, b''
            left = end - time.monotonic()
            if left <= 0:
                return None, b''
            cs.settimeout(left)
            d = cs.recv(4096)
            if not d:
                return None, b''
            buf += d
        head, _, rest = buf.partition(b'\r\n\r\n')
        if len(head) > MAX_HEAD:
            return None, b''
        return head, rest

    def _handle(self, cs):
        h = None
        try:
            self.stats['conns'] += 1
            try:
                cs.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            try:
                head, rest = self._read_head(cs)
            except socket.timeout:
                return                                         # slowloris: بی‌صدا ببند
            if head is None:
                return
            try:
                text = head.decode('latin-1')
                lines = text.split('\r\n')
                parts = lines[0].split(' ')
                if len(parts) != 3 or parts[2] != 'HTTP/1.1' or not parts[1].startswith('/') or parts[1].startswith('//') or parts[0] == 'CONNECT' \
                        or not parts[0].isalpha() or not parts[0].isupper():
                    raise ValueError()
                hdrs = []
                for ln in lines[1:]:
                    k, sep, v = ln.partition(':')
                    if not sep or not k or k != k.strip() or any(c in k for c in ' \t'):
                        raise ValueError()
                    hdrs.append((k, v.strip()))
            except ValueError:
                cs.sendall(_page(400, 'درخواست نامعتبر', 'این درخواست قابل‌فهم نبود.'))
                return
            low = {}
            for k, v in hdrs:
                low.setdefault(k.lower(), []).append(v)
            host = (low.get('host') or [''])[0].lower()
            if host not in ('127.0.0.1:%d' % self.port, 'localhost:%d' % self.port):
                self.stats['denied'] += 1
                cs.sendall(_page(421, 'درخواست به نشانی اشتباه', 'این نشانی برای دروازهٔ BMT Remote معتبر نیست.'))
                return
            if 'upgrade' in low or ('transfer-encoding' in low and any(v.lower().strip() not in ('chunked', 'identity') for v in low['transfer-encoding'])):
                cs.sendall(_page(400, 'پشتیبانی نمی‌شود', 'این نوع اتصال پشتیبانی نمی‌شود.'))
                return
            path, _, query = parts[1].partition('?')
            if path == LAUNCH_PATH:
                tok = (parse_qs(query).get('t') or [''])[0]
                if tok and self._take_token(tok):
                    cs.sendall(('HTTP/1.1 302 Found\r\nLocation: /\r\nSet-Cookie: %s=%s; Path=/; HttpOnly; SameSite=Strict\r\n'
                                'Content-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n' % (self.cookie_name, self._secret)
                                ).encode('latin-1'))
                else:
                    self.stats['denied'] += 1
                    cs.sendall(_page(403, 'لینک منقضی شده', 'این لینک یک‌بارمصرف بود یا منقضی شده است. در برنامهٔ BMT Remote دکمهٔ «باز کردن پورتال» را بزنید.'))
                return
            if path.startswith('/__bmt/') or path == '/__bmt':
                self.stats['denied'] += 1
                cs.sendall(_page(403, 'دسترسی رد شد', 'این مسیر فقط برای خودِ BMT Remote است.'))
                return
            # ---- سنجش کوکی و حذف آن از درخواست ----
            ok, new_hdrs = False, []
            for k, v in hdrs:
                if k.lower() == 'cookie':
                    keep = []
                    for pair in v.split(';'):
                        name, _, val = pair.strip().partition('=')
                        if name == self.cookie_name:
                            if hmac.compare_digest(val.encode('latin-1', 'ignore'), self._secret.encode('ascii')):
                                ok = True
                        elif pair.strip():
                            keep.append(pair.strip())
                    if keep:
                        new_hdrs.append((k, '; '.join(keep)))
                else:
                    new_hdrs.append((k, v))
            if not ok:
                self.stats['denied'] += 1
                cs.sendall(_page(403, 'ورود از راه برنامه لازم است',
                                 'این صفحه فقط از داخل برنامهٔ <b>BMT Remote</b> باز می‌شود؛ در آن برنامه دکمهٔ «باز کردن پورتال» را بزنید.'))
                return
            if not self.session.wait_online(8.0):
                why = REASON_FA.get(self.session.reason, 'اتصال به سرور شرکت برقرار نیست.')
                cs.sendall(_page(502, 'ارتباط با سرور شرکت قطع است', why + '<br>برنامه خودکار دوباره تلاش می‌کند؛ این صفحه چند ثانیه بعد تازه می‌شود.',
                                 'Refresh: 3\r\n'))
                return
            try:
                h = self.session.open_stream(10.0)
            except Unavailable as e:
                if e.reason == 'busy':
                    cs.sendall(_page(503, 'ظرفیت پر است', REASON_FA['busy'], 'Retry-After: 5\r\nRefresh: 5\r\n'))
                else:
                    cs.sendall(_page(502, 'ارتباط با سرور شرکت قطع است', REASON_FA.get(e.reason, 'ارتباط قطع شد؛ کمی بعد تلاش کنید.'), 'Refresh: 3\r\n'))
                return
            head_out = (lines[0] + '\r\n' + ''.join('%s: %s\r\n' % (k, v) for k, v in new_hdrs) + '\r\n').encode('latin-1', 'replace')
            self._pipe(cs, h, head_out + rest)
        except (OSError, StreamClosed):
            self.stats['errors'] += 1
        except Exception as e:                                          # هرگز thread را با traceback رها نکن
            self.stats['errors'] += 1
            self._log('gate error: %s' % e.__class__.__name__)
        finally:
            if h is not None:
                h.close()
            try:
                cs.close()
            except OSError:
                pass
            with self._lock:
                self._conns.discard(cs)

    def _pipe(self, cs, h, first):
        wrote = [False]

        def downstream():
            broken = False
            try:
                while True:
                    d = h.recv()
                    if not d:
                        break
                    cs.sendall(d)
                    wrote[0] = True
                    h.consumed(len(d))
            except OSError:
                broken = True
                h.close()
            if not wrote[0] and not broken:                       # حتی یک بایت پاسخ نرسید
                try:
                    cs.sendall(_page(502, 'پاسخی از سرور نرسید', REASON_FA.get(h.error, 'ارتباط با سرور شرکت در میانهٔ درخواست قطع شد؛ دوباره تلاش کنید.'),
                                     'Refresh: 3\r\n'))
                except OSError:
                    pass
            try:
                cs.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        t = threading.Thread(target=downstream, name='gate-down', daemon=True)
        t.start()
        try:
            cs.settimeout(None)
            h.send(first)
            while True:
                d = cs.recv(16384)
                if not d:
                    h.fin()                                      # مرورگر نوشتن را تمام کرد؛ پاسخ هنوز می‌آید
                    break
                h.send(d)
        except (OSError, StreamClosed):
            h.close()
        t.join()


####################################################################################################
# بخش 6 از 7 — رابط گرافیکی Tkinter (ui)
####################################################################################################
#
# ui.py — رابط گرافیکی فارسی BMT Remote (Tkinter)
#
# کادر «کد اتصال» پیش‌فرض مخفی است (دکمهٔ «نمایش» و «چسباندن از کلیپ‌بورد»)، فهرست «اتصال‌های قبلی» با حذف، یک دکمهٔ بزرگِ اتصال/قطع،
# نشان رنگیِ وضعیت، «باز کردن پورتال»، و بخش «جزئیات» (آخرین ۵۰ خط گزارش + «کپی گزارش خطا»). گزارش هرگز کد، راز یا آدرس رله‌ها را ندارد.
# منطق برنامه در bmt_remote.Controller است؛ این فایل فقط نمایش و دکمه‌هاست.
#

COLORS = {'ok': '#2E7D32', 'warn': '#EF6C00', 'bad': '#C62828', 'idle': '#607D8B'}


def fmt_bytes(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return '—'
    for u in ('B', 'KB', 'MB', 'GB'):
        if n < 1024 or u == 'GB':
            return '%d %s' % (n, u) if u == 'B' else '%.1f %s' % (n, u)
        n /= 1024.0


def run_gui(app, single=None):
    """رابط گرافیکی BMT Remote با پشتیبانی از چند شرکت و پروفایل مستقل."""
    import tkinter as tk
    from tkinter import messagebox, ttk

    if single is not None and not single.acquire():
        r = tk.Tk()
        r.withdraw()
        messagebox.showinfo('BMT Remote', 'BMT Remote از قبل اجراست (نوار وظیفه را ببینید).')
        return 0
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

    store = app.Store()
    ctl = app.Controller(store=store, log_path=app.log_path())
    root = tk.Tk()
    root.title('BMT Remote — دسترسی امن به پورتال شرکت')
    root.geometry('800x720')
    root.minsize(720, 650)
    try:
        root.iconbitmap(app.resource('bmt_remote.ico'))
    except Exception:
        pass

    FONT, FONT_B = ('Tahoma', 10), ('Tahoma', 10, 'bold')
    root.option_add('*Font', FONT)

    v_code = tk.StringVar()
    v_name = tk.StringVar()
    v_remember = tk.BooleanVar(value=True)
    st = {'retry': 0, 'details': False, 'show': False}
    profile_names = []

    # ---- کد اتصال ----
    top = tk.LabelFrame(root, text=' کد اتصال ', font=FONT_B, padx=10, pady=8)
    top.pack(fill='x', padx=12, pady=(12, 4))
    tk.Label(top, text='کد اتصال شرکت را اینجا وارد یا از کلیپ‌بورد جای‌گذاری کنید:', anchor='e').pack(fill='x')
    row = tk.Frame(top)
    row.pack(fill='x', pady=4)
    code_entry = tk.Entry(row, textvariable=v_code, show='•', font=('Consolas', 10))
    code_entry.pack(side='left', fill='x', expand=True)

    def paste():
        try:
            v_code.set(''.join(root.clipboard_get().split()))
        except tk.TclError:
            messagebox.showinfo('BMT Remote', 'کلیپ‌بورد خالی است. ابتدا کد را کپی کنید.')

    def toggle_show():
        st['show'] = not st['show']
        code_entry.config(show='' if st['show'] else '•')
        btn_show.config(text='پنهان' if st['show'] else 'نمایش')

    btn_show = tk.Button(row, text='نمایش', command=toggle_show, width=8)
    btn_show.pack(side='left', padx=4)
    tk.Button(row, text='📋 چسباندن از کلیپ‌بورد', command=paste).pack(side='left')

    row2 = tk.Frame(top)
    row2.pack(fill='x', pady=(5, 0))
    tk.Label(row2, text='نام شرکت:').pack(side='right')
    name_entry = tk.Entry(row2, textvariable=v_name, width=28, justify='right')
    name_entry.pack(side='right', padx=6)
    tk.Checkbutton(row2, variable=v_remember, text='هنگام اتصال، اطلاعات شرکت به‌صورت رمزنگاری‌شده ذخیره شود').pack(side='right', padx=8)

    # ---- فهرست شرکت‌ها ----
    prev = tk.LabelFrame(root, text=' شرکت‌های ذخیره‌شده ', font=FONT_B, padx=10, pady=8)
    prev.pack(fill='x', padx=12, pady=5)
    tk.Label(prev, text='با یک کلیک شرکت را انتخاب و اطلاعاتش را بارگذاری کنید؛ برای اتصال، دوبار کلیک کنید یا دکمه اتصال را بزنید.',
             anchor='e', justify='right', wraplength=740).pack(fill='x', pady=(0, 5))

    list_row = tk.Frame(prev)
    list_row.pack(fill='x')
    profile_list = tk.Listbox(list_row, height=5, width=45, exportselection=False, activestyle='dotbox',
                              selectbackground='#1565C0', selectforeground='white', font=('Tahoma', 10))
    profile_scroll = ttk.Scrollbar(list_row, orient='vertical', command=profile_list.yview)
    profile_list.configure(yscrollcommand=profile_scroll.set)
    profile_list.pack(side='right', fill='x', expand=True)
    profile_scroll.pack(side='right', fill='y')

    def label_of(name):
        return name + ('  (باطل‌شده)' if store.is_revoked(name) else '')

    def selected_profile():
        selected = profile_list.curselection()
        if not selected:
            return ''
        index = selected[0]
        return profile_names[index] if 0 <= index < len(profile_names) else ''

    def reload_names(select_name=None):
        previous = select_name or selected_profile()
        profile_names[:] = store.names()
        profile_list.delete(0, 'end')
        for name in profile_names:
            profile_list.insert('end', label_of(name))
        if previous in profile_names:
            index = profile_names.index(previous)
            profile_list.selection_clear(0, 'end')
            profile_list.selection_set(index)
            profile_list.activate(index)
            profile_list.see(index)

    def load_profile(name=None, show_message=True):
        name = name or selected_profile()
        if not name:
            if show_message:
                messagebox.showinfo('BMT Remote', 'ابتدا یک شرکت را از فهرست انتخاب کنید.')
            return False
        try:
            code = store.get_code(name)
        except app.ProfileError as e:
            messagebox.showwarning('BMT Remote', str(e))
            return False
        if not code:
            if show_message:
                messagebox.showinfo('BMT Remote', 'برای این شرکت کدی ذخیره نشده است؛ کد اتصال را وارد و ذخیره کنید.')
            return False
        v_code.set(code)
        v_name.set(name)
        if store.is_revoked(name) and show_message:
            messagebox.showwarning('BMT Remote', 'سرور این کد را پیش‌تر نپذیرفته بود (باطل شده). از مدیر کد تازه بگیرید.')
        return True

    def on_profile_select(event=None):
        name = selected_profile()
        if name:
            load_profile(name, show_message=False)

    profile_list.bind('<<ListboxSelect>>', on_profile_select)

    def save_profile():
        code = ''.join(v_code.get().split())
        name = v_name.get().strip()[:40]
        if not name:
            messagebox.showwarning('BMT Remote', 'برای هر شرکت یک نام مشخص وارد کنید تا اطلاعات شرکت‌ها با هم جایگزین نشوند.')
            name_entry.focus_set()
            return
        if not code:
            messagebox.showwarning('BMT Remote', 'ابتدا کد اتصال شرکت را وارد کنید.')
            code_entry.focus_set()
            return
        try:
            app.parse_code(code)
        except app.CodeError as e:
            messagebox.showerror('BMT Remote', app.CODE_ERR_FA.get(e.reason, 'کد اتصال نامعتبر است.'))
            return

        existing_names = store.names()
        if name in existing_names:
            if not messagebox.askyesno('BMT Remote', 'شرکتی با نام «%s» وجود دارد. اطلاعات قبلی با کد جدید جایگزین شود؟' % name):
                return
        try:
            final_name, note = store.put(name, code, remember=True)
        except (OSError, app.ProfileError) as e:
            messagebox.showerror('BMT Remote', 'ذخیره اطلاعات شرکت انجام نشد:\n%s' % e)
            return
        reload_names(final_name)
        if note:
            messagebox.showwarning('BMT Remote', note)
        else:
            messagebox.showinfo('BMT Remote', 'اطلاعات شرکت «%s» با موفقیت ذخیره شد.' % final_name)

    def delete_profile():
        name = selected_profile()
        if not name:
            messagebox.showinfo('BMT Remote', 'ابتدا شرکتی را از فهرست انتخاب کنید.')
            return
        if not messagebox.askyesno('BMT Remote', 'اطلاعات ذخیره‌شدهٔ شرکت «%s» حذف شود؟' % name):
            return
        try:
            store.delete(name)
        except OSError as e:
            messagebox.showerror('BMT Remote', 'حذف اطلاعات شرکت انجام نشد:\n%s' % e)
            return
        if v_name.get().strip() == name:
            v_name.set('')
            v_code.set('')
        reload_names()

    profile_buttons = tk.Frame(prev)
    profile_buttons.pack(fill='x', pady=(7, 0))
    tk.Button(profile_buttons, text='💾 ذخیره شرکت / به‌روزرسانی', command=save_profile).pack(side='right', padx=3)
    tk.Button(profile_buttons, text='بارگذاری اطلاعات', command=load_profile).pack(side='right', padx=3)
    tk.Button(profile_buttons, text='🗑 حذف شرکت', command=delete_profile).pack(side='right', padx=3)

    # ---- وضعیت و دکمه‌ها ----
    status = tk.Label(root, text='قطع', fg='white', bg=COLORS['idle'], font=('Tahoma', 12, 'bold'), anchor='e', justify='right', padx=10, pady=10,
                      wraplength=760)
    status.pack(fill='x', padx=12, pady=(10, 2))
    info_lbl = tk.Label(root, text='', anchor='e', justify='right', fg='#555', wraplength=760)
    info_lbl.pack(fill='x', padx=12)

    btns = tk.Frame(root)
    btns.pack(fill='x', padx=12, pady=10)

    def connect_current():
        code = ''.join(v_code.get().split())
        name = v_name.get().strip()
        if not code:
            messagebox.showwarning('BMT Remote', 'کد اتصال را وارد کنید یا یک شرکت را از فهرست انتخاب کنید.')
            return False
        if v_remember.get() and not name:
            messagebox.showwarning('BMT Remote', 'برای ذخیره چند شرکت، نام هر شرکت را جداگانه وارد کنید.')
            name_entry.focus_set()
            return False
        try:
            note = ctl.connect(code, name=name, remember=v_remember.get())
        except app.ControllerError as e:
            messagebox.showerror('BMT Remote', str(e))
            return False
        if ctl.name:
            v_name.set(ctl.name)
            reload_names(ctl.name if ctl.name in store.names() else None)
        else:
            reload_names()
        if note:
            messagebox.showwarning('BMT Remote', note)
        return True

    def do_toggle():
        if ctl.session is not None and ctl.snapshot()['state'] not in ('failed', 'idle', 'stopped'):
            ctl.disconnect()
            return
        connect_current()

    def connect_selected():
        name = selected_profile()
        if not name:
            messagebox.showinfo('BMT Remote', 'ابتدا یک شرکت را از فهرست انتخاب کنید.')
            return
        if not load_profile(name):
            return
        state_now = ctl.snapshot()['state']
        if ctl.session is not None and state_now not in ('failed', 'idle', 'stopped'):
            if not messagebox.askyesno('BMT Remote', 'اتصال فعلی قطع و اتصال به شرکت «%s» جایگزین شود؟' % name):
                return
        connect_current()

    def on_profile_double_click(event=None):
        connect_selected()

    profile_list.bind('<Double-Button-1>', on_profile_double_click)

    def do_open():
        try:
            url, opened = ctl.open_portal()
        except app.ControllerError as e:
            messagebox.showinfo('BMT Remote', str(e))
            return
        if not opened:
            root.clipboard_clear()
            root.clipboard_append(url)
            messagebox.showinfo('BMT Remote', 'مرورگر خودکار باز نشد. آدرس زیر کپی شد؛ در مرورگر بچسبانید (۶۰ ثانیه اعتبار دارد):\n\n' + url)

    btn_main = tk.Button(btns, text='🔌 اتصال', command=do_toggle, bg='#1565C0', fg='white', font=('Tahoma', 11, 'bold'), width=18, pady=6)
    btn_main.pack(side='right', padx=4)
    tk.Button(btns, text='اتصال به شرکت انتخاب‌شده', command=connect_selected, bg='#455A64', fg='white', font=('Tahoma', 10, 'bold'), pady=6).pack(side='right', padx=4)
    btn_open = tk.Button(btns, text='🌐 باز کردن پورتال', command=do_open, bg='#2E7D32', fg='white', font=('Tahoma', 11, 'bold'), width=18, pady=6,
                         state='disabled')
    btn_open.pack(side='right', padx=4)

    # ---- جزئیات ----
    det_btn = tk.Button(root, text='جزئیات ▸', relief='flat', anchor='e')
    det_btn.pack(fill='x', padx=12)
    det = tk.Frame(root)
    logbox = tk.Text(det, height=10, state='disabled', font=('Consolas', 9), bg='#FAFAFA')
    logbox.pack(fill='both', expand=True)

    def copy_report():
        root.clipboard_clear()
        root.clipboard_append(ctl.report())
        messagebox.showinfo('BMT Remote', 'گزارش کپی شد (بدون کد و راز). آن را برای مدیر بفرستید.')

    tk.Button(det, text='📋 کپی گزارش خطا', command=copy_report).pack(anchor='e', pady=4)

    def toggle_details():
        st['details'] = not st['details']
        if st['details']:
            det.pack(fill='both', expand=True, padx=12, pady=(0, 10))
            det_btn.config(text='جزئیات ▾')
        else:
            det.pack_forget()
            det_btn.config(text='جزئیات ▸')

    det_btn.config(command=toggle_details)

    def add_log(line):
        logbox.config(state='normal')
        logbox.insert('end', line + '\n')
        n = int(logbox.index('end-1c').split('.')[0])
        if n > 50:
            logbox.delete('1.0', '%d.0' % (n - 50))
        logbox.see('end')
        logbox.config(state='disabled')

    def render():
        snap = ctl.snapshot()
        level, status_text = ctl.status_text(snap, st['retry'])
        status.config(text=status_text, bg=COLORS[level])
        online = snap['state'] == 'online'
        btn_open.config(state='normal' if online else 'disabled')
        active = ctl.session is not None and snap['state'] not in ('failed', 'idle', 'stopped')
        btn_main.config(text='⏏ قطع اتصال' if active else '🔌 اتصال', bg='#607D8B' if active else '#1565C0')
        info_lbl.config(text=('دریافت: %s — ارسال: %s — اتصال‌های باز: %d' %
                              (fmt_bytes(snap['rx']), fmt_bytes(snap['tx']), snap['streams'])) if online else '')

    def poll():
        try:
            while True:
                kind, val = ctl.events.get_nowait()
                if kind == 'log':
                    add_log(val)
                elif kind == 'state':
                    st['retry'] = val[1].get('retry_in', 0)
                    reload_names()
        except queue.Empty:
            pass
        render()
        root.after(400, poll)

    def on_close():
        if ctl.session is not None and ctl.snapshot()['state'] == 'online':
            if not messagebox.askyesno('BMT Remote', 'اتصال برقرار است. با بستن برنامه ارتباط شما با پورتال قطع می‌شود. ببندم؟'):
                return
        ctl.disconnect()
        if single is not None:
            single.release()
        root.destroy()

    root.protocol('WM_DELETE_WINDOW', on_close)
    reload_names(store.last() if store.last() in store.names() else None)
    if store.last() and store.last() in store.names():
        load_profile(store.last(), show_message=False)
    elif profile_names:
        # اولین شرکت فقط بارگذاری می‌شود؛ اتصال به انتخاب کاربر واگذار می‌شود.
        reload_names(profile_names[0])
        load_profile(profile_names[0], show_message=False)
    for line in list(ctl.log_lines)[-50:]:
        add_log(line)
    poll()
    root.mainloop()
    return 0


####################################################################################################
# بخش 7 از 7 — کنترلر، خط فرمان و نقطهٔ ورود (bmt_remote)
####################################################################################################
#
# bmt_remote.py — برنامهٔ «BMT Remote»: دسترسی امن کارکنان به پورتال شرکت از بیرون شبکه
#
# کاربر «کد اتصال» را که مدیر داده می‌چسباند و «باز کردن پورتال» را می‌زند؛ مرورگر به نشانی محلی http://127.0.0.1:پورت می‌رود و
# همهٔ ترافیک از راه یک کانال رمزنگاری‌شدهٔ سرتاسری (Cloudflare ← سرور مجازی ← اتصال مستقیم، به ترتیبی که در کد آمده) به ARM می‌رسد.
# ورود به خودِ پورتال با همان نام کاربری و رمزِ همیشگی است.
#
#   حالت گرافیکی  : bmt_remote.py
#   خط فرمان       : bmt_remote.py --headless --code "BMT1...." [--no-browser]
#   خودآزمایی      : bmt_remote.py --selftest --code "BMT1...."   (وصل می‌شود، /health پورتال را می‌خواند، کد خروج: ۰ سالم، ۱ وصل نشد،
#                    ۲ کد خراب، ۳ پاسخ سالم نبود)
#   لاگ: %APPDATA%\BMT Remote\client.log — فقط زمان، تغییر وضعیت و نوع مسیر؛ هرگز کد، راز، توکن، کوکی، آدرس رله یا محتوای HTTP.
#

HERE = os.path.dirname(os.path.abspath(sys.argv[0] if getattr(sys, 'frozen', False) else __file__))


VERSION = '1.0'

CODE_ERR_FA = {
    'toolong': 'متن خیلی بلند است؛ فقط «کد اتصال» را بچسبانید.',
    'format': 'کد اتصال کامل یا درست نیست. آن را دوباره از مدیر بگیرید و با «چسباندن از کلیپ‌بورد» وارد کنید (باید با BMT1. شروع شود).',
    'crc': 'کد اتصال کامل یا درست نیست (هنگام کپی چیزی جا افتاده). دوباره و کامل کپی کنید.',
    'b64': 'کد اتصال کامل یا درست نیست. دوباره و کامل کپی کنید.',
    'json': 'کد اتصال کامل یا درست نیست. دوباره و کامل کپی کنید.',
    'version': 'نسخهٔ این برنامه با سرور سازگار نیست. نسخهٔ تازهٔ BMT Remote را از مدیر بگیرید.',
    'field': 'کد اتصال کامل یا درست نیست. از مدیر کد تازه بگیرید.',
    'route': 'مسیرهای داخل کد نامعتبر است. از مدیر کد تازه بگیرید.',
}


class ControllerError(Exception):
    """خطای قابل‌نمایش به کاربر (متن فارسی)."""


def resource(name):
    base = getattr(sys, '_MEIPASS', HERE)
    path = os.path.join(base, name)
    if name == 'bmt_remote.ico' and not os.path.exists(path):
        path = _ensure_icon() or path
    return path


def _ensure_icon():
    """آیکن پنجره از دادهٔ جاسازی‌شده در همین فایل می‌آید (فایل کناری لازم نیست)؛ یک‌بار در پوشهٔ موقت کاربر نوشته می‌شود."""
    try:
        data = base64.b64decode(_ICON_B64)
        p = os.path.join(tempfile.gettempdir(), 'bmt_remote_%s.ico' % hashlib.sha256(data).hexdigest()[:8])
        if not os.path.exists(p) or os.path.getsize(p) != len(data):
            with open(p, 'wb') as f:
                f.write(data)
        return p
    except Exception:
        return ''


def make_assets(dirpath='.'):
    """فقط برای ساخت exe: bmt_remote.ico و version_info.txt را (از دادهٔ جاسازی‌شده) در dirpath می‌نویسد."""
    with open(os.path.join(dirpath, 'bmt_remote.ico'), 'wb') as f:
        f.write(base64.b64decode(_ICON_B64))
    with open(os.path.join(dirpath, 'version_info.txt'), 'w', encoding='utf-8', newline='\n') as f:
        f.write(_VERSION_INFO)
    print('created: bmt_remote.ico, version_info.txt')
    return 0


def log_path():
    try:
        return os.path.join(app_dir(), 'client.log')
    except OSError:
        return None


class SingleInstance(object):
    """ویندوز: mutex نام‌دار؛ جاهای دیگر: قفل فایل. نمونهٔ دوم acquire() را False می‌گیرد."""

    def __init__(self, name='BMTRemoteSingleInstance'):
        self.name, self.handle, self.fp = name, None, None

    def acquire(self):
        if sys.platform == 'win32':
            try:
                import ctypes
                h = ctypes.windll.kernel32.CreateMutexW(None, False, 'Local\\' + self.name)
                if not h:
                    return True
                if ctypes.windll.kernel32.GetLastError() == 183:          # ERROR_ALREADY_EXISTS
                    return False
                self.handle = h
            except Exception:
                return True
            return True
        try:
            import fcntl
            self.fp = open(os.path.join(app_dir(), '.lock'), 'w')
            fcntl.flock(self.fp, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, ImportError):
            return self.fp is None
        return True

    def release(self):
        try:
            if self.fp is not None:
                self.fp.close()
        except OSError:
            pass


class Controller(object):
    """منطق برنامه بدون Tk (برای رابط گرافیکی، خط فرمان و آزمون‌ها)."""

    def __init__(self, store=None, open_url=None, log_path=None):
        self.store = store
        self.events = queue.Queue()
        self.session = None
        self.gate = None
        self.name = ''
        self.port = 0
        self.log_lines = collections.deque(maxlen=300)
        self._open = open_url
        self._file = None
        if log_path:
            try:
                h = logging.handlers.RotatingFileHandler(log_path, maxBytes=500 * 1024, backupCount=1, encoding='utf-8')
                h.setFormatter(logging.Formatter('%(asctime)s %(message)s'))
                self._file = logging.getLogger('bmt_remote.%d' % id(self))
                self._file.setLevel(logging.INFO)
                self._file.propagate = False
                self._file.addHandler(h)
            except OSError:
                self._file = None

    def _log(self, msg):
        line = '%s  %s' % (time.strftime('%H:%M:%S'), msg)
        self.log_lines.append(line)
        self.events.put(('log', line))
        if self._file is not None:
            self._file.info(msg)

    def _on_state(self, state, info):
        route = info.get('route') or {}
        self._log('وضعیت: %s%s%s' % (state, ' (مسیر %s)' % route['m'] if route and state == 'online' else '',
                                     ' — %s' % info['reason'] if info.get('reason') else ''))
        if state == 'failed' and info.get('reason') == 'auth' and self.store is not None and self.name:
            try:
                self.store.mark_revoked(self.name)
            except OSError:
                pass
        self.events.put(('state', (state, info)))

    # ---- فرمان‌ها ----
    def connect(self, code_text, name='', remember=False, port=0):
        self.disconnect()
        try:
            info = parse_code(code_text)
        except CodeError as e:
            raise ControllerError(CODE_ERR_FA.get(e.reason, 'کد اتصال نامعتبر است.'))
        self.name = (name or info['name'] or 'اتصال').strip()[:40]
        note = ''
        if self.store is not None and remember:
            self.name, note = self.store.put(self.name, code_text.strip(), remember=True)
        prefer = self.store.last_route(self.name) if self.store is not None else ''
        store, name_ = self.store, self.name
        self.session = RemoteSession(info, on_state=self._on_state, log=self._log, prefer=prefer,
                                         on_route=(lambda k: store.set_last_route(name_, k)) if store is not None else None)
        self.gate = LocalGate(self.session, port=port)
        try:
            self.port = self.gate.start()
        except GateError as e:
            self.session = self.gate = None
            raise ControllerError(str(e))
        self.session.start()
        self._log('اتصال شروع شد (%d مسیر در کد).' % len(info['routes']))
        return note

    def disconnect(self):
        g, s = self.gate, self.session
        self.gate = self.session = None
        if g is not None:
            g.stop()
        if s is not None:
            s.stop(3)
            self._log('اتصال قطع شد.')

    def open_portal(self):
        """→ (url، opened). مرورگر پیش‌فرض؛ اگر نشد os.startfile؛ اگر باز هم نشد opened=False تا رابط آدرس را نشان دهد."""
        s, g = self.session, self.gate
        if s is None or g is None:
            raise ControllerError('اول «اتصال» را بزنید.')
        if s.state != 'online':
            raise ControllerError('هنوز به سرور وصل نشده‌ایم؛ چند ثانیه صبر کنید تا وضعیت «وصل است» شود.')
        url = g.launch_url()
        opened = False
        try:
            opener = self._open or (lambda u: webbrowser.open(u, new=2))
            opened = bool(opener(url))
        except Exception:
            opened = False
        if not opened and self._open is None and sys.platform == 'win32':
            try:
                os.startfile(url)                                   # noqa: B606 — فقط ویندوز
                opened = True
            except Exception:
                opened = False
        self._log('پورتال در مرورگر %s.' % ('باز شد' if opened else 'باز نشد'))
        return url, (opened or self._open is not None)

    def snapshot(self):
        s = self.session
        if s is None:
            return {'state': 'idle', 'reason': '', 'detail': '', 'route': '', 'streams': 0, 'rx': 0, 'tx': 0, 'port': 0}
        d = s.snapshot()
        d['route'] = route_label(d['route']) if d.get('route') else ''
        d['port'] = self.port
        return d

    @staticmethod
    def status_text(snap, retry_in=0):
        """→ (level: ok|warn|bad|idle، متن فارسی)"""
        st, reason = snap['state'], snap['reason']
        why = REASON_FA.get(reason, '')
        if st == 'online':
            return 'ok', 'وصل است — از راه %s' % snap['route']
        if st == 'connecting':
            return 'warn', 'در حال اتصال…'
        if st == 'reconnecting':
            extra = ' (تلاش بعدی تا %d ثانیه دیگر)' % retry_in if retry_in else ''
            return 'warn', 'ارتباط برقرار نیست%s — %s' % (extra, why or 'در حال اتصال مجدد…')
        if st == 'failed':
            return 'bad', why or 'اتصال ممکن نشد.'
        return 'idle', 'قطع'

    def report(self):
        """گزارش خطا برای مدیر: نسخه + آخرین ۵۰ خط لاگ (بدون هیچ راز)."""
        head = 'BMT Remote %s — Python %s — %s' % (VERSION, sys.version.split()[0], sys.platform)
        return head + '\n' + '\n'.join(list(self.log_lines)[-50:])

    def selftest(self, code_text, name='', timeout=30.0):
        """وصل می‌شود، از راه دروازه /health پورتال را می‌خواند. → (کد خروج، dict)"""
        try:
            self.connect(code_text, name=name, remember=False, port=0)
        except ControllerError as e:
            return 2, {'ok': False, 'error': 'bad_code', 'message': str(e)}
        s = self.session
        t0 = time.monotonic()
        try:
            while time.monotonic() - t0 < timeout and s.state not in ('online', 'failed'):
                time.sleep(0.2)
            if s.state != 'online':
                return 1, {'ok': False, 'state': s.state, 'reason': s.reason, 'message': REASON_FA.get(s.reason, '')}
            rtt = int((time.monotonic() - t0) * 1000)
            port = self.gate.port
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=15)
            c.request('GET', self.gate.launch_url().split(str(port), 1)[1], headers={'Host': '127.0.0.1:%d' % port})
            r = c.getresponse()
            r.read()
            cookie = (r.getheader('Set-Cookie') or '').split(';')[0]
            c.close()
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=15)
            t1 = time.monotonic()
            c.request('GET', '/health', headers={'Host': '127.0.0.1:%d' % port, 'Cookie': cookie})
            r = c.getresponse()
            body = r.read(4096)
            c.close()
            ms = int((time.monotonic() - t1) * 1000)
            try:
                health = json.loads(body.decode('utf-8'))
            except ValueError:
                health = None
            ok = r.status == 200 and isinstance(health, dict) and health.get('ok') is True
            return (0 if ok else 3), {'ok': ok, 'route': route_label(s.route), 'connect_ms': rtt, 'health_ms': ms, 'status': r.status}
        except OSError as e:
            return 3, {'ok': False, 'error': e.__class__.__name__}
        finally:
            self.disconnect()


# ───────────────────────── خط فرمان ─────────────────────────
def run_headless(args):
    code = args.code or ''
    if args.code_file:
        with open(args.code_file, 'r', encoding='utf-8') as f:
            code = f.read()
    ctl = Controller(store=None, log_path=log_path())
    try:
        ctl.connect(code, name=args.name or '', port=args.port)
    except ControllerError as e:
        print('خطا:', e)
        return 2
    print('BMT Remote %s — در حال اتصال… (Ctrl+C برای خروج)' % VERSION)
    shown = None
    try:
        while True:
            time.sleep(0.5)
            snap = ctl.snapshot()
            level, text = ctl.status_text(snap)
            if text != shown:
                shown = text
                print('[%s] %s' % (level, text))
                if snap['state'] == 'online':
                    url = ctl.gate.launch_url()
                    print('لینک یک‌بارمصرف ورود (۶۰ ثانیه اعتبار؛ در مرورگر باز کنید):\n  ' + url)
                    if not args.no_browser:
                        webbrowser.open(url, new=2)
            if snap['state'] == 'failed':
                return 1
    except KeyboardInterrupt:
        pass
    finally:
        ctl.disconnect()
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description='BMT Remote — دسترسی امن به پورتال شرکت از بیرون شبکه')
    ap.add_argument('--headless', action='store_true', help='بدون پنجره (خط فرمان)')
    ap.add_argument('--code', default='', help='کد اتصال')
    ap.add_argument('--code-file', default='', help='فایل حاوی کد اتصال')
    ap.add_argument('--name', default='')
    ap.add_argument('--port', type=int, default=0, help='پورت محلی (پیش‌فرض ۰ = سیستم‌عامل انتخاب می‌کند)')
    ap.add_argument('--no-browser', action='store_true', help='مرورگر را خودکار باز نکن؛ فقط آدرس را چاپ کن')
    ap.add_argument('--selftest', action='store_true', help='وصل شو، /health پورتال را بخوان و با کد خروج گزارش بده')
    ap.add_argument('--version', action='store_true')
    ap.add_argument('--make-assets', action='store_true', help='فقط برای ساخت exe: bmt_remote.ico و version_info.txt را کنار برنامه می‌سازد')
    args = ap.parse_args(argv)
    if args.make_assets:
        return make_assets()
    if args.version:
        print('BMT Remote', VERSION)
        return 0
    if args.selftest:
        code = args.code
        if args.code_file:
            with open(args.code_file, 'r', encoding='utf-8') as f:
                code = f.read()
        rc, res = Controller(log_path=log_path()).selftest(code, name=args.name)
        print(json.dumps(res, ensure_ascii=False))
        return rc
    if args.headless:
        return run_headless(args)
    return run_gui(sys.modules[__name__], SingleInstance())


# ---- دادهٔ جاسازی‌شده: آیکن برنامه (bmt_remote.ico) و اطلاعات نسخهٔ exe (version_info.txt) ----
_ICON_B64 = (
    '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'
)

_VERSION_INFO = """# UTF-8
# اطلاعات نسخهٔ فایل exe (برای PyInstaller: --version-file version_info.txt)
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=(1, 0, 0, 0),
    prodvers=(1, 0, 0, 0),
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable('040904B0', [
        StringStruct('CompanyName', 'BMT'),
        StringStruct('FileDescription', 'BMT Remote - secure access to the company web portal'),
        StringStruct('FileVersion', '1.0.0.0'),
        StringStruct('InternalName', 'BMT Remote'),
        StringStruct('OriginalFilename', 'BMT Remote.exe'),
        StringStruct('ProductName', 'BMT Remote'),
        StringStruct('ProductVersion', '1.0.0.0')
      ])
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""


if __name__ == '__main__':
    sys.exit(main())