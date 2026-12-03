"""fnOS WebSocket 客户端。

用于调用 fnOS 的证书 API（cert.apply / cert.upload / cert.replace / cert.renew）。
不依赖第三方库：WebSocket 帧、AES 加解密、HMAC 签名全部用标准库 + openssl 命令行。

协议要点（详见 docs/PROTOCOL.md）：
  * 传输：wss://<host>:<webui_https_port>/websocket?type=main
  * 认证：密码登录 → RSA-OAEP 换 AES → AES-256-CBC 加密登录帧
  * 签名：base64(HMAC-SHA256(json, secret)) + json

★ 设计约束：
  本模块**只在用户主动签发证书时**才建立连接。
  证书续签由 fnOS 自己完成（renewal=1），不需要这里定时跑。
  2FA 验证码 30 秒过期，不适合无人值守，所以必须由用户在 UI 现输。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urlparse

from . import _aes

log = logging.getLogger("dnrp.certs.ws")


class FnosWsError(RuntimeError):
    """fnOS WebSocket 调用的通用错误。"""


class AccessCodeRequired(FnosWsError):
    """NAS 开启了「访问码 / 访问保护」。"""


class TwofaRequired(FnosWsError):
    """账号开启了双重验证，需要验证码。"""

    def __init__(self, resp: dict[str, Any]) -> None:
        # ★ 只保留后续验证需要的 accessToken，不保存完整响应字典
        #   （避免异常对象被日志化时泄露其它会话字段）
        self.access_token = str(resp.get("accessToken") or "")
        super().__init__("该 fnOS 账号开启了双重验证（2FA），需要 6 位验证码")


# ---------------------------------------------------------------- WebSocket


class WebSocket:
    """极简 WebSocket 客户端（仅文本帧 + ping/pong）。"""

    def __init__(self, url: str, cookie: str = "", access_code: str = "") -> None:
        u = urlparse(url)
        host = u.hostname or "127.0.0.1"
        port = u.port or (443 if u.scheme == "wss" else 80)
        path = u.path + (("?" + u.query) if u.query else "")

        try:
            raw = socket.create_connection((host, port), timeout=15)
        except OSError as exc:
            raise FnosWsError(f"无法连接 {host}:{port} —— {exc}") from exc

        if u.scheme == "wss":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE       # 本机自签证书
            raw = ctx.wrap_socket(raw, server_hostname=host)

        self.sock = raw
        self.buf = b""

        key = base64.b64encode(os.urandom(16)).decode()
        cookie_hdr = f"Cookie: {cookie}\r\n" if cookie else ""
        ac_hdr = ""
        if access_code:
            ac_b64 = base64.b64encode(access_code.encode()).decode()
            ac_hdr = f"x-access-code: {ac_b64}\r\nx-access-source: web\r\n"

        raw.sendall((
            f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            f"{cookie_hdr}{ac_hdr}"
            f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ).encode())

        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = raw.recv(4096)
            if not chunk:
                raise FnosWsError("WS 握手：连接被关闭")
            resp += chunk
            if len(resp) > 65536:
                raise FnosWsError("WS 握手：响应过大")

        first_line = resp.split(b"\r\n", 1)[0].decode(errors="replace")
        if "101" not in first_line:
            head = resp[:4096].decode(errors="replace")
            if "X-Trim-Safe-Code-Challenge" in head:
                if not access_code:
                    raise AccessCodeRequired(first_line)
                raise FnosWsError(
                    f"WS 握手失败（已提供访问码）: {first_line}\n"
                    "  通常是访问码不正确"
                )
            raise FnosWsError(f"WS 握手失败: {first_line}")

        # ★ 校验 Sec-WebSocket-Accept（RFC 6455）。
        #   宽松模式：服务端返回了该头就校验；没返回只记一条 debug，
        #   不阻断——避免 fnOS 某些版本实现不标准导致登录直接失败。
        try:
            accept = ""
            for line in resp.split(b"\r\n\r\n", 1)[0].split(b"\r\n"):
                if b":" in line:
                    k, _, v = line.partition(b":")
                    if k.strip().lower() == b"sec-websocket-accept":
                        accept = v.strip().decode(errors="replace")
                        break
            if accept:
                expect = base64.b64encode(hashlib.sha1(
                    (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
                ).digest()).decode()
                if not secrets.compare_digest(accept, expect):
                    raise FnosWsError("WS 握手：Sec-WebSocket-Accept 校验失败")
            else:
                log.debug("WS 握手响应缺少 Sec-WebSocket-Accept，跳过校验")
        except FnosWsError:
            raise
        except Exception as exc:                # noqa: BLE001
            log.debug("Sec-WebSocket-Accept 检查异常: %s", exc)

        self.buf = resp.split(b"\r\n\r\n", 1)[1]

    def ping(self) -> None:
        """发送 WebSocket ping 控制帧保活。

        ★ fnOS 的 WS 连接空闲约 5 分钟会被服务端关闭（前端用 15s 心跳）。
          定期发 ping 让服务端知道客户端还活着，避免共享连接被断开、
          下次调用又重新登录。服务端的 pong 会被 recv_text 静默跳过。
        """
        data = b"ping"
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(bytes([0x89, 0x80 | len(data)]) + mask + masked)

    def send(self, text: str) -> None:
        payload = text.encode()
        mask = os.urandom(4)
        hdr = bytearray([0x81])
        n = len(payload)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr += struct.pack(">H", n)
        else:
            hdr.append(0x80 | 127)
            hdr += struct.pack(">Q", n)
        hdr += mask
        hdr += bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(hdr))

    def _need(self, n: int) -> None:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise FnosWsError("WS 连接已关闭")
            self.buf += chunk

    def recv_text(self, timeout: float = 15) -> str:
        self.sock.settimeout(timeout)
        while True:
            self._need(2)
            b0, b1 = self.buf[0], self.buf[1]
            opcode, ln = b0 & 0x0F, b1 & 0x7F
            off = 2
            if ln == 126:
                self._need(off + 2)
                ln = struct.unpack(">H", self.buf[off:off + 2])[0]
                off += 2
            elif ln == 127:
                self._need(off + 8)
                ln = struct.unpack(">Q", self.buf[off:off + 8])[0]
                off += 8
            self._need(off + ln)
            data = self.buf[off:off + ln]
            self.buf = self.buf[off + ln:]

            if opcode == 0x9:                       # ping -> pong
                mask = os.urandom(4)
                self.sock.sendall(
                    bytes([0x8A, 0x80 | len(data)]) + mask
                    + bytes(b ^ mask[i % 4] for i, b in enumerate(data))
                )
                continue
            if opcode == 0x8:
                raise FnosWsError("WS 被服务端关闭")
            if opcode == 0x1:
                return data.decode()

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------- API 客户端


class FnosClient:
    """fnOS 证书 API 客户端。

    典型用法：
        cli = FnosClient(host, port, username, password, access_code="")
        cli.connect()            # 可能抛 TwofaRequired
        cli.twofa_verify("123456")
        cli.call("cert.list")
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 16667,
        username: str = "",
        password: str = "",
        access_code: str = "",
        cookie: str = "",
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.access_code = access_code
        self.cookie = cookie

        self._ws: WebSocket | None = None
        # ★ 并发锁：_wait() 会丢弃 reqid 不匹配的帧。
        #   若多个线程同时 call()，A 的响应会被 B 吞掉导致互相超时。
        #   锁住整个 send+wait，保证同一 client 上一次只有一个在途请求。
        self._call_lock = threading.Lock()
        # 共享 client 的 close() 变成 no-op（避免 handler 关闭后连接断开）
        self._shared = False
        # 显式失效标志：只有 invalidate_shared() 会置 True。
        # 不探测 socket（SSLSocket 对 MSG_PEEK|MSG_DONTWAIT 不可靠，会误判）。
        self._dead = False
        self._counter = secrets.randbits(24) | 0x1000
        self.secret = b""
        self.did = ""
        self.device_name = "Linux-DNSRP"
        self.access_token = ""
        self.uid: Any = None
        self.admin: Any = None
        # 预置会话密钥（来自浏览器 Cookie，走 use_secret() 注入）
        self._preset_secret: bytes = b""
        self._preset_token: str = ""

    # --------------------------------------------------------- 连接与认证

    def connect(self, allow_2fa_pending: bool = False,
                token: str = "") -> dict[str, Any]:
        """建立连接并登录。

        ★ token：浏览器已登录会话的 fnos-token，用它走 user.authToken
          直接换 secret（fnOS 官方方式，免密码、免 2FA）。优先使用。
        ★ allow_2fa_pending=True：2FA 账号不抛 TwofaRequired，
          而是返回"半登录"client（已持有 accessToken、secret 为空）。
        """
        url = f"wss://{self.host}:{self.port}/websocket?type=main"
        self._ws = WebSocket(url, cookie=self.cookie, access_code=self.access_code)

        if self._preset_secret:
            # 已有会话密钥（来自浏览器 Cookie），不需要登录
            log.info("使用预置会话密钥，跳过登录流程")
            return {"result": "succ", "token": self._preset_token}

        # ★ 优先用浏览器 token 认证（复用 fnOS 网页登录态，免密码/2FA）
        if token:
            try:
                return self.login_by_token(token)
            except FnosWsError as exc:
                log.info("token 认证失败，回退到密码登录: %s", exc)

        if self.cookie:
            return self._cookie_login()

        if not self.username or not self.password:
            raise FnosWsError("缺少用户名或密码")

        self.did = "d" + "".join(
            secrets.choice("0123456789abcdef") for _ in range(20)
        )
        try:
            return self.login(self.username, self.password)
        except TwofaRequired:
            if allow_2fa_pending:
                # 半登录状态：连接已建、accessToken 已存、secret 待补
                log.info("2FA 账号进入待验证状态，等待验证码")
                return {"result": "succ", "twofa_pending": True}
            raise

    def use_secret(self, secret: bytes, token: str = "") -> None:
        """直接注入会话密钥，跳过密码登录。

        ★ 这是正规 fpk 的正确用法：
          用户已在飞牛 OS 网页登录，前端 JS 从 localStorage 读到
          fnos-Secret，通过请求头传给后端。
          有了这个密钥就能做 HMAC 签名调所有 API，
          不需要知道用户的密码，也不受 2FA 限制。

        ★ 注意：本方法只**记录**密钥，不建立连接。
          连接会在第一次 call() 时惰性建立 —— 因为下游可能
          同时创建多个客户端，立即连接会造成无谓开销。
        """
        if not secret:
            raise FnosWsError("会话密钥为空")
        self._preset_secret = secret
        self._preset_token = token
        self.secret = secret
        log.info("已注入会话密钥（%d 字节）", len(secret))

    def _ensure_connected(self) -> None:
        """确保连接已建立（惰性连接）。

        所有 call() 之前都会走这里，避免「注入了密钥但没连」
        导致 'NoneType' object has no attribute 'send'。
        """
        if self._ws is not None:
            return

        url = f"wss://{self.host}:{self.port}/websocket?type=main"
        self._ws = WebSocket(url, cookie=self.cookie,
                             access_code=self.access_code)

        if not self._preset_secret and self.username and self.password:
            # 没有预置密钥时，用密码登录补齐会话
            self.did = "d" + "".join(
                secrets.choice("0123456789abcdef") for _ in range(20)
            )
            self.login(self.username, self.password)
            return

        log.debug("连接已建立（使用预置会话密钥）")

    def _cookie_login(self) -> dict[str, Any]:
        """Cookie 方式：getSI → authToken（签名帧依然需要）。"""
        obj = {"reqid": self._reqid(), "req": "util.getSI"}
        self._ws.send(json.dumps(obj, separators=(",", ":"), ensure_ascii=False))
        r = self._wait(obj["reqid"])
        si = str(r.get("si") or "")
        if not si:
            raise FnosWsError(f"getSI 失败: errno={r.get('errno')} {r.get('errmsg') or ''}")

        # 没有 secret 时无法签名，fnOS 允许明文 authToken？实测需要签名。
        # 所以 cookie 方式仍需要 secret —— 从登录接口拿不到了。
        raise FnosWsError(
            "当前版本不支持纯 Cookie 认证。\n"
            "请使用用户名 + 密码（2FA 账号在界面上输入验证码）。"
        )

    def login(self, username: str, password: str) -> dict[str, Any]:
        payload = {
            "user": username,
            "password": password,
            "deviceName": self.device_name,
            "deviceType": "Browser",
            "stay": True,
            "did": self.did,
        }
        r, key, iv = self._encrypted_call("user.login", payload)

        if r.get("result") != "succ":
            errno = r.get("errno")
            if errno == 131072:
                raise FnosWsError("用户名或密码错误（131072）")
            if errno == 131073:
                raise FnosWsError("用户名不存在（131073）")
            raise FnosWsError(f"登录失败: errno={errno} {r.get('errmsg')}")

        raw_secret = self._unwrap_secret(r, key, iv)
        if not raw_secret:
            if r.get("accessToken"):
                self.access_token = str(r["accessToken"])
                raise TwofaRequired(r)
            raise FnosWsError("登录响应缺少 secret")

        self.secret = raw_secret
        self.uid = r.get("uid")
        self.admin = r.get("admin")
        log.info("fnOS 登录成功 uid=%s", self.uid)
        return r

    def login_by_token(self, token: str) -> dict[str, Any]:
        """用浏览器已登录会话的 token 换取本连接的 secret。

        ★ 这是 fnOS 官方前端的认证方式（preflight 里的 user.authToken）：
          用户在网页登录时已完成 2FA，token 代表已认证会话，
          用它可以在新连接上直接拿 secret，无需密码、无需 2FA。
          这是 CGI 模式下复用 fnOS 登录信息的关键。
        """
        if not token:
            raise FnosWsError("token 为空")
        payload = {"token": token, "main": True}
        r, key, iv = self._encrypted_call("user.authToken", payload)
        if r.get("result") != "succ":
            errno = r.get("errno")
            raise FnosWsError(
                f"token 认证失败: errno={errno} {r.get('errmsg') or ''}")
        raw_secret = self._unwrap_secret(r, key, iv)
        if not raw_secret:
            raise FnosWsError("token 认证响应缺少 secret")
        self.secret = raw_secret
        self.uid = r.get("uid")
        self.admin = r.get("admin")
        log.info("通过 fnOS token 建立会话成功 uid=%s（无需密码/2FA）", self.uid)
        return r

    def twofa_verify(self, code: str, trusted: bool = True) -> dict[str, Any]:
        """提交 2FA 验证码换取 secret。"""
        if not self.access_token:
            raise FnosWsError("缺少 accessToken，请先调用 connect()")

        base = {
            "accessToken": self.access_token,
            "code": str(code).strip(),
            "isTrustedDevice": bool(trusted),
            "stay": 1,
            "deviceName": self.device_name,
            "deviceType": "Browser",
            "did": self.did,
        }
        r, key, iv = self._encrypted_call("user.2fa.loginVerify", base)
        if r.get("errno") in (8192, 3000001):
            r, key, iv = self._encrypted_call(
                "user.2fa.loginVerify", {"data": base}
            )

        if r.get("result") != "succ":
            errno = r.get("errno")
            if errno == 135168:
                raise FnosWsError("验证码不正确或已过期（135168）")
            raise FnosWsError(f"2FA 验证失败: errno={errno} {r.get('errmsg')}")

        raw_secret = self._unwrap_secret(r, key, iv)
        if not raw_secret:
            raise FnosWsError("2FA 响应缺少 secret")

        self.secret = raw_secret
        self.uid = r.get("uid") or self.uid
        log.info("2FA 验证成功 uid=%s", self.uid)
        return r

    # --------------------------------------------------------- 加密帧

    def _encrypted_call(
        self, req: str, flat: dict[str, Any], timeout: float = 20
    ) -> tuple[dict[str, Any], bytes, bytes]:
        """发一条加密帧，返回 (响应, aes_key, iv)。"""
        obj = {"reqid": self._reqid(), "req": "util.crypto.getRSAPub"}
        self._ws.send(json.dumps(obj, separators=(",", ":"), ensure_ascii=False))
        r0 = self._wait(obj["reqid"])
        pub = r0.get("pub") or ""
        si = str(r0.get("si") or "")
        if not pub:
            raise FnosWsError(f"getRSAPub 失败: errno={r0.get('errno')} {r0.get('errmsg') or ''}")

        work = tempfile.mkdtemp(prefix="dnrp-enc-")
        try:
            pubf = os.path.join(work, "pub.pem")
            with open(pubf, "w", encoding="utf-8") as fh:
                fh.write(pub)

            aes_key = os.urandom(32)
            iv = os.urandom(16)
            keyf = os.path.join(work, "key.bin")
            encf = os.path.join(work, "key.enc")
            with open(keyf, "wb") as fh:
                fh.write(aes_key)

            subprocess.run(
                ["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", pubf,
                 "-pkeyopt", "rsa_padding_mode:oaep",
                 "-pkeyopt", "rsa_oaep_md:sha256",
                 "-pkeyopt", "rsa_mgf1_md:sha256",
                 "-in", keyf, "-out", encf],
                check=True, capture_output=True, timeout=20,
            )
            with open(encf, "rb") as fh:
                rsa_b64 = base64.b64encode(fh.read()).decode()

            inner = {"reqid": self._reqid(), "req": req}
            inner.update(flat)
            inner["si"] = si
            ij = json.dumps(inner, separators=(",", ":"), ensure_ascii=False)

            # ★ 用纯 Python AES，密钥不经命令行参数（避免 ps 泄露）
            enc_cipher = _aes.cbc_encrypt(ij.encode(), aes_key, iv)
            enc_b64 = base64.b64encode(enc_cipher).decode()

            frame = {
                "req": "encrypted",
                "iv": base64.b64encode(iv).decode(),
                "rsa": rsa_b64,
                "aes": enc_b64,
                "v": 1,
            }
            self._ws.send(json.dumps(frame, separators=(",", ":"), ensure_ascii=False))
            return self._wait(inner["reqid"], timeout=timeout), aes_key, iv
        finally:
            shutil.rmtree(work, ignore_errors=True)

    @staticmethod
    def _unwrap_secret(
        r: dict[str, Any], aes_key: bytes, iv: bytes
    ) -> bytes | None:
        """解密响应里的 secret（AES-256-CBC + PKCS7）。"""
        secret_b64 = r.get("secret") or ""
        if not secret_b64:
            return None
        # ★ 纯 Python AES + 严格 PKCS7 校验（篡改会抛 BadPadding）
        try:
            return _aes.cbc_decrypt(
                base64.b64decode(secret_b64), aes_key, iv)
        except (_aes.BadPadding, ValueError) as exc:
            log.warning("解密 secret 失败（填充校验）: %s", exc)
            return None

    # --------------------------------------------------------- 签名调用

    def _reqid(self) -> str:
        self._counter += 1
        return (
            f"{int(time.time()):08x}"
            f"{secrets.randbits(32):08x}"
            f"{self._counter:012x}"
        )

    def _sign(self, obj: dict[str, Any]) -> str:
        j = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        mac = hmac.new(self.secret, j.encode(), hashlib.sha256).digest()
        return base64.b64encode(mac).decode() + j

    def _wait(self, reqid: str, timeout: float = 20) -> dict[str, Any]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            r = json.loads(self._ws.recv_text(timeout=max(1, deadline - time.time())))
            if r.get("reqid") == reqid:
                return r
        raise FnosWsError(f"reqid={reqid} 超时无响应")

    def call(
        self, req: str, data: Any = None, flat: dict[str, Any] | None = None,
        timeout: float = 30,
    ) -> Any:
        """发起一次签名调用，返回 data 字段（失败抛异常）。

        ★ 会话自愈：fnOS 的登录会话有有效期（实测约 1~2 小时），过期后
          所有 API 报 errno=4224「没有登录」。fnOS 自己的前端遇到 4224
          也是「重新登录 + 重试」。这里共享 client 做同样处理，
          避免会话过期导致能力探测 FAIL、前端反复触发登录。
        """
        for attempt in (0, 1):
            # ★ 串行化整个 send+wait：共享 client 会被多个线程调用，
            #   _wait() 只认自己的 reqid、会丢弃其它帧，并发必然互相吞响应。
            try:
                with self._call_lock:
                    # 惰性连接：首次调用时建立 WebSocket
                    self._ensure_connected()

                    obj: dict[str, Any] = {"reqid": self._reqid(), "req": req}
                    if data is not None:
                        obj["data"] = data
                    if flat:
                        obj.update(flat)

                    self._ws.send(self._sign(obj))
                    r = self._wait(obj["reqid"], timeout)
            except (FnosWsError, OSError, TimeoutError) as exc:
                # 连接层错误：若是共享 client，标记失效让下次调用重新登录。
                if self._shared:
                    msg = str(exc)
                    if ("关闭" in msg or "断开" in msg
                            or "closed" in msg.lower() or "超时" in msg):
                        invalidate_shared()
                raise

            if r.get("result") == "succ":
                return r.get("data")

            errno = r.get("errno")
            # ★ 会话过期（4224 未登录 / 65534 验签失败）：
            #   共享 client 在同一对象上重新登录并重试一次。
            #   不调 invalidate_shared()，保持 _shared_client 指向 self，
            #   避免"当前 self 重登 + 管理器重建"造成两次登录。
            if errno in (4224, 65534) and attempt == 0 and self._shared:
                log.info("会话过期 errno=%s，重新登录并重试: %s", errno, req)
                try:
                    with self._call_lock:
                        try:
                            self._ws.close()
                        except Exception:              # noqa: BLE001
                            pass
                        self._ws = None
                        self._ensure_connected()       # 重新登录（同一对象）
                except Exception as exc:               # noqa: BLE001
                    log.warning("重新登录失败: %s", exc)
                    invalidate_shared()
                    raise
                continue

            msg = r.get("errmsg") or ""
            hint = _ERRNO_HINT.get(errno or 0, "")
            raise FnosWsError(
                f"{req} 失败: errno={errno} {msg}"
                + (f"\n  {hint}" if hint else "")
            )

    def close(self) -> None:
        # ★ 共享 client 不允许被单个 handler 关闭（会导致后续调用要重新登录）
        if self._shared:
            return
        if self._ws:
            self._ws.close()
            self._ws = None

    def force_close(self) -> None:
        """真正关闭连接（仅共享管理器失效重建时调用）。"""
        if self._ws:
            self._ws.close()
            self._ws = None

    def __enter__(self) -> "FnosClient":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


# ---------------------------------------------------------------- 错误码提示

_ERRNO_HINT: dict[int, str] = {
    8192: "参数错误，检查字段类型",
    131072: "用户名或密码错误",
    131073: "用户名不存在",
    135168: "2FA 验证码不正确或已过期",
    3000001: "参数无效（字段类型错误）",
    3000033: "证书域名与所选 DDNS 记录的 domain 不匹配（cert.apply 只接受单域名）",
    3000034: "所选的 DDNS 记录不存在",
    3000035: "该证书不具备续签资格",
    65534: "验签失败（会话未绑定或 HMAC 不匹配）",
    65535: "未知错误",
}


# ---------------------------------------------------------------- 共享会话
#
# ★ 背景：fnOS 的 secret 绑定在「建立它的那条 WebSocket 连接」上
#   （实测：换连接用旧 secret 签名报 errno=65534 / 401）。
#   所以浏览器网页的 secret 我们无法借用，必须自己登录一次。
#   但同一个连接内 secret 可反复用于签名 —— 因此进程内共享一个 client，
#   登录一次，之后所有 API 调用复用它，不再重复登录。
#
# 长任务（证书签发/轮询 180s）不用共享 client，避免长时间占着锁阻塞日常操作。

_shared_client: "FnosClient | None" = None
_shared_lock = threading.Lock()
_heartbeat_thread: "threading.Thread | None" = None
HEARTBEAT_INTERVAL = 30                 # 秒（fnOS 前端用 15s，30s 足够且更省）


def _heartbeat_loop() -> None:
    """后台保活：每 30s 在共享连接上发一次 ping，避免被服务端空闲断开。"""
    import time as _t
    while True:
        _t.sleep(HEARTBEAT_INTERVAL)
        with _shared_lock:
            cli = _shared_client
        if cli is None or cli._dead or cli._ws is None:
            log.debug("心跳：无有效共享会话，跳过")
            continue
        # 用 call 锁保护，避免和业务调用的 send 交错
        failed = False
        try:
            with cli._call_lock:
                cli._ws.ping()
            log.debug("共享会话心跳 ping 已发送")
        except Exception as exc:               # noqa: BLE001
            log.debug("心跳失败: %s", exc)
            failed = True
        # ★ 在 call 锁外失效，避免锁顺序死锁（call_lock -> shared_lock）
        if failed:
            invalidate_shared()


def _start_heartbeat() -> None:
    global _heartbeat_thread
    if _heartbeat_thread is not None and _heartbeat_thread.is_alive():
        return
    _heartbeat_thread = threading.Thread(
        target=_heartbeat_loop, name="dnrp-ws-heartbeat", daemon=True)
    _heartbeat_thread.start()
    log.debug("共享会话心跳线程已启动")


def _is_dead(cli: "FnosClient | None") -> bool:
    """判断共享 client 是否已失效。

    ★ 只用显式标志，不探测 socket：
      SSLSocket 对 MSG_PEEK|MSG_DONTWAIT 会抛异常，误判成"连接已关闭"，
      导致每次调用都重新登录（实测踩坑）。
      真正的连接断开由 call() 捕获异常后调 invalidate_shared() 置标志。
    """
    if cli is None or cli._dead or cli._ws is None:
        return True
    return False


def invalidate_shared() -> None:
    """标记共享 client 失效，下次 get_shared_client 会重新登录。

    在 call 遇到 401/65534/连接断开/超时时调用。
    """
    global _shared_client
    with _shared_lock:
        if _shared_client is not None:
            _shared_client._dead = True
            try:
                _shared_client.force_close()
            except Exception:                  # noqa: BLE001
                pass
        _shared_client = None
    log.info("共享会话已失效，下次调用将重新登录")


def get_shared_client(
    host: str, port: int, username: str, password: str, access_code: str = "",
    token: str = "",
) -> "FnosClient":
    """获取进程内共享的已登录 client（登录一次，长期复用）。

    ★ token 为浏览器 fnOS 登录态，有则优先用它认证（免密码/2FA）。
    双重检查锁：避免并发发现失效时多个线程同时重新登录。
    """
    global _shared_client
    if not _is_dead(_shared_client):
        return _shared_client                  # type: ignore[return-value]

    with _shared_lock:
        # 拿到锁后再检查一次（别的线程可能刚重建好）
        if not _is_dead(_shared_client):
            return _shared_client              # type: ignore[return-value]
        cli = FnosClient(
            host=host, port=port, username=username,
            password=password, access_code=access_code,
        )
        cli.connect(token=token)                # 唯一的登录点（token 优先）
        cli._shared = True                      # close() 变 no-op
        _shared_client = cli
        _start_heartbeat()                      # 启动保活，避免空闲被断开
        log.info("已建立共享 fnOS 会话（本进程仅登录一次）")
        return cli


def set_shared_client(cli: "FnosClient") -> None:
    """把一个已认证的 client 设为共享会话（用于 2FA 验证成功后）。"""
    global _shared_client
    with _shared_lock:
        if _shared_client is not None and _shared_client is not cli:
            try:
                _shared_client.force_close()
            except Exception:                      # noqa: BLE001
                pass
        cli._shared = True                         # close() 变 no-op
        cli._from_2fa = True                       # 标记：2FA 验证建立的会话
        _shared_client = cli
        _start_heartbeat()
    log.info("已将 2FA 验证后的会话设为共享 client")


def new_client(
    host: str, port: int, username: str, password: str, access_code: str = "",
    allow_2fa_pending: bool = False, token: str = "",
) -> "FnosClient":
    """新建一个独立 client（用于签发等长任务，不占用共享会话的锁）。"""
    cli = FnosClient(
        host=host, port=port, username=username,
        password=password, access_code=access_code,
    )
    cli.connect(allow_2fa_pending=allow_2fa_pending, token=token)
    return cli


def detect_webui_port() -> int:
    """探测 fnOS WebUI 的 HTTPS 端口。"""
    from .. import config

    port, _host = config.fnos_webui_https_port()
    return port
