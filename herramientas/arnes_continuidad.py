#!/usr/bin/env python3
"""Arnés reutilizable de carga y continuidad operativa durante transiciones (OE3).

Diseñado para reutilizarse en las oleadas 1, 2, 3 y 4:
- Utiliza directamente /opt/openssl/lib/libssl.so.3 (OpenSSL 3.6.5) mediante ctypes
  para ejecutar peticiones HTTPS/TLS 1.3 reales con handshake nuevo en cada operación
  (Connection: close, SSL_SESS_CACHE_OFF | SSL_OP_NO_TICKET).
- Ejecuta en paralelo:
  * N workers de cliente moderno (grupos configurables, p. ej. X25519MLKEM768:X25519)
    recorriendo saldos, transferencias internas (A) e interbancarias (A<->B).
  * 1 worker de cliente clásico restringido estrictamente a X25519 contra pasarela-a.
- Lee de un fichero de control la etapa activa (p. ej. baseline, canary, rollout_dual,
  rollout_strict, rollback, rollout_final, STOP) para atribuir cada transacción y la
  curva TLS negociada (cabecera X-TLS-Curve devuelta por nginx) a su ventana exacta.
- Al concluir, ejecuta la liquidación CMS pendiente y concilia los saldos en Fineract
  (discrepancia esperada: 0,00 EUR).
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import random
import socket
import statistics
import struct
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

LIBCRYPTO_PATH = "/opt/openssl/lib/libcrypto.so.3"
LIBSSL_PATH = "/opt/openssl/lib/libssl.so.3"

TLS1_3_VERSION = 0x0304
SSL_FILETYPE_PEM = 1
SSL_VERIFY_PEER = 0x01
SSL_SESS_CACHE_OFF = 0x0000
SSL_OP_NO_TICKET = 0x00004000
SSL_CTRL_SET_SESS_CACHE_MODE = 44
SSL_CTRL_SET_TLSEXT_HOSTNAME = 55
SSL_CTRL_SET_GROUPS_LIST = 92
SSL_CTRL_SET_MIN_PROTO_VERSION = 123
TLSEXT_NAMETYPE_HOST_NAME = 0

# Los servicios internos (:9443) exigen mTLS y sus operaciones no se publican en las pasarelas. El cierre
# de lotes es una operación de la cámara, así que las herramientas se identifican con su certificado.
# QBANK_IDENTIDAD_INTERNA apunta a otro par .crt/.key cuando una rotación aún no ha sincronizado la ruta
# canónica. Los grupos cubren la línea base, el perfil final y el ensayo ML-KEM-1024 de OE5.
CA_INTERNA = "/pki/internal/trust-bundle.crt"
IDENTIDAD_INTERNA = os.environ.get("QBANK_IDENTIDAD_INTERNA", "/pki/internal/compensacion")
GRUPOS_INTERNOS = "X25519MLKEM768:SecP384r1MLKEM1024:X25519"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return s[f] if f == c else s[f] + (s[c] - s[f]) * (k - f)


class OpenSSL36HTTPClient:
    """Cliente HTTP/1.1 mínimo sobre OpenSSL 3.6.5 nativo (sin cargar OpenSSL 3.0 del SO)."""

    _lock = threading.Lock()
    _libs: tuple[ctypes.CDLL, ctypes.CDLL] | None = None

    @classmethod
    def _load(cls) -> tuple[ctypes.CDLL, ctypes.CDLL]:
        with cls._lock:
            if cls._libs is not None:
                return cls._libs
            libcrypto = ctypes.CDLL(LIBCRYPTO_PATH, mode=ctypes.RTLD_GLOBAL)
            libssl = ctypes.CDLL(LIBSSL_PATH, mode=ctypes.RTLD_GLOBAL)

            libssl.TLS_client_method.restype = ctypes.c_void_p
            libssl.SSL_CTX_new.argtypes = [ctypes.c_void_p]
            libssl.SSL_CTX_new.restype = ctypes.c_void_p
            libssl.SSL_CTX_free.argtypes = [ctypes.c_void_p]
            libssl.SSL_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
            libssl.SSL_CTX_ctrl.restype = ctypes.c_long
            libssl.SSL_CTX_set_options.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
            libssl.SSL_CTX_set_options.restype = ctypes.c_uint64
            libssl.SSL_CTX_load_verify_locations.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
            libssl.SSL_CTX_load_verify_locations.restype = ctypes.c_int
            libssl.SSL_CTX_set_verify.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
            libssl.SSL_CTX_use_certificate_chain_file.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
            libssl.SSL_CTX_use_certificate_chain_file.restype = ctypes.c_int
            libssl.SSL_CTX_use_PrivateKey_file.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
            libssl.SSL_CTX_use_PrivateKey_file.restype = ctypes.c_int

            libssl.SSL_new.argtypes = [ctypes.c_void_p]
            libssl.SSL_new.restype = ctypes.c_void_p
            libssl.SSL_free.argtypes = [ctypes.c_void_p]
            libssl.SSL_set_fd.argtypes = [ctypes.c_void_p, ctypes.c_int]
            libssl.SSL_set_fd.restype = ctypes.c_int
            libssl.SSL_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
            libssl.SSL_ctrl.restype = ctypes.c_long
            libssl.SSL_connect.argtypes = [ctypes.c_void_p]
            libssl.SSL_connect.restype = ctypes.c_int
            libssl.SSL_write.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
            libssl.SSL_write.restype = ctypes.c_int
            libssl.SSL_read.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
            libssl.SSL_read.restype = ctypes.c_int
            libssl.SSL_shutdown.argtypes = [ctypes.c_void_p]
            libssl.SSL_shutdown.restype = ctypes.c_int
            libssl.SSL_get_verify_result.argtypes = [ctypes.c_void_p]
            libssl.SSL_get_verify_result.restype = ctypes.c_long

            libcrypto.ERR_get_error.restype = ctypes.c_ulong
            libcrypto.ERR_error_string_n.argtypes = [ctypes.c_ulong, ctypes.c_char_p, ctypes.c_size_t]
            cls._libs = (libcrypto, libssl)
            return cls._libs

    @classmethod
    def interno(cls) -> OpenSSL36HTTPClient:
        """Cliente mTLS para los servicios internos, alcanzables solo desde la red de Compose."""
        return cls(
            CA_INTERNA,
            GRUPOS_INTERNOS,
            certfile=f"{IDENTIDAD_INTERNA}.crt",
            keyfile=f"{IDENTIDAD_INTERNA}.key",
        )

    def __init__(
        self,
        cafile: str,
        groups: str,
        certfile: str | None = None,
        keyfile: str | None = None,
    ) -> None:
        self.libcrypto, self.libssl = self._load()
        self.groups = groups
        self.ctx = self.libssl.SSL_CTX_new(self.libssl.TLS_client_method())
        if not self.ctx:
            raise RuntimeError("SSL_CTX_new falló")
        self.libssl.SSL_CTX_ctrl(self.ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_3_VERSION, None)
        self.libssl.SSL_CTX_ctrl(self.ctx, SSL_CTRL_SET_SESS_CACHE_MODE, SSL_SESS_CACHE_OFF, None)
        self.libssl.SSL_CTX_set_options(self.ctx, SSL_OP_NO_TICKET)
        groups_buf = ctypes.create_string_buffer(groups.encode("ascii"))
        if self.libssl.SSL_CTX_ctrl(self.ctx, SSL_CTRL_SET_GROUPS_LIST, 0, ctypes.byref(groups_buf)) != 1:
            raise RuntimeError(f"SSL_CTX_set1_groups_list falló para {groups}")
        if self.libssl.SSL_CTX_load_verify_locations(self.ctx, cafile.encode("utf-8"), None) != 1:
            raise RuntimeError(f"No se pudo cargar CA {cafile}")
        self.libssl.SSL_CTX_set_verify(self.ctx, SSL_VERIFY_PEER, None)
        if certfile and keyfile:
            if self.libssl.SSL_CTX_use_certificate_chain_file(self.ctx, certfile.encode("utf-8")) != 1:
                raise RuntimeError(f"No se pudo cargar el certificado de cliente {certfile}: {self._err_str()}")
            if self.libssl.SSL_CTX_use_PrivateKey_file(self.ctx, keyfile.encode("utf-8"), SSL_FILETYPE_PEM) != 1:
                raise RuntimeError(f"No se pudo cargar la clave de cliente {keyfile}: {self._err_str()}")

    def _err_str(self) -> str:
        code = self.libcrypto.ERR_get_error()
        if not code:
            return "unknown_openssl_error"
        buf = ctypes.create_string_buffer(256)
        self.libcrypto.ERR_error_string_n(code, buf, 256)
        return buf.value.decode(errors="replace")

    def request(
        self,
        host: str,
        port: int,
        method: str,
        path: str,
        body: dict | None = None,
        token: str | None = None,
        timeout: float = 20.0,
    ) -> tuple[int, dict[str, str], dict]:
        payload = json.dumps(body).encode("utf-8") if body is not None else b""
        hdr_lines = [
            f"{method} {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Accept: application/json",
            "Connection: close",
        ]
        if body is not None:
            hdr_lines.append("Content-Type: application/json")
            hdr_lines.append(f"Content-Length: {len(payload)}")
        if token:
            hdr_lines.append(f"Authorization: Bearer {token}")
        raw_req = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii") + payload

        sock = socket.create_connection((host, port), timeout=timeout)
        ssl_obj = None
        try:
            sock.setblocking(True)
            tv = struct.pack("ll", int(timeout), 0)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, tv)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, tv)
            ssl_obj = self.libssl.SSL_new(self.ctx)
            self.libssl.SSL_set_fd(ssl_obj, sock.fileno())
            host_buf = ctypes.create_string_buffer(host.encode("ascii"))
            self.libssl.SSL_ctrl(ssl_obj, SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_HOST_NAME, ctypes.byref(host_buf))
            if self.libssl.SSL_connect(ssl_obj) != 1:
                raise RuntimeError(f"SSL_connect({host}:{port}, {self.groups}) falló: {self._err_str()}")
            if self.libssl.SSL_get_verify_result(ssl_obj) != 0:
                raise RuntimeError(f"Verificación de certificado fallida en {host}:{port}")

            sent = 0
            while sent < len(raw_req):
                n = self.libssl.SSL_write(ssl_obj, raw_req[sent:], len(raw_req) - sent)
                if n <= 0:
                    raise RuntimeError(f"SSL_write falló: {self._err_str()}")
                sent += n

            chunks: list[bytes] = []
            buf = ctypes.create_string_buffer(16384)
            while True:
                n = self.libssl.SSL_read(ssl_obj, buf, 16384)
                if n > 0:
                    chunks.append(buf.raw[:n])
                else:
                    break
            self.libssl.SSL_shutdown(ssl_obj)
        finally:
            if ssl_obj:
                self.libssl.SSL_free(ssl_obj)
            sock.close()

        raw_resp = b"".join(chunks)
        if b"\r\n\r\n" not in raw_resp:
            raise RuntimeError(f"Respuesta HTTP incompleta ({len(raw_resp)} B)")
        head, body_bytes = raw_resp.split(b"\r\n\r\n", 1)
        lines = head.decode("iso-8859-1").split("\r\n")
        status_code = int(lines[0].split(" ", 2)[1])
        headers: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if headers.get("transfer-encoding", "").lower() == "chunked":
            decoded = bytearray()
            pos = 0
            while pos < len(body_bytes):
                rn = body_bytes.find(b"\r\n", pos)
                if rn == -1:
                    break
                size = int(body_bytes[pos:rn].split(b";", 1)[0], 16)
                pos = rn + 2
                if size == 0:
                    break
                decoded.extend(body_bytes[pos : pos + size])
                pos += size + 2
            body_bytes = bytes(decoded)

        data = json.loads(body_bytes.decode("utf-8")) if body_bytes.strip() else {}
        return status_code, headers, data


def _read_stage(control_file: Path) -> str:
    try:
        txt = control_file.read_text(encoding="utf-8").strip()
        return txt if txt else "baseline"
    except FileNotFoundError:
        return "baseline"


def main() -> int:
    ap = argparse.ArgumentParser(description="Arnés reutilizable de continuidad operativa bajo carga (OE3)")
    ap.add_argument("--control-file", required=True, help="Fichero con el nombre de la etapa activa o STOP")
    ap.add_argument("--out", required=True, help="Fichero JSON de salida con resultados y conciliación")
    ap.add_argument("--modern-workers", type=int, default=3)
    ap.add_argument("--modern-groups", default="X25519MLKEM768:X25519")
    ap.add_argument("--legacy-groups", default="X25519")
    ap.add_argument("--cafile", default="/pki/external/ca.crt")
    ap.add_argument("--seed", type=int, default=20261204)
    ap.add_argument("--pause-ms", type=int, default=40, help="Pausa breve entre ops por worker")
    ap.add_argument("--reload-log", default="", help="Fichero JSONL opcional con marcas de recarga (ts_utc, ts_epoch, event)")
    args = ap.parse_args()

    control_file = Path(args.control_file)
    modern_setup = OpenSSL36HTTPClient(args.cafile, args.modern_groups)

    # Obtener tokens iniciales de Entidad A y Entidad B
    st_a, _, tok_a_resp = modern_setup.request(
        "pasarela-a",
        8443,
        "POST",
        "/oauth/token",
        {
            "client_id": "qbank-moderno",
            "client_secret": "qbank-moderno-secret",
            "tenant": "entidad-a",
            "subject": "arnes-a",
        },
    )
    st_b, _, tok_b_resp = modern_setup.request(
        "pasarela-b",
        8443,
        "POST",
        "/oauth/token",
        {
            "client_id": "qbank-moderno",
            "client_secret": "qbank-moderno-secret",
            "tenant": "entidad-b",
            "subject": "arnes-b",
        },
    )
    assert st_a == 200 and st_b == 200
    tok_a = tok_a_resp["access_token"]
    tok_b = tok_b_resp["access_token"]

    # Crear cuentas dedicadas por worker (evita contención en Fineract y permite conciliación exacta)
    initial_per_account = Decimal("2000.00")
    worker_accounts: list[dict] = []
    for wid in range(args.modern_workers):
        _, _, a1 = modern_setup.request(
            "pasarela-a", 8443, "POST", "/api/v1/clientes",
            {"firstname": f"ArnesM{wid}", "lastname": "A1", "dni": f"80000{wid}1A", "initial_deposit": str(initial_per_account)},
            token=tok_a,
        )
        _, _, a2 = modern_setup.request(
            "pasarela-a", 8443, "POST", "/api/v1/clientes",
            {"firstname": f"ArnesM{wid}", "lastname": "A2", "dni": f"80000{wid}2A", "initial_deposit": str(initial_per_account)},
            token=tok_a,
        )
        _, _, b1 = modern_setup.request(
            "pasarela-b", 8443, "POST", "/api/v1/clientes",
            {"firstname": f"ArnesM{wid}", "lastname": "B1", "dni": f"80000{wid}1B", "initial_deposit": str(initial_per_account)},
            token=tok_b,
        )
        worker_accounts.append({"a1": a1["account_id"], "a2": a2["account_id"], "b1": b1["account_id"]})

    # Cuentas dedicadas para el worker heredado clásico
    _, _, leg1 = modern_setup.request(
        "pasarela-a", 8443, "POST", "/api/v1/clientes",
        {"firstname": "ArnesLeg", "lastname": "Uno", "dni": "8000991H", "initial_deposit": str(initial_per_account)},
        token=tok_a,
    )
    _, _, leg2 = modern_setup.request(
        "pasarela-a", 8443, "POST", "/api/v1/clientes",
        {"firstname": "ArnesLeg", "lastname": "Dos", "dni": "8000992H", "initial_deposit": str(initial_per_account)},
        token=tok_a,
    )
    legacy_accounts = {"a1": leg1["account_id"], "a2": leg2["account_id"]}

    # Estado contable esperado para conciliación al final
    expected_balances: dict[tuple[str, int], Decimal] = {}
    for wa in worker_accounts:
        expected_balances[("a", wa["a1"])] = initial_per_account
        expected_balances[("a", wa["a2"])] = initial_per_account
        expected_balances[("b", wa["b1"])] = initial_per_account
    expected_balances[("a", legacy_accounts["a1"])] = initial_per_account
    expected_balances[("a", legacy_accounts["a2"])] = initial_per_account

    lock = threading.Lock()
    events: list[dict] = []
    stage_windows: dict[str, dict[str, str]] = {}
    started_at = _now_iso()

    # Marcar listo para el orquestador externo
    ready_file = Path(str(control_file) + ".ready")
    ready_file.write_text(started_at + "\n", encoding="utf-8")

    def record(evt: dict) -> None:
        with lock:
            events.append(evt)
            st = evt["stage"]
            if st not in stage_windows:
                stage_windows[st] = {"start": evt["ts"], "end": evt["ts"]}
            else:
                stage_windows[st]["end"] = evt["ts"]

    def modern_worker(wid: int) -> None:
        client = OpenSSL36HTTPClient(args.cafile, args.modern_groups)
        rng = random.Random(args.seed + wid * 101)
        wa = worker_accounts[wid]
        seq = 0
        while True:
            stage = _read_stage(control_file)
            if stage == "STOP":
                break
            seq += 1
            r = rng.random()
            t0 = time.perf_counter()
            t_start_epoch = time.time()
            ts = _now_iso()
            op_type = "saldo"
            target_gw = "pasarela-a"
            ok = False
            status_code = 0
            curve = None
            err = None
            try:
                if r < 0.40:
                    op_type = "saldo"
                    target_gw = "pasarela-a" if (seq % 2 == 0) else "pasarela-b"
                    acc = wa["a1"] if target_gw == "pasarela-a" else wa["b1"]
                    tok = tok_a if target_gw == "pasarela-a" else tok_b
                    st, hdrs, data = client.request(target_gw, 8443, "GET", f"/api/v1/cuentas/{acc}/saldo", token=tok)
                    status_code = st
                    curve = hdrs.get("x-tls-curve")
                    ok = st == 200 and data.get("kms_decrypt_ok") is True
                elif r < 0.70:
                    op_type = "transferencia_interna"
                    target_gw = "pasarela-a"
                    frm, to = (wa["a1"], wa["a2"]) if (seq % 2 == 0) else (wa["a2"], wa["a1"])
                    amt = Decimal("1.00")
                    st, hdrs, data = client.request(
                        "pasarela-a", 8443, "POST", "/api/v1/transferencias/internas",
                        {"from_account_id": frm, "to_account_id": to, "amount": str(amt)},
                        token=tok_a,
                    )
                    status_code = st
                    curve = hdrs.get("x-tls-curve")
                    ok = st == 200
                    if ok:
                        with lock:
                            expected_balances[("a", frm)] -= amt
                            expected_balances[("a", to)] += amt
                else:
                    op_type = "transferencia_interbancaria"
                    amt = Decimal("2.00")
                    if seq % 2 == 0:
                        target_gw = "pasarela-a"
                        st, hdrs, data = client.request(
                            "pasarela-a", 8443, "POST", "/api/v1/transferencias/interbancarias",
                            {"from_account_id": wa["a1"], "to_account_id": wa["b1"], "amount": str(amt)},
                            token=tok_a,
                        )
                        status_code = st
                        curve = hdrs.get("x-tls-curve")
                        ok = st == 200 and data.get("status") == "ACCEPTED"
                        if ok:
                            with lock:
                                expected_balances[("a", wa["a1"])] -= amt
                                expected_balances[("b", wa["b1"])] += amt
                    else:
                        target_gw = "pasarela-b"
                        st, hdrs, data = client.request(
                            "pasarela-b", 8443, "POST", "/api/v1/transferencias/interbancarias",
                            {"from_account_id": wa["b1"], "to_account_id": wa["a1"], "amount": str(amt)},
                            token=tok_b,
                        )
                        status_code = st
                        curve = hdrs.get("x-tls-curve")
                        ok = st == 200 and data.get("status") == "ACCEPTED"
                        if ok:
                            with lock:
                                expected_balances[("b", wa["b1"])] -= amt
                                expected_balances[("a", wa["a1"])] += amt
            except Exception as exc:
                err = str(exc)

            t_end_epoch = time.time()
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            record(
                {
                    "ts": ts,
                    "t_start_epoch": t_start_epoch,
                    "t_end_epoch": t_end_epoch,
                    "stage": stage,
                    "client_type": "moderno",
                    "gateway": target_gw,
                    "op_type": op_type,
                    "ok": ok,
                    "status_code": status_code,
                    "latency_ms": lat_ms,
                    "x_tls_curve": curve,
                    "error": err,
                }
            )
            if args.pause_ms > 0:
                time.sleep(args.pause_ms / 1000.0)

    def legacy_worker() -> None:
        client = OpenSSL36HTTPClient(args.cafile, args.legacy_groups)
        seq = 0
        while True:
            stage = _read_stage(control_file)
            if stage == "STOP":
                break
            seq += 1
            t0 = time.perf_counter()
            t_start_epoch = time.time()
            ts = _now_iso()
            ok = False
            status_code = 0
            curve = None
            err = None
            op_type = "saldo_heredado" if (seq % 2 == 0) else "transferencia_interna_heredado"
            try:
                if op_type == "saldo_heredado":
                    st, hdrs, data = client.request(
                        "pasarela-a", 8443, "GET", f"/api/v1/cuentas/{legacy_accounts['a1']}/saldo", token=tok_a
                    )
                    status_code = st
                    curve = hdrs.get("x-tls-curve")
                    ok = st == 200 and data.get("kms_decrypt_ok") is True
                else:
                    frm, to = (
                        (legacy_accounts["a1"], legacy_accounts["a2"])
                        if (seq % 4 == 1)
                        else (legacy_accounts["a2"], legacy_accounts["a1"])
                    )
                    amt = Decimal("1.00")
                    st, hdrs, data = client.request(
                        "pasarela-a", 8443, "POST", "/api/v1/transferencias/internas",
                        {"from_account_id": frm, "to_account_id": to, "amount": str(amt)},
                        token=tok_a,
                    )
                    status_code = st
                    curve = hdrs.get("x-tls-curve")
                    ok = st == 200
                    if ok:
                        with lock:
                            expected_balances[("a", frm)] -= amt
                            expected_balances[("a", to)] += amt
            except Exception as exc:
                err = str(exc)

            t_end_epoch = time.time()
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            record(
                {
                    "ts": ts,
                    "t_start_epoch": t_start_epoch,
                    "t_end_epoch": t_end_epoch,
                    "stage": stage,
                    "client_type": "heredado",
                    "gateway": "pasarela-a",
                    "op_type": op_type,
                    "ok": ok,
                    "status_code": status_code,
                    "latency_ms": lat_ms,
                    "x_tls_curve": curve,
                    "error": err,
                }
            )
            if args.pause_ms > 0:
                time.sleep(max(args.pause_ms, 80) / 1000.0)

    threads = [threading.Thread(target=modern_worker, args=(i,), daemon=True) for i in range(args.modern_workers)]
    threads.append(threading.Thread(target=legacy_worker, daemon=True))
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    finished_at = _now_iso()

    # Cierre CMS de todas las órdenes interbancarias generadas durante la ventana (red interna, mTLS)
    st_cms, _, cms_resp = OpenSSL36HTTPClient.interno().request(
        "compensacion", 9443, "POST", "/api/v1/lotes/cerrar", {}, timeout=120.0
    )

    # Conciliación exacta de saldos en Fineract
    reconciliation_rows = []
    max_discrepancy = Decimal("0.00")
    for (ent, acc_id), exp_bal in sorted(expected_balances.items()):
        gw = "pasarela-a" if ent == "a" else "pasarela-b"
        tok = tok_a if ent == "a" else tok_b
        st, _, bal_resp = modern_setup.request(gw, 8443, "GET", f"/api/v1/cuentas/{acc_id}/saldo", token=tok)
        obs = Decimal(str(bal_resp["balance"]))
        diff = abs(obs - exp_bal)
        if diff > max_discrepancy:
            max_discrepancy = diff
        reconciliation_rows.append(
            {
                "entity": f"entidad-{ent}",
                "account_id": acc_id,
                "expected_eur": f"{exp_bal:.2f}",
                "observed_eur": f"{obs:.2f}",
                "discrepancy_eur": f"{diff:.2f}",
                "ok": st == 200 and diff == Decimal("0.00"),
            }
        )

    # Agregación por etapa y tipo de cliente
    by_stage: dict[str, dict] = {}
    stages_order = []
    for e in events:
        if e["stage"] not in stages_order:
            stages_order.append(e["stage"])

    for st_name in stages_order:
        st_evts = [e for e in events if e["stage"] == st_name]
        by_client = {}
        for ctype in ("moderno", "heredado"):
            ce = [e for e in st_evts if e["client_type"] == ctype]
            lats = [e["latency_ms"] for e in ce if e["ok"]]
            curves_by_gw = defaultdict(Counter)
            for e in ce:
                curves_by_gw[e["gateway"]][e["x_tls_curve"] or "none"] += 1
            by_client[ctype] = {
                "attempted": len(ce),
                "succeeded": sum(1 for e in ce if e["ok"]),
                "failed": sum(1 for e in ce if not e["ok"]),
                "error_rate_pct": round(100.0 * sum(1 for e in ce if not e["ok"]) / len(ce), 3) if ce else 0.0,
                "p50_ms": round(statistics.median(lats), 2) if lats else 0.0,
                "p95_ms": round(_percentile(lats, 95), 2) if lats else 0.0,
                "observed_tls_curves_by_gateway": {gw: dict(cnt) for gw, cnt in curves_by_gw.items()},
                "sample_errors": [e["error"] for e in ce if not e["ok"]][:5],
            }
        by_stage[st_name] = {
            "window_utc": stage_windows.get(st_name, {}),
            "total_attempted": len(st_evts),
            "total_succeeded": sum(1 for e in st_evts if e["ok"]),
            "total_failed": sum(1 for e in st_evts if not e["ok"]),
            "by_client": by_client,
        }

    # Correlación exacta de cada recarga con las peticiones en curso (in_flight)
    reloads_trace: list[dict] = []
    if args.reload_log and Path(args.reload_log).exists():
        for raw_line in Path(args.reload_log).read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            item = json.loads(line)
            ts_r = float(item["ts_epoch"])
            in_flight = [e for e in events if e["t_start_epoch"] <= ts_r <= e["t_end_epoch"]]
            window_1s = [e for e in events if (ts_r - 0.5) <= e["t_end_epoch"] and e["t_start_epoch"] <= (ts_r + 0.5)]
            reloads_trace.append(
                {
                    "ts_utc": item["ts_utc"],
                    "event": item["event"],
                    "in_flight_total": len(in_flight),
                    "in_flight_modern": sum(1 for e in in_flight if e["client_type"] == "moderno"),
                    "in_flight_legacy": sum(1 for e in in_flight if e["client_type"] == "heredado"),
                    "ops_in_1s_window": len(window_1s),
                    "failed_in_1s_window": sum(1 for e in window_1s if not e["ok"]),
                }
            )
    reloads_summary = {
        "total_reloads": len(reloads_trace),
        "reloads_with_in_flight_traffic": sum(1 for r in reloads_trace if r["in_flight_total"] > 0),
        "reloads_with_1s_window_traffic": sum(1 for r in reloads_trace if r["ops_in_1s_window"] > 0),
        "max_in_flight_at_reload": max((r["in_flight_total"] for r in reloads_trace), default=0),
        "total_failed_during_reloads": sum(r["failed_in_1s_window"] for r in reloads_trace),
    }

    total_attempted = len(events)
    total_failed = sum(1 for e in events if not e["ok"])
    summary = {
        "started_at_utc": started_at,
        "finished_at_utc": finished_at,
        "modern_workers": args.modern_workers,
        "modern_groups_offered": args.modern_groups,
        "legacy_groups_offered": args.legacy_groups,
        "total_attempted": total_attempted,
        "total_succeeded": total_attempted - total_failed,
        "total_failed": total_failed,
        "overall_error_rate_pct": round(100.0 * total_failed / total_attempted, 4) if total_attempted else 0.0,
        "reloads_summary": reloads_summary,
        "reloads_trace": reloads_trace,
        "cms_settlement": {
            "http_status": st_cms,
            "route": "compensacion:9443 (mTLS interno)",
            "batch_id": cms_resp.get("batch_id"),
            "orders_count": cms_resp.get("orders_count"),
            "cms_alg": cms_resp.get("cms_alg"),
            "cms_der_bytes": cms_resp.get("cms_der_bytes"),
            "net_positions": cms_resp.get("net_positions"),
        },
        "reconciliation": {
            "ok": all(r["ok"] for r in reconciliation_rows) and max_discrepancy == Decimal("0.00"),
            "max_discrepancy_eur": f"{max_discrepancy:.2f}",
            "accounts": reconciliation_rows,
        },
        "by_stage": by_stage,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "OK" if total_failed == 0 and summary["reconciliation"]["ok"] else "WARN",
                "total_attempted": total_attempted,
                "total_failed": total_failed,
                "reconciliation_ok": summary["reconciliation"]["ok"],
                "max_discrepancy_eur": summary["reconciliation"]["max_discrepancy_eur"],
                "cms_orders_settled": cms_resp.get("orders_count"),
                "reloads_summary": reloads_summary,
                "stages": {
                    k: {
                        "attempted": v["total_attempted"],
                        "failed": v["total_failed"],
                        "modern_curves": v["by_client"]["moderno"]["observed_tls_curves_by_gateway"],
                        "legacy_curves": v["by_client"]["heredado"]["observed_tls_curves_by_gateway"],
                    }
                    for k, v in by_stage.items()
                },
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if (total_failed == 0 and summary["reconciliation"]["ok"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
