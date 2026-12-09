# -*- coding: utf-8 -*-
"""CircleCI bootstrap: installs deps + CloakBrowser, decrypts code_bundle.enc, runs cc_worker.py."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback
import zipfile


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run_cmd(cmd: list[str], check: bool = True) -> int:
    print(f"[CC Bootstrap] Running: {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd)
    if check and proc.returncode != 0:
        raise RuntimeError(f"Command failed (exit {proc.returncode}): {' '.join(cmd)}")
    return proc.returncode


def _decrypt_bytes(blob: bytes, secret: str) -> bytes:
    if len(blob) < 68 or blob[:4] != b"GHB1":
        raise ValueError("Invalid encrypted bundle header")
    header_and_body, provided_tag = blob[:-32], blob[-32:]
    salt = header_and_body[4:20]
    nonce = header_and_body[20:36]
    ciphertext = header_and_body[36:]
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, 50_000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    expected_tag = hmac.new(mac_key, header_and_body, hashlib.sha256).digest()
    if not hmac.compare_digest(provided_tag, expected_tag):
        raise ValueError("Encrypted bundle MAC mismatch — check CC_BUNDLE_SECRET")
    out = bytearray(len(ciphertext))
    offset = 0
    counter = 0
    total = len(ciphertext)
    while offset < total:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        chunk = ciphertext[offset : offset + 32]
        n = len(chunk)
        out[offset : offset + n] = (
            int.from_bytes(chunk, "big") ^ int.from_bytes(block[:n], "big")
        ).to_bytes(n, "big")
        offset += n
        counter += 1
    return bytes(out)


def _get_s3():
    import boto3
    from botocore.config import Config

    client = boto3.client(
        "s3",
        endpoint_url=os.environ["MINIO_ENDPOINT"].strip(),
        aws_access_key_id=os.environ["MINIO_ACCESS_KEY"].strip(),
        aws_secret_access_key=os.environ["MINIO_SECRET_KEY"].strip(),
        config=Config(
            request_checksum_calculation="when_required",
            response_checksum_validation="when_required",
        ),
    )
    try:
        handlers = list(client.meta.events._emitter._handlers.prefix_search("needs-retry.s3"))
        for h in handlers:
            if "S3RegionRedirector" in type(getattr(h, "__self__", None)).__name__:
                client.meta.events.unregister("needs-retry.s3", handler=h)
    except Exception:
        pass
    return client


def _report_bootstrap_failure(msg: str) -> None:
    try:
        s3 = _get_s3()
        bucket = os.environ["MINIO_BUCKET"].strip()
        prefix = (os.environ.get("MINIO_CC_PREFIX") or "_circleci_crawler").strip().strip("/")
        sid = os.environ["SESSION_ID"].strip()
        spref = f"{prefix}/sessions/{sid}"
        try:
            meta = json.loads(s3.get_object(Bucket=bucket, Key=f"{spref}/meta.json")["Body"].read().decode("utf-8"))
        except Exception:
            meta = {"session_id": sid}
        meta["status"] = "failed"
        meta["error"] = msg
        meta["updated_at"] = _utc_now()
        s3.put_object(Bucket=bucket, Key=f"{spref}/meta.json", Body=json.dumps(meta).encode("utf-8"))
    except Exception:
        pass


def main() -> int:
    sid = (os.environ.get("SESSION_ID") or "").strip()
    if not sid:
        print("[CC Bootstrap] Empty SESSION_ID — skipping.")
        return 0
    try:
        _run_cmd([
            sys.executable, "-m", "pip", "install", "-q",
            "cloakbrowser[geoip]==0.6.5",
            "playwright==1.62.0",
            "playwright-stealth==2.0.3",
            "curl-cffi==0.16.3",
            "boto3>=1.34",
            "requests>=2.31",
            "beautifulsoup4>=4.12",
            "lxml",
            "ddddocr>=1.5",
            "pynacl>=1.5",
        ])
        _run_cmd([sys.executable, "-c", "import cloakbrowser; cloakbrowser.ensure_binary()"])
        bundle_path = Path("cc_code_bundle.enc")
        if not bundle_path.is_file():
            bundle_path = Path("code_bundle.enc")
        secret = os.environ["CC_BUNDLE_SECRET"].strip()
        zip_bytes = _decrypt_bytes(bundle_path.read_bytes(), secret)
        work_dir = Path("/tmp/cc_crawler_bundle")
        work_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            zf.extractall(work_dir)
        worker_script = work_dir / "script" / "circleci" / "cc_worker.py"
        return _run_cmd([sys.executable, str(worker_script), "--session-id", sid], check=False)
    except Exception as exc:
        tb = traceback.format_exc()
        print(tb, flush=True)
        _report_bootstrap_failure(f"Bootstrap error: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
