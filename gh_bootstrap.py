# -*- coding: utf-8 -*-
"""Generic GitHub Actions bootstrap: installs CloakBrowser, decrypts MinIO code bundle, and runs session worker."""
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
    print(f"[GH Bootstrap] Running: {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd)
    if check and proc.returncode != 0:
        raise RuntimeError(f"Command failed (exit {proc.returncode}): {' '.join(cmd)}")
    return proc.returncode


def _get_s3():
    import boto3

    client = boto3.client(
        "s3",
        endpoint_url=os.environ["MINIO_ENDPOINT"].strip(),
        aws_access_key_id=os.environ["MINIO_ACCESS_KEY"].strip(),
        aws_secret_access_key=os.environ["MINIO_SECRET_KEY"].strip(),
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
        gh_prefix = (os.environ.get("MINIO_GH_PREFIX") or "_github_crawler").strip().strip("/")
        sid = os.environ["SESSION_ID"].strip()
        spref = f"{gh_prefix}/sessions/{sid}"
        try:
            old_log = s3.get_object(Bucket=bucket, Key=f"{spref}/crawl.log")["Body"].read().decode("utf-8", "replace")
        except Exception:
            old_log = ""
        new_log = f"{old_log}[{_utc_now()}] FATAL BOOTSTRAP ERROR: {msg}\n"
        s3.put_object(Bucket=bucket, Key=f"{spref}/crawl.log", Body=new_log.encode("utf-8"), ContentType="text/plain")

        try:
            st = json.loads(s3.get_object(Bucket=bucket, Key=f"{spref}/state.json")["Body"].read().decode("utf-8"))
        except Exception:
            st = {"session_id": sid}
        st["status"] = "failed"
        st["error_reason"] = msg[:400]
        st["updated_at"] = _utc_now()
        st["finished_at"] = _utc_now()
        s3.put_object(
            Bucket=bucket,
            Key=f"{spref}/state.json",
            Body=json.dumps(st, ensure_ascii=False, indent=2).encode("utf-8"),
            ContentType="application/json",
        )
    except Exception as exc:
        print(f"[GH Bootstrap] Could not report failure to MinIO: {exc}", flush=True)


def _decrypt_bundle(blob: bytes, secret: str) -> bytes:
    if len(blob) < 68 or blob[:4] != b"GHB1":
        raise ValueError("Invalid encrypted bundle header")
    header_and_body, tag = blob[:-32], blob[-32:]
    salt, nonce, ciphertext = header_and_body[4:20], header_and_body[20:36], header_and_body[36:]
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, 50_000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    if not hmac.compare_digest(tag, hmac.new(mac_key, header_and_body, hashlib.sha256).digest()):
        raise ValueError("Encrypted bundle authentication failed")
    out = bytearray(len(ciphertext))
    offset = 0
    counter = 0
    while offset < len(ciphertext):
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        chunk = ciphertext[offset : offset + 32]
        n = len(chunk)
        out[offset : offset + n] = (
            int.from_bytes(chunk, "big") ^ int.from_bytes(block[:n], "big")
        ).to_bytes(n, "big")
        offset += n
        counter += 1
    return bytes(out)


def main() -> int:
    try:
        _run_cmd([
            sys.executable, "-m", "pip", "install", "--quiet",
            "cloakbrowser[geoip]==0.6.5",
            "playwright==1.62.0",
            "playwright-stealth==2.0.3",
            "curl-cffi==0.16.3",
            "boto3>=1.34",
            "requests>=2.31",
            "beautifulsoup4>=4.12",
            "ddddocr>=1.5",
            "pynacl>=1.5",
        ])
        rc = _run_cmd([sys.executable, "-m", "playwright", "install", "--with-deps", "chromium"], check=False)
        if rc != 0:
            _run_cmd([sys.executable, "-m", "playwright", "install", "chromium"], check=False)
        _run_cmd([sys.executable, "-c", "import cloakbrowser; cloakbrowser.ensure_binary()"])

        s3 = _get_s3()
        bucket = os.environ["MINIO_BUCKET"].strip()
        gh_prefix = (os.environ.get("MINIO_GH_PREFIX") or "_github_crawler").strip().strip("/")
        local_bundle = Path("code_bundle.enc")
        if local_bundle.is_file():
            print(f"[GH Bootstrap] Loading encrypted code bundle from repo ({local_bundle})...", flush=True)
            enc_blob = local_bundle.read_bytes()
        else:
            bundle_key = f"{gh_prefix}/system/code_bundle.enc"
            print(f"[GH Bootstrap] Downloading encrypted code bundle ({bundle_key})...", flush=True)
            enc_blob = s3.get_object(Bucket=bucket, Key=bundle_key)["Body"].read()
        zip_bytes = _decrypt_bundle(enc_blob, os.environ["GH_BUNDLE_SECRET"].strip())

        app_dir = Path("/tmp/gh_crawler_app")
        app_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            zf.extractall(app_dir)

        for p in (str(app_dir / "script" / "github"), str(app_dir / "script"), str(app_dir)):
            if p not in sys.path:
                sys.path.insert(0, p)

        import crawler as crawler_mod
        import gh_core
        import gh_worker

        gh_core.patch_crawler_for_docker(crawler_mod)
        summary = gh_worker.run_github_session(
            s3_client=s3,
            endpoint=os.environ["MINIO_ENDPOINT"].strip(),
            bucket=bucket,
            gh_prefix=gh_prefix,
            session_id=os.environ["SESSION_ID"].strip(),
            crawler_mod=crawler_mod,
            gh_run_id=(os.environ.get("GH_RUN_ID") or "").strip(),
            gh_run_url=(os.environ.get("GH_RUN_URL") or "").strip(),
            gh_repo=(os.environ.get("GH_REPO") or "").strip(),
            gh_branch=(os.environ.get("GH_BRANCH") or "main").strip(),
            gh_dispatch_token=(os.environ.get("GH_PAT_DISPATCH") or "").strip(),
        )
        print(f"[GH Bootstrap] Finished: {summary}", flush=True)
        return 0
    except Exception as exc:
        print(traceback.format_exc(), flush=True)
        _report_bootstrap_failure(f"{type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
