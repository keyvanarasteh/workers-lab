#!/usr/bin/env python3
"""
oslab-bridge (WPT-07 / MYO062) local os-lab VM telemetry sender.

Sends HMAC-SHA256 signed passive MobSF static-analysis summaries or VM job lifecycle
events (started / finished / failed) to the Cloudflare Worker `/m/oslab-bridge/ingest`
endpoint. Uses Python standard library only (no third-party packages required).

Environment variables:
  OSLAB_BRIDGE_URL       Worker base URL (e.g. https://workers-lab-oslab-bridge.<user>.workers.dev)
  TELEMETRY_HMAC_SECRET  Shared HMAC-SHA256 secret (never commit real secrets)

Example:
  python send_telemetry.py --vm-id oslab-android-01 --platform android \
    --event-type mobsf_static --status finished --app-name lab-demo.apk \
    --security-score 42 --high 3 --medium 5 --low 2
"""

import argparse
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request


def sign_request(secret: str, timestamp: str, nonce: str, raw_body: str) -> str:
    msg = f"{timestamp}.{nonce}.{raw_body}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_payload(args: argparse.Namespace) -> dict:
    run_id = args.run_id or f"run-{args.vm_id}-{int(time.time())}"
    payload = {
        "run_id": run_id,
        "vm_id": args.vm_id,
        "platform": args.platform,
        "event_type": args.event_type,
        "status": args.status,
        "high_count": args.high,
        "medium_count": args.medium,
        "low_count": args.low,
    }
    if args.app_name:
        payload["app_name"] = args.app_name
    if args.artifact_sha256:
        payload["artifact_sha256"] = args.artifact_sha256
    if args.security_score is not None:
        payload["security_score"] = args.security_score
    if args.summary:
        payload["summary"] = args.summary
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Send HMAC-signed passive telemetry to oslab-bridge.")
    parser.add_argument("--url", default=os.environ.get("OSLAB_BRIDGE_URL", ""), help="Worker base URL")
    parser.add_argument("--secret", default=os.environ.get("TELEMETRY_HMAC_SECRET", ""), help="HMAC secret")
    parser.add_argument("--run-id", default="", help="Optional unique run ID")
    parser.add_argument("--vm-id", required=True, help="Authorized VM ID in ALLOWED_SCOPE (e.g. oslab-android-01)")
    parser.add_argument("--platform", choices=["linux", "windows", "android"], default="android")
    parser.add_argument("--event-type", choices=["vm_job", "mobsf_static"], default="mobsf_static")
    parser.add_argument("--status", choices=["started", "finished", "failed"], default="finished")
    parser.add_argument("--app-name", default="sample-lab.apk", help="Sanitized app/package name")
    parser.add_argument("--artifact-sha256", default=hashlib.sha256(b"oslab-sample").hexdigest(), help="64-hex SHA-256")
    parser.add_argument("--security-score", type=int, default=45, help="MobSF security score (0-100)")
    parser.add_argument("--high", type=int, default=2, help="High-severity finding count")
    parser.add_argument("--medium", type=int, default=4, help="Medium-severity finding count")
    parser.add_argument("--low", type=int, default=3, help="Low-severity finding count")
    parser.add_argument("--summary", default="Passive MobSF static summary from local os-lab VM.", help="Short summary")
    args = parser.parse_args()

    if not args.url or not args.secret:
        print("Error: --url (or OSLAB_BRIDGE_URL) and --secret (or TELEMETRY_HMAC_SECRET) are required.", file=sys.stderr)
        return 2

    endpoint = args.url.rstrip("/") + "/m/oslab-bridge/ingest"
    payload = build_payload(args)
    raw_body = json.dumps(payload, separators=(",", ":"))
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    signature = sign_request(args.secret, timestamp, nonce, raw_body)

    req = urllib.request.Request(
        endpoint,
        data=raw_body.encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": "oslab-bridge-client/1.0",
            "X-Oslab-Timestamp": timestamp,
            "X-Oslab-Nonce": nonce,
            "X-Oslab-Signature": signature,
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            print(f"HTTP {resp.status}: {resp.read().decode('utf-8')}")
            return 0
    except urllib.error.HTTPError as err:
        print(f"HTTP {err.code}: {err.read().decode('utf-8', errors='replace')}", file=sys.stderr)
        return 1
    except urllib.error.URLError as err:
        print(f"Network error: {err.reason}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
