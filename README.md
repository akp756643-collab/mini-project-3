# mini-project-3
Vulnerability Assessment, API Testing &amp; Forensics

Python
import hashlib
import json
import time
from typing import Any, Dict, Optional
import requests


class AuthorizedLabClient:
    """Client for controlled verification against authorized lab endpoints only."""

    def __init__(self, base_url: str, timeout: int = 10):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()

    def send_request(
        self,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}/{path.lstrip('/')}"
        req_headers = {"Accept": "application/json"}
        if headers:
            req_headers.update(headers)

        start = time.monotonic()
        resp = self.session.request(
            method=method.upper(),
            url=url,
            headers=req_headers,
            params=params,
            json=json_body,
            timeout=self.timeout,
        )
        elapsed_ms = round((time.monotonic() - start) * 1000, 2)

        body_digest = hashlib.sha256(resp.content).hexdigest()[:16]
        return {
            "method": method.upper(),
            "url": url,
            "status_code": resp.status_code,
            "elapsed_ms": elapsed_ms,
            "content_length": len(resp.content),
            "body_sha256_prefix": body_digest,
            "headers": dict(resp.headers),
            "text_preview": resp.text[:300],
        }


def compare_object_authorization(
    client: AuthorizedLabClient,
    object_path: str,
    user_a_token: str,
    user_b_token: str,
) -> Dict[str, Any]:
    """Compare User B (owner) vs User A (other lab account) access to an object."""
    owner_resp = client.send_request(
        "GET", object_path, headers={"Authorization": f"Bearer {user_b_token}"}
    )
    cross_user_resp = client.send_request(
        "GET", object_path, headers={"Authorization": f"Bearer {user_a_token}"}
    )
    unauth_resp = client.send_request("GET", object_path)

    # Flag potential BOLA/IDOR if User A receives 200 with matching content length
    potential_bola = (
        cross_user_resp["status_code"] == 200
        and owner_resp["status_code"] == 200
    )

    return {
        "endpoint": object_path,
        "user_b_owner": owner_resp,
        "user_a_cross_access": cross_user_resp,
        "unauthenticated": unauth_resp,
        "potential_bola_indicator": potential_bola,
    }


def check_input_and_rate_controls(
    client: AuthorizedLabClient,
    create_path: str,
    token: str,
    valid_payload: Dict[str, Any],
    unexpected_field_payload: Dict[str, Any],
    burst_count: int = 5,
) -> Dict[str, Any]:
    """Test unexpected fields and a small burst for rate-limit headers/status."""
    auth_headers = {"Authorization": f"Bearer {token}"}

    unexpected_result = client.send_request(
        "POST", create_path, headers=auth_headers, json_body=unexpected_field_payload
    )

    burst_results = []
    for _ in range(burst_count):
        r = client.send_request(
            "POST", create_path, headers=auth_headers, json_body=valid_payload
        )
        burst_results.append(
            {
                "status": r["status_code"],
                "retry_after": r["headers"].get("Retry-After"),
                "rate_remaining": r["headers"].get("X-RateLimit-Remaining"),
            }
        )

    return {
        "unexpected_field_test": unexpected_result,
        "burst_summary": burst_results,
    }


if __name__ == "__main__":
    # Example placeholder usage for an authorized local/lab API instance
    lab_client = AuthorizedLabClient(base_url="http://127.0.0.1:8000")
    auth_report = compare_object_authorization(
        client=lab_client,
        object_path="/api/v1/records/1",
        user_a_token="<conceptual_placeholder>",
        user_b_token="<conceptual_placeholder>",
    )
    print(json.dumps(auth_report, indent=2))

    Forensic Artifact Hashing & Timeline Builder
    Python

    import csv
import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def fmt_utc(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


def build_evidence_timeline(evidence_dir: str, output_csv: str) -> List[Dict[str, str]]:
    root = Path(evidence_dir)
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Evidence directory not found: {evidence_dir}")

    records: List[Dict[str, str]] = []

    for current_root, _, files in os.walk(root):
        for fname in files:
            fpath = Path(current_root) / fname
            try:
                stat = fpath.stat()
                digest = compute_sha256(fpath)
                records.append(
                    {
                        "timestamp_utc": fmt_utc(stat.st_mtime),
                        "event_type": "file_modified_observed",
                        "relative_path": str(fpath.relative_to(root)),
                        "size_bytes": str(stat.st_size),
                        "sha256": digest,
                        "evidence_classification": "Observed Evidence",
                    }
                )
            except OSError as exc:
                records.append(
                    {
                        "timestamp_utc": "",
                        "event_type": "read_error",
                        "relative_path": str(fpath),
                        "size_bytes": "",
                        "sha256": "",
                        "evidence_classification": f"Collection Error: {exc}",
                    }
                )

    records.sort(key=lambda r: r["timestamp_utc"])

    fieldnames = [
        "timestamp_utc",
        "event_type",
        "relative_path",
        "size_bytes",
        "sha256",
        "evidence_classification",
    ]
    with open(output_csv, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)

    return records


if __name__ == "__main__":
    # Run against an instructor-provided extracted evidence directory
    sample_dir = "./lab_evidence_artifacts"
    if os.path.isdir(sample_dir):
        rows = build_evidence_timeline(sample_dir, "forensic_timeline.csv")
        print(f"Exported {len(rows)} artifact entries to forensic_timeline.csv")
    else:
        print("Place authorized forensic artifacts in ./lab_evidence_artifacts to run.")






    
