#!/usr/bin/env python3
"""Read-only static security audit for Android purchase/billing implementations."""
from __future__ import annotations
import argparse, json, re
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 2 * 1024 * 1024
TEXT_SUFFIXES = {".smali", ".xml", ".java", ".kt", ".json", ".txt"}
PATTERNS = {
    "embedded_purchase_signature": re.compile(r'(?i)(?:signature|purchaseSignature)[\s\S]{0,120}(?:ME[A-Z0-9+/=]{16,}|[A-F0-9]{48,})'),
    "client_entitlement_gate": re.compile(r'(?i)(?:isPurchased|hasPremium|isPremium|purchaseState|entitlement)[\s\S]{0,180}(?:return|const/4|if-|equals)'),
    "client_acknowledgement_flag": re.compile(r'(?i)(?:acknowledged|isAcknowledged)[\s\S]{0,100}(?:true|Boolean;->valueOf|const/4)'),
}
def _read_text(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_FILE_BYTES: return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError: return ""

def audit_tree(root: Path) -> dict[str, Any]:
    root = Path(root).expanduser().resolve()
    if not root.is_dir(): raise ValueError(f"Input is not a directory: {root}")
    findings, files_scanned, observed_server_verification = [], 0, False
    for path in sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in TEXT_SUFFIXES):
        content = _read_text(path)
        if not content: continue
        files_scanned += 1
        rel = path.relative_to(root).as_posix()
        if re.search(r'(?i)(purchases\.products|purchases\.subscriptions|purchases\.subscriptionsv2|purchases\.productsv2|verifyPurchaseToken)', content):
            observed_server_verification = True
        for finding_id, pattern in PATTERNS.items():
            match = pattern.search(content)
            if match:
                findings.append({
                    "id": finding_id,
                    "severity": "high" if finding_id == "embedded_purchase_signature" else "medium",
                    "file": rel, "line": content.count("\n", 0, match.start()) + 1,
                    "evidence": match.group(0)[:180],
                    "recommendation": {
                        "embedded_purchase_signature": "Remove embedded purchase-signature material; validate signed purchase data server-side.",
                        "client_entitlement_gate": "Treat client entitlement state as untrusted; enforce authorization on a trusted backend.",
                        "client_acknowledgement_flag": "Do not treat a client-side acknowledgement field as proof of a valid transaction.",
                    }[finding_id],
                })
    if not observed_server_verification:
        findings.append({"id":"server_verification_not_observed","severity":"high","file":None,"line":None,
            "evidence":"No recognizable server-side purchase verification reference was found in scanned client files.",
            "recommendation":"This scan cannot inspect your backend. Confirm that it validates purchase tokens with Google Play Developer API before granting entitlements."})
    return {"tool":"Android Billing Security Auditor","schema_version":1,"mode":"read-only-static-analysis",
        "input":str(root),"files_scanned":files_scanned,"findings":findings,
        "limitations":["Static indicators are leads, not proof of exploitability.","Backend source and runtime behavior are not assessed unless separately provided.","Absence of a finding does not establish that billing is secure."]}

def finding_ids(report: dict[str, Any]) -> set[str]:
    return {item["id"] for item in report["findings"]}

def main(argv: list[str] | None = None) -> int:
    parser=argparse.ArgumentParser(description="Read-only Android billing security audit")
    parser.add_argument("decoded_apk_dir",type=Path,help="Directory produced by apktool d")
    parser.add_argument("-o","--output",type=Path,help="Write JSON report to this path (default: stdout)")
    args=parser.parse_args(argv)
    try: report=audit_tree(args.decoded_apk_dir)
    except ValueError as exc: parser.error(str(exc))
    rendered=json.dumps(report,indent=2,ensure_ascii=False)+"\n"
    if args.output: args.output.write_text(rendered,encoding="utf-8")
    else: print(rendered,end="")
    return 0
if __name__ == "__main__": raise SystemExit(main())
