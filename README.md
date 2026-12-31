# Android Billing Security Auditor

A read-only static-analysis tool for reviewing Android APKs that integrate Google Play Billing. The former `BillingBypasser` patching workflow has been retired: this project no longer modifies APKs, forges purchase data, generates patches, rebuilds packages, or signs modified APKs.

## Checks
- Client-side entitlement and purchase-state decision indicators.
- Embedded purchase-signature-like material.
- Client-side acknowledgement flags.
- Whether recognizable purchase-verification references appear in scanned client files.

Findings are leads, not proof of a vulnerability. A client APK scan cannot establish whether a backend securely verifies purchase tokens.

## Requirements
- Python 3.10+
- No third-party Python dependencies
- Optional: `apktool` to decode an APK before scanning

## Usage
```bash
apktool d app.apk -o decoded-app
python billing_security_auditor.py decoded-app --output billing-audit.json
```

Compatibility command:
```bash
python billing_bypasser.py decoded-app
```
It now launches the read-only auditor; it does not patch or sign the APK.

## Recommended backend controls
1. Send the purchase token to your trusted backend over an authenticated channel.
2. Verify the token with the Google Play Developer API using server-held credentials.
3. Check package name, product ID, purchase state, and relevant account/order bindings.
4. Grant entitlements only after successful server verification.
5. Make processing idempotent and handle acknowledgement/consumption server-side where appropriate.
6. Reconcile refunds, revocations, pending purchases, and subscription lifecycle events.

## Tests
```bash
python -m unittest discover -s tests -v
```

## Scope and limitations
The scanner reads text files only (`.smali`, `.xml`, `.java`, `.kt`, `.json`, `.txt`) and skips files larger than 2 MiB. It does not decompile APKs itself, contact Google Play, inspect backend code, or prove exploitability. A missing indicator is not evidence that an implementation is secure.

Use only on applications and systems you own or are authorized to assess.
