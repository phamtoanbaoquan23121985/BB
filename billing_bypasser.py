#!/usr/bin/env python3
"""Compatibility entry point; legacy APK patching has been retired."""
from billing_security_auditor import main
if __name__ == "__main__":
    raise SystemExit(main())
