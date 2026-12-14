"""Legacy LLM patch-generation module retired for safety."""
def get_llm_provider(*_args, **_kwargs):
    raise RuntimeError("LLM-driven APK patch generation has been retired. Use billing_security_auditor.py for read-only analysis.")
