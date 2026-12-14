import tempfile
import unittest
from pathlib import Path
from billing_security_auditor import audit_tree, finding_ids

class BillingSecurityAuditorTests(unittest.TestCase):
    def test_detects_client_side_entitlement_and_embedded_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/"smali").mkdir()
            (root/"smali"/"Billing.smali").write_text(
                'const-string v0, "signature"\n'
                'const-string v1, "MEUCIQFakeSignature"\n'
                'const/4 v0, 0x1\n'
                'invoke-virtual {p0}, Lcom/example/Premium;->isPurchased()Z\n'
                'return v0\n', encoding="utf-8")
            ids=finding_ids(audit_tree(root))
            self.assertIn("embedded_purchase_signature",ids)
            self.assertIn("client_entitlement_gate",ids)
    def test_reports_missing_server_verification_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/"AndroidManifest.xml").write_text("<manifest/>",encoding="utf-8")
            self.assertIn("server_verification_not_observed",finding_ids(audit_tree(root)))
    def test_does_not_modify_scanned_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); target=root/"Example.smali"; original='const-string v0, "billing"\n'
            target.write_text(original,encoding="utf-8"); audit_tree(root)
            self.assertEqual(target.read_text(encoding="utf-8"),original)
if __name__=="__main__": unittest.main()
