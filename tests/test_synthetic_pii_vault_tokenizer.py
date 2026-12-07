import contextlib
import io
import json
import unittest
from synthetic_pii_vault_tokenizer import (
    PIIVaultTokenizer,
    TokenizeMode,
    is_valid_iban,
    is_valid_luhn,
)
from synthetic_pii_vault_tokenizer.cli import main


class TestSyntheticPIIVaultTokenizer(unittest.TestCase):
    def test_luhn_and_iban_checksum_validation(self):
        self.assertTrue(is_valid_luhn("4532015112830366"))
        self.assertFalse(is_valid_luhn("4532015112830367"))
        self.assertTrue(is_valid_iban("DE89370400440532013000"))
        self.assertFalse(is_valid_iban("DE89370400440532013001"))

    def test_format_preserving_tokenize_and_roundtrip_restore(self):
        vault = PIIVaultTokenizer(master_secret="sec-1")
        raw = (
            "Reach alice@example.com or (415) 890-1234. "
            "SSN 123-45-6789, IP 192.168.1.50, IBAN DE89370400440532013000."
        )
        res = vault.tokenize(raw, tenant_id="org-1")
        self.assertEqual(res.counts_by_type, {"EMAIL": 1, "PHONE": 1, "SSN": 1, "IPV4": 1, "IBAN": 1})
        self.assertNotIn("alice@example.com", res.tokenized_text)
        self.assertNotIn("123-45-6789", res.tokenized_text)
        self.assertNotIn("192.168.1.50", res.tokenized_text)

        # Surrogate IBAN remains MOD-97 valid
        iban_ent = [e for e in res.entities if e.entity_type == "IBAN"][0]
        self.assertTrue(is_valid_iban(iban_ent.surrogate))

        det = vault.detokenize(res.tokenized_text, tenant_id="org-1")
        self.assertEqual(det.restored_text, raw)
        self.assertEqual(det.restored_count, 5)

    def test_luhn_valid_credit_card_surrogate(self):
        vault = PIIVaultTokenizer(master_secret="sec-2")
        res = vault.tokenize("Card: 4532-0151-1283-0366, non-card: 1234-5678-9012-3456", tenant_id="t1")
        self.assertEqual(res.counts_by_type.get("CARD"), 1)
        card_surrogate = res.entities[0].surrogate
        self.assertTrue(is_valid_luhn(card_surrogate))
        self.assertIn("1234-5678-9012-3456", res.tokenized_text)

    def test_tenant_isolation_prevents_cross_tenant_detokenize(self):
        vault = PIIVaultTokenizer(master_secret="sec-3")
        r_a = vault.tokenize("bob@acme.com", tenant_id="tenant-a")
        r_b = vault.tokenize("bob@acme.com", tenant_id="tenant-b")
        self.assertNotEqual(r_a.tokenized_text, r_b.tokenized_text)

        cross = vault.detokenize(r_a.tokenized_text, tenant_id="tenant-b")
        self.assertEqual(cross.restored_count, 0)
        self.assertEqual(cross.restored_text, r_a.tokenized_text)

    def test_tag_mode_and_vault_export(self):
        vault = PIIVaultTokenizer(master_secret="sec-4", mode=TokenizeMode.TAG)
        res = vault.tokenize("Ping 10.1.2.3 and jane@corp.io", tenant_id="t9")
        self.assertIn("<PII:IPV4:", res.tokenized_text)
        self.assertIn("<PII:EMAIL:", res.tokenized_text)
        exported = json.loads(vault.export_vault("t9"))
        self.assertIn("t9", exported)
        self.assertEqual(len(exported["t9"]["forward"]), 2)

    def test_cli_roundtrip_output(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["--text", "Contact ops@site.org at 10.20.30.40"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["restoredText"], "Contact ops@site.org at 10.20.30.40")
        self.assertEqual(data["countsByType"], {"EMAIL": 1, "IPV4": 1})
