"""CLI for Synthetic PII Vault Tokenizer."""
import argparse
import json
from typing import List, Optional
from .core import PIIVaultTokenizer, TokenizeMode


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Tokenize PII into format-preserving surrogates and restore responses")
    parser.add_argument("--text", default="User jane.doe@acme.io (SSN 123-45-6789) logged in from 10.0.12.44.")
    parser.add_argument("--tenant", default="tenant-alpha", help="Tenant isolation scope")
    parser.add_argument("--mode", choices=["surrogate", "tag"], default="surrogate")
    parser.add_argument("--secret", default="demo-vault-secret", help="Master HMAC secret")
    args = parser.parse_args(argv)

    vault = PIIVaultTokenizer(master_secret=args.secret, mode=TokenizeMode(args.mode))
    tok = vault.tokenize(args.text, tenant_id=args.tenant)
    restored = vault.detokenize(tok.tokenized_text, tenant_id=args.tenant)

    print(json.dumps({
        "tenantId": tok.tenant_id,
        "tokenizedText": tok.tokenized_text,
        "restoredText": restored.restored_text,
        "restoredCount": restored.restored_count,
        "countsByType": tok.counts_by_type,
        "entities": [
            {"type": e.entity_type, "surrogate": e.surrogate}
            for e in tok.entities
        ],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
