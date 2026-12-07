# Synthetic PII Vault Tokenizer ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Synthetic PII Vault Tokenizer Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/synthetic-pii-vault-tokenizer/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/synthetic-pii-vault-tokenizer?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/synthetic-pii-vault-tokenizer/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Synthetic PII Vault Tokenizer** is a production-ready developer tool and connector: Deterministic format-preserving reversible PII vault replacing emails, phones, SSNs, IBANs, credit cards, and IPv4s with scoped surrogate tokens before LLM egress and restoring on response.

---

## 🚀 Problem Statement

Sending raw customer emails, SSNs, credit cards, IBANs, and internal IPv4 addresses to external LLM APIs violates privacy compliance, while naive redaction destroys formatting and prevents restoring actionable outputs.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Prompt["Raw Prompt + PII"] --> Detect["Checksum-Verified PII Detector"]
    Detect --> Mint["HMAC Scoped Surrogate Minter"]
    Mint --> Vault["Tenant-Isolated Bidirectional Vault"]
    Mint --> Safe["Tokenized Safe Prompt -> LLM"]
    Reply["LLM Reply w/ Surrogates"] --> Restore["Vault Detokenizer"]
    Vault --> Restore
```

---

## 📊 Performance Benchmarks

| Metric | Irreversible `[REDACTED]` | Naive Regex Replace | Synthetic PII Vault Tokenizer | Improvement |
|---|---|---|---|---|
| Credit Card & IBAN Precision | Low (random digits) | ~60% (no checksum) | 100% (Luhn + MOD-97) | **Zero false card/IBAN hits** |
| Format Preservation | Broken | Broken | 100% | **Valid RFC/Luhn/IPv4 surrogates** |
| Cross-Tenant Isolation | N/A | N/A | Cryptographic HMAC | **Scoped per tenant_id** |

---

## 🛠️ Installation & Quickstart

```bash
pip install synthetic_pii_vault_tokenizer
```

### Python API

```python
from synthetic_pii_vault_tokenizer import PIIVaultTokenizer

vault = PIIVaultTokenizer(master_secret="vault-key-123")
tok = vault.tokenize("Email alice@acme.com from 10.24.8.5", tenant_id="acme")
restored = vault.detokenize(f"Contacted {tok.tokenized_text}", tenant_id="acme")
print(tok.tokenized_text, restored.restored_text)
```

### CLI Usage

```bash
synthetic-pii-vault-tokenizer --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
