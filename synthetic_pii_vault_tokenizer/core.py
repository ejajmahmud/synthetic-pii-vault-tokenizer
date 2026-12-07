"""Core checksum-verified PII detection, deterministic surrogate minting, and vault restoration."""
import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple


class TokenizeMode(str, Enum):
    SURROGATE = "surrogate"
    TAG = "tag"


@dataclass(frozen=True)
class PIIEntity:
    entity_type: str
    original: str
    surrogate: str
    start: int
    end: int


@dataclass
class TokenizeResult:
    tenant_id: str
    tokenized_text: str
    entities: List[PIIEntity] = field(default_factory=list)
    counts_by_type: Dict[str, int] = field(default_factory=dict)


@dataclass
class DetokenizeResult:
    tenant_id: str
    restored_text: str
    restored_count: int


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,26}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def is_valid_luhn(number: str) -> bool:
    """Verify a credit/debit card digit string with the Luhn mod-10 checksum."""
    digits = [int(c) for c in number if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def is_valid_iban(iban: str) -> bool:
    """Verify an IBAN string using ISO 13616 MOD-97-10 checksum."""
    cleaned = re.sub(r"\s+", "", iban).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    rem = 0
    for ch in numeric:
        rem = (rem * 10 + int(ch)) % 97
    return rem == 1


def _luhn_check_digit(prefix_digits: str) -> str:
    digits = [int(c) for c in prefix_digits]
    # Compute check digit for appending at position 0 (from right)
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - (total % 10)) % 10)


class PIIVaultTokenizer:
    """Deterministic tenant-scoped reversible PII tokenizer with format-preserving surrogates."""

    def __init__(
        self,
        master_secret: Optional[str] = None,
        mode: TokenizeMode = TokenizeMode.SURROGATE,
    ) -> None:
        secret = master_secret if master_secret is not None else secrets.token_hex(32)
        self._key = secret.encode("utf-8")
        self.mode = mode
        # tenant_id -> {forward: {orig: surrogate}, reverse: {surrogate: orig}}
        self._vault: Dict[str, Dict[str, Dict[str, str]]] = {}

    def _hmac_hex(self, tenant_id: str, entity_type: str, value: str) -> str:
        msg = f"{tenant_id}|{entity_type}|{value}".encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def _mint_surrogate(self, tenant_id: str, entity_type: str, value: str) -> str:
        digest = self._hmac_hex(tenant_id, entity_type, value)
        if self.mode == TokenizeMode.TAG:
            return f"<PII:{entity_type}:{digest[:12]}>"

        n1 = int(digest[0:8], 16)
        n2 = int(digest[8:16], 16)
        if entity_type == "EMAIL":
            return f"user_{digest[:10]}@vault.example.invalid"
        if entity_type == "SSN":
            # Synthetic 900-xx-xxxx reserved non-issued block
            return f"9{(n1 % 90) + 10:02d}-{(n1 // 100) % 90 + 10:02d}-{n2 % 9000 + 1000:04d}"
        if entity_type == "PHONE":
            return f"+1-555-{(n1 % 900) + 100:03d}-{n2 % 9000 + 1000:04d}"
        if entity_type == "IPV4":
            # RFC 5737 TEST-NET-2 (198.51.100.0/24) or TEST-NET-3 (203.0.113.0/24)
            host = (n1 % 250) + 2
            return f"198.51.100.{host}"
        if entity_type == "CARD":
            body = "400000" + f"{n1 % 1000000000:09d}"
            full = body + _luhn_check_digit(body)
            return f"{full[0:4]}-{full[4:8]}-{full[8:12]}-{full[12:16]}"
        if entity_type == "IBAN":
            country = value[:2].upper()
            bban = f"{n1 % 100000000:08d}{n2 % 100000000:08d}"
            rearranged = bban + country + "00"
            numeric = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
            rem = 0
            for ch in numeric:
                rem = (rem * 10 + int(ch)) % 97
            check = f"{98 - rem:02d}"
            return f"{country}{check}{bban}"
        return f"<PII:{entity_type}:{digest[:12]}>"

    def _get_or_create_surrogate(self, tenant_id: str, entity_type: str, original: str) -> str:
        t_vault = self._vault.setdefault(tenant_id, {"forward": {}, "reverse": {}})
        if original in t_vault["forward"]:
            return t_vault["forward"][original]
        surrogate = self._mint_surrogate(tenant_id, entity_type, original)
        # Guard against extremely unlikely hash collision across distinct values
        if surrogate in t_vault["reverse"] and t_vault["reverse"][surrogate] != original:
            surrogate = f"{surrogate}_{len(t_vault['reverse'])}"
        t_vault["forward"][original] = surrogate
        t_vault["reverse"][surrogate] = original
        return surrogate

    def _find_matches(self, text: str) -> List[Tuple[int, int, str, str]]:
        raw_hits: List[Tuple[int, int, str, str]] = []
        for m in _EMAIL_RE.finditer(text):
            raw_hits.append((m.start(), m.end(), "EMAIL", m.group(0)))
        for m in _IBAN_RE.finditer(text):
            if is_valid_iban(m.group(0)):
                raw_hits.append((m.start(), m.end(), "IBAN", m.group(0)))
        for m in _SSN_RE.finditer(text):
            raw_hits.append((m.start(), m.end(), "SSN", m.group(0)))
        for m in _CARD_RE.finditer(text):
            if is_valid_luhn(m.group(0)):
                raw_hits.append((m.start(), m.end(), "CARD", m.group(0)))
        for m in _PHONE_RE.finditer(text):
            raw_hits.append((m.start(), m.end(), "PHONE", m.group(0)))
        for m in _IPV4_RE.finditer(text):
            raw_hits.append((m.start(), m.end(), "IPV4", m.group(0)))

        # Sort by start offset, preferring longer spans on overlap
        raw_hits.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        filtered: List[Tuple[int, int, str, str]] = []
        last_end = -1
        for start, end, etype, val in raw_hits:
            if start >= last_end:
                filtered.append((start, end, etype, val))
                last_end = end
        return filtered

    def tokenize(self, text: str, tenant_id: str = "default") -> TokenizeResult:
        """Detect PII in text and replace with deterministic tenant-scoped surrogates."""
        matches = self._find_matches(text)
        out_parts: List[str] = []
        entities: List[PIIEntity] = []
        counts: Dict[str, int] = {}
        cursor = 0

        for start, end, etype, val in matches:
            out_parts.append(text[cursor:start])
            surrogate = self._get_or_create_surrogate(tenant_id, etype, val)
            out_parts.append(surrogate)
            entities.append(PIIEntity(entity_type=etype, original=val, surrogate=surrogate, start=start, end=end))
            counts[etype] = counts.get(etype, 0) + 1
            cursor = end

        out_parts.append(text[cursor:])
        return TokenizeResult(
            tenant_id=tenant_id,
            tokenized_text="".join(out_parts),
            entities=entities,
            counts_by_type=counts,
        )

    def detokenize(self, text: str, tenant_id: str = "default") -> DetokenizeResult:
        """Restore surrogates in text back to original PII for the specified tenant."""
        t_vault = self._vault.get(tenant_id)
        if not t_vault or not t_vault["reverse"]:
            return DetokenizeResult(tenant_id=tenant_id, restored_text=text, restored_count=0)

        reverse_map = t_vault["reverse"]
        # Replace longest surrogates first to avoid prefix collisions
        ordered = sorted(reverse_map.keys(), key=len, reverse=True)
        pattern = re.compile("|".join(re.escape(k) for k in ordered))
        restored_count = 0

        def _repl(match: re.Match) -> str:
            nonlocal restored_count
            restored_count += 1
            return reverse_map[match.group(0)]

        restored = pattern.sub(_repl, text)
        return DetokenizeResult(tenant_id=tenant_id, restored_text=restored, restored_count=restored_count)

    def export_vault(self, tenant_id: Optional[str] = None) -> str:
        """Serialize vault state to JSON (scoped to one tenant or all tenants)."""
        if tenant_id is not None:
            data = {tenant_id: self._vault.get(tenant_id, {"forward": {}, "reverse": {}})}
        else:
            data = self._vault
        return json.dumps(data, indent=2, sort_keys=True)
