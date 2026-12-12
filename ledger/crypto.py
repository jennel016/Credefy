"""
Increment 1: hashing and signing.

This module holds the core of the proposed algorithm and does not depend on Django,
so it can be tested on its own:

    h  = SHA-256(Normalize(credential type | reference number | full name | date issued | institution))
    σ  = Ed25519.Sign(private key of the issuer, h)
    block_hash = SHA-256(index | ref_no | h | σ | issuer | timestamp | previous_hash)
"""
import hashlib
import re
import unicodedata
from datetime import date, datetime
from pathlib import Path

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

CREDENTIAL_TYPE = 'CGMC'
SEPARATOR = '|'
GENESIS_PREVIOUS_HASH = '0' * 64
GENESIS_TIMESTAMP = '2026-01-01T00:00:00+00:00'


# ---------------------------------------------------------------- normalization

def normalize_text(value):
    """Trim, collapse repeated spaces, convert to uppercase, then to Unicode NFC."""
    value = re.sub(r'\s+', ' ', str(value).strip())
    return unicodedata.normalize('NFC', value.upper())


def normalize_date(value):
    """Return the date as YYYY-MM-DD."""
    if isinstance(value, datetime):
        value = value.date()
    if isinstance(value, date):
        return value.isoformat()
    value = str(value).strip()
    for fmt in ('%Y-%m-%d', '%m/%d/%Y', '%d/%m/%Y'):
        try:
            return datetime.strptime(value, fmt).date().isoformat()
        except ValueError:
            pass
    raise ValueError(f'Unrecognized date: {value!r}')


def hash_input(ref_no, full_name, date_issued, institution):
    """The five fields joined in the fixed order used at issuance and at verification."""
    return SEPARATOR.join([
        CREDENTIAL_TYPE,
        normalize_text(ref_no),
        normalize_text(full_name),
        normalize_date(date_issued),
        normalize_text(institution),
    ])


def credential_hash(ref_no, full_name, date_issued, institution):
    """h = SHA-256 of the normalized credential details, as 64 hex characters."""
    return hashlib.sha256(hash_input(ref_no, full_name, date_issued, institution).encode('utf-8')).hexdigest()


# ---------------------------------------------------------------- signatures

def sign_hash(signing_key, cert_hash):
    """σ = Ed25519 signature over the 32-byte digest, as 128 hex characters."""
    return signing_key.sign(bytes.fromhex(cert_hash)).signature.hex()


def verify_signature(public_key_hex, cert_hash, signature_hex):
    """True if the signature on the hash was made with the private key matching public_key_hex."""
    try:
        VerifyKey(bytes.fromhex(public_key_hex)).verify(bytes.fromhex(cert_hash), bytes.fromhex(signature_hex))
        return True
    except (BadSignatureError, ValueError, TypeError):
        return False


# ---------------------------------------------------------------- block hash

def block_hash(index, ref_no, cert_hash, signature, issuer, timestamp, previous_hash):
    """Hash that locks a block's contents and links it to the block before it."""
    data = SEPARATOR.join([str(index), ref_no, cert_hash, signature, issuer, timestamp, previous_hash])
    return hashlib.sha256(data.encode('utf-8')).hexdigest()


def genesis_block():
    """Index 0, previous hash of 64 zeros and a fixed timestamp, so every ledger starts identically."""
    fields = dict(index=0, ref_no='GENESIS', cert_hash=GENESIS_PREVIOUS_HASH, signature='',
                  issuer='GENESIS', timestamp=GENESIS_TIMESTAMP, previous_hash=GENESIS_PREVIOUS_HASH)
    fields['block_hash'] = block_hash(**fields)
    return fields


# ---------------------------------------------------------------- key files

def key_path(keys_dir, node_id):
    return Path(keys_dir) / f'node_{node_id.lower()}_private.key'


def load_or_create_signing_key(keys_dir, node_id):
    """Each issuing node keeps its Ed25519 private key in a file outside the database."""
    path = key_path(keys_dir, node_id)
    if path.exists():
        return SigningKey(bytes.fromhex(path.read_text().strip()))
    path.parent.mkdir(parents=True, exist_ok=True)
    key = SigningKey.generate()
    path.write_text(key.encode().hex())
    return key


def load_signing_key(keys_dir, node_id):
    path = key_path(keys_dir, node_id)
    if not path.exists():
        return None
    return SigningKey(bytes.fromhex(path.read_text().strip()))


def public_key_hex(signing_key):
    return signing_key.verify_key.encode().hex()
