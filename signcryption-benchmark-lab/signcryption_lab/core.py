"""Educational KEM-DEM + signature-binding composition.

This is NOT the SM2-SM9 heterogeneous signcryption construction from the user's thesis.
"""
from __future__ import annotations

from dataclasses import dataclass
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO = b"signcryption-benchmark-lab/v1"


@dataclass(frozen=True)
class Envelope:
    ephemeral_public: bytes
    recipient_public: bytes
    salt: bytes
    nonce: bytes
    ciphertext: bytes
    signature: bytes


def generate_sender_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def generate_recipient_key() -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.generate()


def _raw_public(public_key) -> bytes:
    return public_key.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def _derive_key(shared_secret: bytes, salt: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=INFO).derive(shared_secret)


def _signature_input(ephemeral_public: bytes, recipient_public: bytes, salt: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    lengths = b"".join(len(part).to_bytes(4, "big") for part in (ephemeral_public, recipient_public, salt, nonce, ciphertext, aad))
    return b"SC-LAB-V1" + lengths + ephemeral_public + recipient_public + salt + nonce + ciphertext + aad


def signcrypt(sender_private, recipient_public, plaintext: bytes, *, aad: bytes = b"") -> Envelope:
    ephemeral_private = x25519.X25519PrivateKey.generate()
    ephemeral_public_bytes = _raw_public(ephemeral_private.public_key())
    recipient_public_bytes = _raw_public(recipient_public)
    shared_secret = ephemeral_private.exchange(recipient_public)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_key(shared_secret, salt)
    encryption_aad = b"SC-LAB-V1" + ephemeral_public_bytes + recipient_public_bytes + aad
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, encryption_aad)
    signed = _signature_input(ephemeral_public_bytes, recipient_public_bytes, salt, nonce, ciphertext, aad)
    signature = sender_private.sign(signed)
    return Envelope(ephemeral_public_bytes, recipient_public_bytes, salt, nonce, ciphertext, signature)


def unsigncrypt(sender_public, recipient_private, envelope: Envelope, *, aad: bytes = b"") -> bytes:
    from cryptography.exceptions import InvalidSignature
    signed = _signature_input(envelope.ephemeral_public, envelope.recipient_public, envelope.salt, envelope.nonce, envelope.ciphertext, aad)
    sender_public.verify(envelope.signature, signed)
    actual_recipient_public = _raw_public(recipient_private.public_key())
    if actual_recipient_public != envelope.recipient_public:
        raise InvalidSignature("envelope is bound to a different recipient public key")
    ephemeral_public = x25519.X25519PublicKey.from_public_bytes(envelope.ephemeral_public)
    shared_secret = recipient_private.exchange(ephemeral_public)
    key = _derive_key(shared_secret, envelope.salt)
    encryption_aad = b"SC-LAB-V1" + envelope.ephemeral_public + envelope.recipient_public + aad
    return AESGCM(key).decrypt(envelope.nonce, envelope.ciphertext, encryption_aad)
