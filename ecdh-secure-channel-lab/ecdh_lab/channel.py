"""ECIES-like educational envelope using P-256 ECDH, HKDF, and AES-GCM."""
from __future__ import annotations

from dataclasses import dataclass
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO = b"ecdh-secure-channel-lab/v1"


@dataclass(frozen=True)
class Envelope:
    ephemeral_public: bytes
    salt: bytes
    nonce: bytes
    ciphertext: bytes


def generate_recipient_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _encode_public(public_key: ec.EllipticCurvePublicKey) -> bytes:
    return public_key.public_bytes(encoding=serialization.Encoding.X962, format=serialization.PublicFormat.UncompressedPoint)


def _decode_public(data: bytes) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)


def _derive_key(shared_secret: bytes, salt: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=INFO).derive(shared_secret)


def seal(recipient_public: ec.EllipticCurvePublicKey, plaintext: bytes, *, aad: bytes = b"") -> Envelope:
    ephemeral_private = ec.generate_private_key(ec.SECP256R1())
    ephemeral_public = ephemeral_private.public_key()
    shared_secret = ephemeral_private.exchange(ec.ECDH(), recipient_public)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_key(shared_secret, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return Envelope(_encode_public(ephemeral_public), salt, nonce, ciphertext)


def open_envelope(recipient_private: ec.EllipticCurvePrivateKey, envelope: Envelope, *, aad: bytes = b"") -> bytes:
    ephemeral_public = _decode_public(envelope.ephemeral_public)
    shared_secret = recipient_private.exchange(ec.ECDH(), ephemeral_public)
    key = _derive_key(shared_secret, envelope.salt)
    return AESGCM(key).decrypt(envelope.nonce, envelope.ciphertext, aad)
