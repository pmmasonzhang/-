import pytest
from cryptography.exceptions import InvalidSignature
from signcryption_lab.core import Envelope, generate_recipient_key, generate_sender_key, signcrypt, unsigncrypt


def test_signcrypt_round_trip():
    sender_private = generate_sender_key()
    recipient_private = generate_recipient_key()
    envelope = signcrypt(sender_private, recipient_private.public_key(), b"payload", aad=b"lab-v1")
    assert unsigncrypt(sender_private.public_key(), recipient_private, envelope, aad=b"lab-v1") == b"payload"


def test_ciphertext_tamper_is_rejected_by_signature():
    sender_private = generate_sender_key()
    recipient_private = generate_recipient_key()
    envelope = signcrypt(sender_private, recipient_private.public_key(), b"payload")
    broken = Envelope(envelope.ephemeral_public, envelope.recipient_public, envelope.salt, envelope.nonce, envelope.ciphertext[:-1] + bytes([envelope.ciphertext[-1] ^ 1]), envelope.signature)
    with pytest.raises(InvalidSignature):
        unsigncrypt(sender_private.public_key(), recipient_private, broken)


def test_wrong_sender_key_is_rejected():
    sender_private = generate_sender_key()
    wrong_sender_private = generate_sender_key()
    recipient_private = generate_recipient_key()
    envelope = signcrypt(sender_private, recipient_private.public_key(), b"payload")
    with pytest.raises(InvalidSignature):
        unsigncrypt(wrong_sender_private.public_key(), recipient_private, envelope)


def test_aad_mismatch_is_rejected():
    sender_private = generate_sender_key()
    recipient_private = generate_recipient_key()
    envelope = signcrypt(sender_private, recipient_private.public_key(), b"payload", aad=b"expected")
    with pytest.raises(InvalidSignature):
        unsigncrypt(sender_private.public_key(), recipient_private, envelope, aad=b"different")
