import pytest
from cryptography.exceptions import InvalidTag
from ecdh_lab.channel import Envelope, generate_recipient_key, open_envelope, seal


def test_round_trip_recovers_plaintext():
    recipient_private = generate_recipient_key()
    envelope = seal(recipient_private.public_key(), b"hello research institute", aad=b"demo-v1")
    assert open_envelope(recipient_private, envelope, aad=b"demo-v1") == b"hello research institute"


def test_ciphertext_tamper_is_rejected():
    recipient_private = generate_recipient_key()
    envelope = seal(recipient_private.public_key(), b"secret", aad=b"ctx")
    broken = Envelope(envelope.ephemeral_public, envelope.salt, envelope.nonce, envelope.ciphertext[:-1] + bytes([envelope.ciphertext[-1] ^ 1]))
    with pytest.raises(InvalidTag):
        open_envelope(recipient_private, broken, aad=b"ctx")


def test_wrong_recipient_key_is_rejected():
    recipient_private = generate_recipient_key()
    wrong_private = generate_recipient_key()
    envelope = seal(recipient_private.public_key(), b"secret")
    with pytest.raises(InvalidTag):
        open_envelope(wrong_private, envelope)


def test_aad_mismatch_is_rejected():
    recipient_private = generate_recipient_key()
    envelope = seal(recipient_private.public_key(), b"secret", aad=b"expected")
    with pytest.raises(InvalidTag):
        open_envelope(recipient_private, envelope, aad=b"different")
