from cryptography.exceptions import InvalidTag
from ecdh_lab.channel import Envelope, generate_recipient_key, open_envelope, seal


def main() -> None:
    recipient_private = generate_recipient_key()
    aad = b"research-institute-demo-v1"
    envelope = seal(recipient_private.public_key(), b"public-key crypto lab", aad=aad)
    recovered = open_envelope(recipient_private, envelope, aad=aad)
    print("recovered =", recovered.decode())
    broken = Envelope(envelope.ephemeral_public, envelope.salt, envelope.nonce, envelope.ciphertext[:-1] + bytes([envelope.ciphertext[-1] ^ 1]))
    try:
        open_envelope(recipient_private, broken, aad=aad)
    except InvalidTag:
        print("tamper_check = rejected")


if __name__ == "__main__":
    main()
