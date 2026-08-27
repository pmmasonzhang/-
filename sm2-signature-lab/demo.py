from sm2lab.sm2 import generate_private_key, public_from_private, sign, verify


def main() -> None:
    message = b"AI-assisted SM2 educational demo"
    private_key = generate_private_key()
    public_key = public_from_private(private_key)
    signature = sign(message, private_key)
    print("public_key_x =", hex(public_key[0]))
    print("signature_r =", hex(signature[0]))
    print("signature_s =", hex(signature[1]))
    print("verified =", verify(message, signature, public_key))
    print("tampered_verified =", verify(message + b"!", signature, public_key))


if __name__ == "__main__":
    main()
