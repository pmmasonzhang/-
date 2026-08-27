from sm2lab.sm2 import G, N, is_on_curve, public_from_private, sign, verify


def test_base_point_and_public_key_are_on_curve():
    assert is_on_curve(G)
    public_key = public_from_private(0x3945208F7B213123AC5F6A24B60E0A3A)
    assert is_on_curve(public_key)


def test_sign_and_verify_round_trip_with_fixed_nonce():
    private_key = 0x3945208F7B213123AC5F6A24B60E0A3A
    public_key = public_from_private(private_key)
    message = b"research institute crypto demo"
    signature = sign(message, private_key, k=0x59276E27D506861A16680F3AD9C02DCC)
    assert verify(message, signature, public_key)


def test_modified_message_is_rejected():
    private_key = 0x123456789ABCDEF123456789ABCDEF
    public_key = public_from_private(private_key)
    signature = sign(b"original", private_key, k=0x112233445566778899)
    assert not verify(b"modified", signature, public_key)


def test_modified_signature_is_rejected():
    private_key = 0x23456789ABCDEF123456789ABCDEF1
    public_key = public_from_private(private_key)
    r, s = sign(b"message", private_key, k=0x2233445566778899)
    assert not verify(b"message", ((r + 1) % N, s), public_key)
