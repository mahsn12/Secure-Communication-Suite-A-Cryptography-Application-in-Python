import pytest

from crypto_suite.block_cipher import generate_aes_key
from crypto_suite.public_key import (
    generate_rsa_keypair,
    key_from_pem,
    key_to_pem,
    rsa_decrypt,
    rsa_encrypt,
    sign,
    verify,
)


# RSA key generation is slow, so all tests share the same two users.
@pytest.fixture(scope="module")
def alice():
    return generate_rsa_keypair()


@pytest.fixture(scope="module")
def bob():
    return generate_rsa_keypair()


def flip_first_byte(data):
    return bytes([data[0] ^ 1]) + data[1:]


def test_keypair_is_2048_bit_and_public_key_has_no_private_part(alice):
    private_key, public_key = alice
    assert private_key.size_in_bits() == 2048
    assert private_key.has_private()
    assert not public_key.has_private()


def test_keys_survive_pem_round_trip(alice):
    for key in alice:
        assert key_from_pem(key_to_pem(key)) == key


def test_aes_key_can_be_shared(bob):
    private_key, public_key = bob
    aes_key = generate_aes_key()
    assert rsa_decrypt(private_key, rsa_encrypt(public_key, aes_key)) == aes_key


def test_same_data_encrypts_differently_each_time(bob):
    _, public_key = bob
    assert rsa_encrypt(public_key, b"hello") != rsa_encrypt(public_key, b"hello")


def test_only_the_receiver_can_decrypt(alice, bob):
    ciphertext = rsa_encrypt(bob[1], b"for bob")
    with pytest.raises(ValueError):
        rsa_decrypt(alice[0], ciphertext)


def test_tampered_ciphertext_is_rejected(bob):
    private_key, public_key = bob
    ciphertext = rsa_encrypt(public_key, b"hello")
    with pytest.raises(ValueError):
        rsa_decrypt(private_key, ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]))


def test_data_larger_than_the_limit_is_rejected(bob):
    private_key, public_key = bob
    assert rsa_decrypt(private_key, rsa_encrypt(public_key, b"x" * 190)) == b"x" * 190
    with pytest.raises(ValueError):
        rsa_encrypt(public_key, b"x" * 191)


def test_valid_signature_is_accepted(alice):
    private_key, public_key = alice
    assert verify(public_key, b"I am Alice", sign(private_key, b"I am Alice"))


def test_bad_signatures_are_rejected(alice, bob):
    signature = sign(alice[0], b"pay 10")
    assert not verify(alice[1], b"pay 1000", signature)  # changed message
    assert not verify(alice[1], b"pay 10", flip_first_byte(signature))  # changed signature
    assert not verify(alice[1], b"pay 10", b"")  # missing signature
    assert not verify(bob[1], b"pay 10", signature)  # different sender
