from queue import Queue

import pytest

from crypto_suite.block_cipher import (
    DecryptionWorker,
    EncryptionWorker,
    aes_decrypt,
    aes_encrypt,
    decrypt_file,
    encrypt_file,
    generate_aes_key,
)


@pytest.fixture
def key():
    return generate_aes_key()


def flip_first_byte(data):
    return bytes([data[0] ^ 1]) + data[1:]


def test_generated_keys_are_256_bit_and_random():
    assert len(generate_aes_key()) == 32
    assert generate_aes_key() != generate_aes_key()


@pytest.mark.parametrize("message", [b"", b"hello", "مرحبا".encode(), b"x" * 100_000])
def test_decrypt_returns_original_message(key, message):
    assert aes_decrypt(key, aes_encrypt(key, message)) == message


def test_same_message_encrypts_differently_each_time(key):
    first, second = aes_encrypt(key, b"hello"), aes_encrypt(key, b"hello")
    assert first["nonce"] != second["nonce"]
    assert first["ciphertext"] != second["ciphertext"]


@pytest.mark.parametrize("field", ["nonce", "ciphertext", "tag"])
def test_tampered_packet_is_rejected(key, field):
    packet = aes_encrypt(key, b"hello")
    packet[field] = flip_first_byte(packet[field])
    with pytest.raises(ValueError):
        aes_decrypt(key, packet)


def test_wrong_key_is_rejected(key):
    with pytest.raises(ValueError):
        aes_decrypt(generate_aes_key(), aes_encrypt(key, b"hello"))


def test_file_round_trip(key, tmp_path):
    original = tmp_path / "report.pdf"
    original.write_bytes(b"secret report")

    encrypted_path = encrypt_file(key, original)
    assert encrypted_path == f"{original}.enc"
    with open(encrypted_path, "rb") as file:
        assert b"secret report" not in file.read()

    original.unlink()
    assert decrypt_file(key, encrypted_path) == str(original)
    assert original.read_bytes() == b"secret report"


def test_decrypt_file_does_not_overwrite(key, tmp_path):
    original = tmp_path / "notes.txt"
    original.write_bytes(b"old")
    encrypted_path = encrypt_file(key, original)
    original.write_bytes(b"new")

    with pytest.raises(FileExistsError):
        decrypt_file(key, encrypted_path)
    assert original.read_bytes() == b"new"

    copy = tmp_path / "copy.txt"
    decrypt_file(key, encrypted_path, copy)
    assert copy.read_bytes() == b"old"


@pytest.mark.parametrize("damage", [flip_first_byte, lambda data: data[:20], lambda data: b""])
def test_damaged_file_is_rejected_and_writes_nothing(key, tmp_path, damage):
    encrypted = tmp_path / "data.txt.enc"
    original = tmp_path / "data.txt"
    original.write_bytes(b"secret")
    encrypt_file(key, original)
    original.unlink()
    encrypted.write_bytes(damage(encrypted.read_bytes()))

    with pytest.raises(ValueError):
        decrypt_file(key, encrypted)
    assert not original.exists()


def test_workers_handle_many_messages_and_survive_tampering(key):
    plaintexts, packets, received, results = Queue(), Queue(), Queue(), Queue()
    encryptor = EncryptionWorker(key, plaintexts, packets)
    decryptor = DecryptionWorker(key, received, results)
    encryptor.start()
    decryptor.start()

    for message in (b"one", b"two", b"three", None):
        plaintexts.put(message)
    encryptor.join(timeout=5)

    for tamper in (False, True, False):
        packet = packets.get(timeout=5)
        if tamper:
            packet["ciphertext"] = flip_first_byte(packet["ciphertext"])
        received.put(packet)
    received.put(None)
    decryptor.join(timeout=5)

    assert [results.get(timeout=5) for _ in range(3)] == [b"one", None, b"three"]
