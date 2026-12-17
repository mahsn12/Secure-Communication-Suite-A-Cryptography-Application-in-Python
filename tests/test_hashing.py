from crypto_suite.hashing import hash_file, hmac_sha256, sha256, verify_hmac


def test_sha256_matches_the_official_example():
    expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert sha256(b"abc") == expected


def test_file_hash_matches_data_hash_and_detects_changes(tmp_path):
    file = tmp_path / "report.txt"
    file.write_bytes(b"original")
    original_hash = hash_file(file)
    assert original_hash == sha256(b"original")

    file.write_bytes(b"modified")
    assert hash_file(file) != original_hash


def test_hmac_matches_the_official_example():
    # RFC 4231, test case 2
    expected = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    assert hmac_sha256(b"Jefe", b"what do ya want for nothing?").hex() == expected


def test_verify_hmac_accepts_only_the_original_data_key_and_tag():
    tag = hmac_sha256(b"key", b"pay 10")
    assert verify_hmac(b"key", b"pay 10", tag)
    assert not verify_hmac(b"key", b"pay 1000", tag)
    assert not verify_hmac(b"other key", b"pay 10", tag)
    assert not verify_hmac(b"key", b"pay 10", b"")
