import pytest
from Crypto.PublicKey import RSA
from authentication.utils import validate_key_size

def test_validate_key_size_rejects_small_keys():
    small = RSA.generate(1024).publickey().export_key().decode('utf-8')
    assert not validate_key_size(small, min_bits=4096)

def test_validate_key_size_accepts_4096():
    big = RSA.generate(4096).publickey().export_key().decode('utf-8')
    assert validate_key_size(big, min_bits=4096)
