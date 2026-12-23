import math

import pytest

from app.core.entropy import calculate_entropy, calculate_file_entropy


def test_empty_data_has_zero_entropy():
    assert calculate_entropy(b"") == 0.0


def test_repeated_byte_has_zero_entropy():
    assert calculate_entropy(b"A" * 1000) == 0.0


def test_two_equally_common_bytes_have_one_bit_entropy():
    assert calculate_entropy(b"AB" * 100) == pytest.approx(1.0)


def test_all_byte_values_have_eight_bits_entropy():
    assert calculate_entropy(bytes(range(256))) == pytest.approx(8.0)


def test_entropy_matches_expected_distribution():
    data = b"AAAB"
    expected = -(0.75 * math.log2(0.75) + 0.25 * math.log2(0.25))
    assert calculate_entropy(data) == pytest.approx(expected)


def test_file_entropy(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"AB" * 100)
    assert calculate_file_entropy(sample, chunk_size=7) == pytest.approx(1.0)


def test_missing_file_raises_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        calculate_file_entropy(tmp_path / "missing.bin")


def test_invalid_chunk_size_raises_error(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"AB")
    with pytest.raises(ValueError):
        calculate_file_entropy(sample, chunk_size=0)


def test_streaming_entropy_matches_byte_entropy(tmp_path):
    sample = tmp_path / "large_sample.bin"
    data = bytes(range(256)) * 1000
    sample.write_bytes(data)

    assert calculate_file_entropy(sample, chunk_size=1024) == pytest.approx(
        calculate_entropy(data)
    )
