import math
from collections import Counter
from pathlib import Path


def _entropy_from_counts(counts: Counter, total: int) -> float:
    if total == 0:
        return 0.0

    return -sum(
        (count / total) * math.log2(count / total)
        for count in counts.values()
    )


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte (range 0–8)."""
    if not data:
        return 0.0

    return _entropy_from_counts(Counter(data), len(data))


def calculate_file_entropy(path: str | Path, chunk_size: int = 65536) -> float:
    """Calculate exact Shannon entropy using bounded-memory file reading."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")

    counts = Counter()
    total = 0

    with Path(path).open("rb") as file:
        while True:
            chunk = file.read(chunk_size)
            if not chunk:
                break
            counts.update(chunk)
            total += len(chunk)

    return _entropy_from_counts(counts, total)
