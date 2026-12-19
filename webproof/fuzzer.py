"""Mutation-based fuzzer — kế thừa đề xuất bài báo (Section 5).

Sinh biến thể payload tự động bằng các phép biến đổi (mutation).
Fuzzer giữ nguyên tính chất non-destructive: chỉ biến đổi payload đọc.
"""

from __future__ import annotations

import random
import string
from typing import Sequence


def _bit_flip(payload: str, count: int = 1) -> str:
    if not payload:
        return payload
    chars = list(payload)
    for _ in range(min(count, len(chars))):
        idx = random.randint(0, len(chars) - 1)
        c = chars[idx]
        flipped = chr(ord(c) ^ (1 << random.randint(0, 6)))
        chars[idx] = flipped
    return "".join(chars)


def _insert_random(payload: str) -> str:
    if not payload:
        return payload
    idx = random.randint(0, len(payload))
    char = random.choice(string.printable[:95])
    return payload[:idx] + char + payload[idx:]


def _delete_char(payload: str) -> str:
    if len(payload) <= 1:
        return payload
    idx = random.randint(0, len(payload) - 1)
    return payload[:idx] + payload[idx + 1:]


def _swap_chars(payload: str) -> str:
    if len(payload) < 2:
        return payload
    idx = random.randint(0, len(payload) - 2)
    return payload[:idx] + payload[idx + 1] + payload[idx] + payload[idx + 2:]


def _repeat_char(payload: str) -> str:
    if not payload:
        return payload
    idx = random.randint(0, len(payload) - 1)
    count = random.randint(2, 10)
    return payload[:idx] + payload[idx] * count + payload[idx + 1:]


def _boundary_values(payload: str) -> str:
    """Thay thế số trong payload bằng boundary value."""
    boundaries = ["0", "-1", "2147483647", "-2147483648", "99999999", "0.0", "NaN", "Infinity"]
    import re
    nums = list(re.finditer(r"\d+", payload))
    if not nums:
        return payload
    m = random.choice(nums)
    replacement = random.choice(boundaries)
    return payload[:m.start()] + replacement + payload[m.end():]


MUTATIONS = [_bit_flip, _insert_random, _delete_char, _swap_chars, _repeat_char, _boundary_values]


def mutate(payload: str, count: int = 5, *, seed: int | None = None) -> list[str]:
    """Sinh *count* biến thể từ payload gốc."""
    if seed is not None:
        random.seed(seed)
    variants: list[str] = []
    seen: set[str] = {payload}
    attempts = 0
    max_attempts = count * 10
    while len(variants) < count and attempts < max_attempts:
        fn = random.choice(MUTATIONS)
        variant = fn(payload)
        if variant not in seen:
            seen.add(variant)
            variants.append(variant)
        attempts += 1
    return variants


def fuzz_payloads(base_payloads: Sequence[str], mutations_per: int = 3,
                  *, seed: int | None = None) -> list[str]:
    """Mở rộng danh sách payload bằng mutation, giữ nguyên payload gốc."""
    result: list[str] = list(base_payloads)
    for payload in base_payloads:
        result.extend(mutate(payload, mutations_per, seed=seed))
    return result
