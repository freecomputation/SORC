"""Attack primitives for SORC.

Each attack is a real implementation with known-answer tests. The
engine parallelizes and checkpoints these primitives; the planner
estimates their cost before any work starts.
"""

import hashlib
import math
import string
import time

CHARSETS = {
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "digits": string.digits,
    "alpha": string.ascii_letters,
    "alnum": string.ascii_letters + string.digits,
    "printable": string.ascii_letters + string.digits + string.punctuation,
    "hex": "0123456789abcdef",
}

HASH_ALGORITHMS = ("md5", "sha1", "sha256")


def resolve_charset(spec):
    """A charset spec is a known name or a literal string of characters."""
    if spec in CHARSETS:
        return CHARSETS[spec]
    if not spec:
        raise ValueError("charset must not be empty")
    seen = []
    for ch in spec:
        if ch not in seen:
            seen.append(ch)
    return "".join(seen)


def keyspace_size(charset, min_length, max_length):
    base = len(charset)
    return sum(base ** length for length in range(min_length, max_length + 1))


def candidate_at(index, charset, min_length, max_length):
    """Map a search index to its candidate string, deterministically.

    Candidates are ordered first by length, then lexicographically by
    charset order. The mapping is a bijection over the keyspace, which
    is what makes partitioned parallel search and checkpointing by
    index exact.
    """
    base = len(charset)
    remaining = index
    for length in range(min_length, max_length + 1):
        block = base ** length
        if remaining < block:
            chars = []
            value = remaining
            for _ in range(length):
                value, digit = divmod(value, base)
                chars.append(charset[digit])
            return "".join(reversed(chars))
        remaining -= block
    raise IndexError("index %d outside keyspace" % index)


def hash_search_range(algorithm, digest, charset, min_length, max_length,
                      start, end):
    """Search candidate indices [start, end) for a hash preimage.

    Returns the candidate string, or None when the range holds no
    preimage. This is the unit of parallel work.
    """
    new_hash = getattr(hashlib, algorithm)
    for index in range(start, end):
        candidate = candidate_at(index, charset, min_length, max_length)
        if new_hash(candidate.encode("utf-8")).digest() == digest:
            return candidate
    return None


def wordlist_search_range(algorithm, digest, words, start, end):
    new_hash = getattr(hashlib, algorithm)
    for index in range(start, end):
        word = words[index]
        if new_hash(word.encode("utf-8")).digest() == digest:
            return word
    return None


def small_primes(limit):
    sieve = bytearray(b"\x01") * (limit + 1)
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if sieve[i]:
            step = i
            start = i * i
            sieve[start:limit + 1:step] = b"\x00" * ((limit - start) // step + 1)
    return [i for i in range(limit + 1) if sieve[i]]


def trial_division(n, limit=1000000):
    """Return a factor of n found by trial division up to limit, or None."""
    if n % 2 == 0:
        return 2
    for prime in small_primes(limit):
        if prime * prime > n:
            return None
        if n % prime == 0:
            return prime
    return None


def fermat(n, max_iterations, deadline=None):
    """Fermat factorization for close primes.

    Returns (factor, iterations_used) where factor is None when the
    iteration budget or deadline ran out first.
    """
    if n % 2 == 0:
        return 2, 0
    a = math.isqrt(n)
    if a * a == n:
        return a, 0
    a += 1
    for iteration in range(1, max_iterations + 1):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, iteration
        a += 1
        if deadline is not None and iteration % 4096 == 0:
            if time.monotonic() >= deadline:
                return None, iteration
    return None, max_iterations


def pollard_rho(n, seed=2, constant=1, max_iterations=1000000, deadline=None):
    """Brent variant Pollard rho. Returns a nontrivial factor or None."""
    if n % 2 == 0:
        return 2
    if n % 3 == 0:
        return 3
    y = seed % n
    c = constant % n
    m = 128
    g = 1
    r = 1
    q = 1
    x = y
    ys = y
    iterations = 0
    while g == 1:
        x = y
        for _ in range(r):
            y = (y * y + c) % n
        k = 0
        while k < r and g == 1:
            ys = y
            steps = min(m, r - k)
            for _ in range(steps):
                y = (y * y + c) % n
                q = q * abs(x - y) % n
            g = math.gcd(q, n)
            k += steps
            iterations += steps
            if iterations > max_iterations:
                return None
            if deadline is not None and time.monotonic() >= deadline:
                return None
        r *= 2
    if g == n:
        while True:
            ys = (ys * ys + c) % n
            g = math.gcd(abs(x - ys), n)
            iterations += 1
            if g > 1:
                break
            if iterations > max_iterations:
                return None
    if g == n:
        return None
    return g


# English letter frequencies, including space, for XOR column scoring.
_ENGLISH_FREQ = {
    " ": 0.18288, "e": 0.10267, "t": 0.07517, "a": 0.06532, "o": 0.06160,
    "i": 0.05668, "n": 0.05712, "s": 0.05317, "r": 0.04988, "h": 0.04979,
    "l": 0.03318, "d": 0.03283, "u": 0.02276, "c": 0.02234, "m": 0.02027,
    "f": 0.01983, "w": 0.01704, "g": 0.01625, "y": 0.01428, "p": 0.01504,
    "b": 0.01259, "v": 0.00796, "k": 0.00561, "x": 0.00150, "j": 0.00098,
    "q": 0.00084, "z": 0.00051,
}


_LOG_FREQ = {}
for _ch, _freq in _ENGLISH_FREQ.items():
    _LOG_FREQ[ord(_ch)] = math.log(_freq)
    _LOG_FREQ[ord(_ch.upper())] = math.log(_freq * 0.05)


def _english_score(data):
    """Negative log likelihood per byte under English; lower is better."""
    if not data:
        return float("inf")
    total = 0.0
    for byte in data:
        log_freq = _LOG_FREQ.get(byte)
        if log_freq is not None:
            total -= log_freq
        elif 32 <= byte < 127:
            total -= math.log(0.0008)
        else:
            total -= math.log(1e-7)
    return total / len(data)


def _hamming(a, b):
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def _index_of_coincidence(data):
    if len(data) < 2:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return sum(c * (c - 1) for c in counts) / (total * (total - 1))


def xor_key_length_candidates(ciphertext, max_key_length):
    """Rank key lengths by normalized Hamming distance and coincidence."""
    scored = []
    for length in range(1, max_key_length + 1):
        blocks = [ciphertext[i:i + length]
                  for i in range(0, len(ciphertext) - length + 1, length)]
        if len(blocks) < 2:
            continue
        pairs = min(len(blocks) - 1, 8)
        distance = sum(
            _hamming(blocks[i], blocks[i + 1]) / length
            for i in range(pairs)
        ) / pairs
        columns = [ciphertext[i::length] for i in range(length)]
        coincidence = sum(_index_of_coincidence(col) for col in columns) / length
        scored.append({
            "key_length": length,
            "normalized_hamming": distance,
            "index_of_coincidence": coincidence,
        })
    by_hamming = sorted(scored, key=lambda s: s["normalized_hamming"])
    by_coincidence = sorted(scored, key=lambda s: -s["index_of_coincidence"])
    rank = {}
    for position, entry in enumerate(by_hamming):
        rank[entry["key_length"]] = rank.get(entry["key_length"], 0) + position
    for position, entry in enumerate(by_coincidence):
        rank[entry["key_length"]] = rank.get(entry["key_length"], 0) + position
    for entry in scored:
        entry["combined_rank"] = rank[entry["key_length"]]
    return sorted(scored, key=lambda s: s["combined_rank"])


def _solve_xor_column(column):
    best_byte = 0
    best_score = float("inf")
    for key_byte in range(256):
        plain = bytes(b ^ key_byte for b in column)
        score = _english_score(plain)
        if score < best_score:
            best_score = score
            best_byte = key_byte
    return best_byte


def solve_xor(ciphertext, max_key_length=16, top_n=3):
    """Recover a repeating XOR key. Returns ranked candidate solutions."""
    candidates = xor_key_length_candidates(ciphertext, max_key_length)
    results = []
    seen_lengths = set()
    for entry in candidates:
        length = entry["key_length"]
        # Multiples of a true key length rank well too; keep the
        # shortest representative of each family in the report.
        if any(length % seen == 0 for seen in seen_lengths):
            continue
        seen_lengths.add(length)
        key = bytes(_solve_xor_column(ciphertext[i::length])
                    for i in range(length))
        plaintext = bytes(b ^ key[i % length] for i, b in enumerate(ciphertext))
        results.append({
            "key": key,
            "key_length": length,
            "score": _english_score(plaintext),
            "plaintext": plaintext,
            "normalized_hamming": entry["normalized_hamming"],
            "index_of_coincidence": entry["index_of_coincidence"],
        })
        if len(results) >= top_n:
            break
    results.sort(key=lambda r: r["score"])
    return results


class UnderdeterminedError(ValueError):
    """The samples do not determine a unique affine map."""


class AffineMap:
    """An affine map over GF(2): y = A x xor c, on fixed-width vectors."""

    def __init__(self, width, basis, constant):
        self.width = width
        self.basis = basis  # pivot bit -> (input vector, output vector)
        self.constant = constant

    def apply_linear(self, vector):
        result = 0
        remaining = vector
        while remaining:
            pivot = remaining.bit_length() - 1
            if pivot not in self.basis:
                raise UnderdeterminedError(
                    "input vector lies outside the span of the samples")
            basis_in, basis_out = self.basis[pivot]
            remaining ^= basis_in
            result ^= basis_out
        return result

    def apply(self, vector):
        return self.apply_linear(vector) ^ self.constant


def affine_rank(samples, width):
    """Rank of the input differences, which decides solvability."""
    if not samples:
        return 0
    origin = samples[0][0]
    basis = {}
    for x, _y in samples[1:]:
        vector = x ^ origin
        while vector:
            pivot = vector.bit_length() - 1
            if pivot in basis:
                vector ^= basis[pivot]
            else:
                basis[pivot] = vector
                break
    return len(basis)


def solve_affine(samples, width):
    """Solve for the affine map fitting every sample, or raise.

    samples is a list of (input, output) integer pairs of the given
    bit width. Gaussian elimination over GF(2) on the input
    differences builds a basis carrying the matching output
    differences. The map is determined exactly when those differences
    span the whole input space; otherwise UnderdeterminedError states
    the rank achieved and the rank required.
    """
    if not samples:
        raise UnderdeterminedError("no samples supplied")
    origin_x, origin_y = samples[0]
    basis = {}
    for x, y in samples[1:]:
        vector = x ^ origin_x
        image = y ^ origin_y
        while vector:
            pivot = vector.bit_length() - 1
            if pivot in basis:
                basis_in, basis_out = basis[pivot]
                vector ^= basis_in
                image ^= basis_out
            else:
                basis[pivot] = (vector, image)
                break
        else:
            if image != 0:
                raise ValueError(
                    "samples are inconsistent: same input difference, "
                    "different output difference")
    if len(basis) < width:
        raise UnderdeterminedError(
            "samples span rank %d of %d; at least %d independent samples "
            "are required to determine the map" % (len(basis), width, width + 1))
    affine = AffineMap(width, basis, 0)
    affine.constant = origin_y ^ affine.apply_linear(origin_x)
    for x, y in samples:
        if affine.apply(x) != y:
            raise ValueError("solved map does not reproduce every sample")
    return affine
