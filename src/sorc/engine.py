"""The engine: parallel execution under a time allotment.

Workers run in multiple parallels through multiprocessing. Progress is
reported as coverage, observed rate, and estimated time remaining.
State is checkpointed to a JSON file after every wave of work, so an
interrupted run resumes where it stopped instead of starting over.
The engine stops cleanly at the allotment and on SIGINT, saving state
either way.
"""

import hashlib
import json
import multiprocessing
import os
import signal
import time

from . import attacks

_WORKER = {}


def fingerprint(assumption):
    public = {k: v for k, v in assumption.items() if not k.startswith("_")}
    canonical = json.dumps(public, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _save_checkpoint(path, data):
    if not path:
        return
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, path)


def _load_checkpoint(path, expected_fingerprint):
    if not path:
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if data.get("fingerprint") != expected_fingerprint:
        return None
    return data


class _InterruptFlag:
    def __init__(self):
        self.raised = False
        self._previous = None

    def __enter__(self):
        try:
            self._previous = signal.signal(signal.SIGINT, self._handle)
        except (ValueError, OSError):
            self._previous = None
        return self

    def _handle(self, signum, frame):
        self.raised = True

    def __exit__(self, *exc):
        if self._previous is not None:
            signal.signal(signal.SIGINT, self._previous)
        return False


def _hash_worker_init(spec):
    _WORKER.clear()
    _WORKER.update(spec)


def _hash_chunk(bounds):
    start, end = bounds
    spec = _WORKER
    if spec.get("words") is not None:
        found = attacks.wordlist_search_range(
            spec["algorithm"], spec["digest"], spec["words"], start, end)
    else:
        found = attacks.hash_search_range(
            spec["algorithm"], spec["digest"], spec["charset"],
            spec["min_length"], spec["max_length"], start, end)
    return start, end, found


def run_hash(assumption, workers, seconds, checkpoint_path=None,
             progress=None, rate_hint=None, max_waves=None):
    algorithm = assumption["algorithm"]
    digest = bytes.fromhex(assumption["digest"])
    words = assumption.get("_words")
    if words is not None:
        total = len(words)
        spec = {"algorithm": algorithm, "digest": digest, "words": words}
    else:
        charset = attacks.resolve_charset(assumption.get("charset", "lower"))
        min_length = int(assumption.get("min_length", 1))
        max_length = int(assumption["max_length"])
        total = attacks.keyspace_size(charset, min_length, max_length)
        spec = {"algorithm": algorithm, "digest": digest, "charset": charset,
                "min_length": min_length, "max_length": max_length,
                "words": None}

    fp = fingerprint(assumption)
    checkpoint = _load_checkpoint(checkpoint_path, fp)
    next_index = 0
    if checkpoint:
        if checkpoint.get("found"):
            return {"found": True, "candidate": checkpoint["found"],
                    "searched": checkpoint.get("next_index", 0),
                    "total": total, "coverage": checkpoint.get("next_index", 0) / total,
                    "elapsed_seconds": 0.0, "rate": 0.0,
                    "stopped_reason": "found in earlier run, from checkpoint"}
        next_index = min(int(checkpoint.get("next_index", 0)), total)

    if rate_hint:
        chunk = int(rate_hint * 0.5)
    else:
        chunk = 100000
    chunk = max(5000, min(chunk, 2000000))
    if total > 0:
        chunk = min(chunk, max(1, total))

    started = time.monotonic()
    deadline = started + seconds
    searched_this_run = 0
    found = None
    stopped = "exhausted"
    waves = 0

    pool = None
    if workers > 1:
        context = multiprocessing.get_context("fork")
        pool = context.Pool(workers, initializer=_hash_worker_init,
                            initargs=(spec,))
    else:
        _hash_worker_init(spec)

    try:
        with _InterruptFlag() as interrupt:
            while next_index < total:
                if interrupt.raised:
                    stopped = "interrupted"
                    break
                if time.monotonic() >= deadline:
                    stopped = "allotment reached"
                    break
                if max_waves is not None and waves >= max_waves:
                    stopped = "wave limit"
                    break
                bounds = []
                cursor = next_index
                for _ in range(max(1, workers * 2)):
                    if cursor >= total:
                        break
                    bounds.append((cursor, min(cursor + chunk, total)))
                    cursor += chunk
                if pool is not None:
                    results = pool.map(_hash_chunk, bounds)
                else:
                    results = [_hash_chunk(b) for b in bounds]
                waves += 1
                for start, end, hit in results:
                    searched_this_run += end - start
                    if hit is not None and found is None:
                        found = hit
                next_index = bounds[-1][1]
                _save_checkpoint(checkpoint_path, {
                    "fingerprint": fp,
                    "type": "hash-preimage",
                    "next_index": next_index,
                    "total": total,
                    "found": found,
                    "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                })
                if progress is not None:
                    elapsed = time.monotonic() - started
                    rate = searched_this_run / elapsed if elapsed > 0 else 0.0
                    remaining = total - next_index
                    progress({
                        "coverage": next_index / total if total else 1.0,
                        "searched": next_index,
                        "total": total,
                        "rate": rate,
                        "eta_seconds": remaining / rate if rate > 0 else None,
                        "elapsed_seconds": elapsed,
                    })
                if found is not None:
                    stopped = "found"
                    break
    finally:
        if pool is not None:
            pool.terminate()
            pool.join()

    elapsed = time.monotonic() - started
    return {
        "found": found is not None,
        "candidate": found,
        "searched": next_index,
        "total": total,
        "coverage": next_index / total if total else 1.0,
        "elapsed_seconds": elapsed,
        "rate": searched_this_run / elapsed if elapsed > 0 else 0.0,
        "stopped_reason": stopped,
    }


def _rho_attempt(task):
    n, seed, constant, max_iterations = task
    factor = attacks.pollard_rho(n, seed=seed, constant=constant,
                                 max_iterations=max_iterations)
    return factor


def run_rsa(assumption, workers, seconds, checkpoint_path=None,
            progress=None, rho_rate_hint=None):
    n = int(assumption["n"])
    fp = fingerprint(assumption)
    checkpoint = _load_checkpoint(checkpoint_path, fp)
    rounds_done = int(checkpoint.get("rounds_done", 0)) if checkpoint else 0
    started = time.monotonic()
    deadline = started + seconds

    def result(factor, method, stopped):
        elapsed = time.monotonic() - started
        out = {"found": factor is not None, "method": method,
               "elapsed_seconds": elapsed, "stopped_reason": stopped,
               "rounds": rounds_done}
        if factor is not None:
            other = n // factor
            assert factor * other == n, "factor verification failed"
            out["p"] = str(min(factor, other))
            out["q"] = str(max(factor, other))
            out["verified"] = True
        return out

    factor = attacks.trial_division(n)
    if factor is not None and factor < n:
        return result(factor, "trial division", "found")

    fermat_deadline = min(deadline, started + max(0.05, seconds * 0.25))
    factor, iterations = attacks.fermat(
        n, max_iterations=10 ** 12, deadline=fermat_deadline)
    if factor is not None and 1 < factor < n:
        return result(factor, "Fermat", "found")
    if progress is not None:
        progress({"phase": "Fermat exhausted its slice after %d iterations"
                  % iterations,
                  "elapsed_seconds": time.monotonic() - started})

    rate = rho_rate_hint or 200000
    pool = None
    if workers > 1:
        context = multiprocessing.get_context("fork")
        pool = context.Pool(workers)
    try:
        with _InterruptFlag() as interrupt:
            while time.monotonic() < deadline:
                if interrupt.raised:
                    return result(None, "Pollard rho", "interrupted")
                remaining = deadline - time.monotonic()
                slice_seconds = min(2.0, remaining)
                max_iterations = max(10000, int(rate * slice_seconds))
                tasks = []
                for i in range(workers):
                    attempt = rounds_done * workers + i
                    tasks.append((n, 2 + attempt, 1 + attempt, max_iterations))
                if pool is not None:
                    factors = pool.map(_rho_attempt, tasks)
                else:
                    factors = [_rho_attempt(t) for t in tasks]
                rounds_done += 1
                _save_checkpoint(checkpoint_path, {
                    "fingerprint": fp,
                    "type": "rsa-factor",
                    "rounds_done": rounds_done,
                    "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                })
                if progress is not None:
                    progress({"phase": "Pollard rho round %d complete" % rounds_done,
                              "elapsed_seconds": time.monotonic() - started})
                for factor in factors:
                    if factor is not None and 1 < factor < n:
                        return result(factor, "Pollard rho", "found")
    finally:
        if pool is not None:
            pool.terminate()
            pool.join()
    return result(None, "Pollard rho", "allotment reached")


def run_xor(assumption, workers, seconds, checkpoint_path=None, progress=None):
    started = time.monotonic()
    ciphertext = assumption["_ciphertext"]
    max_key = int(assumption.get("max_key_length", 16))
    solutions = attacks.solve_xor(ciphertext, max_key_length=max_key, top_n=3)
    candidates = []
    for solution in solutions:
        candidates.append({
            "key_hex": solution["key"].hex(),
            "key_text": solution["key"].decode("utf-8", errors="replace"),
            "key_length": solution["key_length"],
            "score": solution["score"],
            "plaintext": solution["plaintext"].decode("utf-8", errors="replace"),
            "plaintext_hex": solution["plaintext"].hex(),
        })
    result = {
        "found": bool(candidates),
        "candidates": candidates,
        "elapsed_seconds": time.monotonic() - started,
        "stopped_reason": "analysis complete",
    }
    _save_checkpoint(checkpoint_path, {
        "fingerprint": fingerprint(assumption),
        "type": "xor-key",
        "best_key_hex": candidates[0]["key_hex"] if candidates else None,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    })
    return result


def run_affine(assumption, workers, seconds, checkpoint_path=None, progress=None):
    started = time.monotonic()
    width = int(assumption["width"])
    samples = assumption["_samples"]
    affine = attacks.solve_affine(samples, width)
    blocks = assumption.get("_blocks", [])
    outputs = [affine.apply(block) for block in blocks]
    hex_digits = (width + 3) // 4
    result = {
        "found": True,
        "width": width,
        "samples_verified": len(samples),
        "outputs_hex": ["%0*x" % (hex_digits, value) for value in outputs],
        "elapsed_seconds": time.monotonic() - started,
        "stopped_reason": "map solved and verified against every sample",
    }
    _save_checkpoint(checkpoint_path, {
        "fingerprint": fingerprint(assumption),
        "type": "affine-relation",
        "outputs_hex": result["outputs_hex"],
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    })
    return result


def run_attack(assumption, workers, seconds, checkpoint_path=None,
               progress=None, census_data=None):
    kind = assumption.get("type")
    rates = (census_data or {}).get("rates_per_core", {})
    if kind == "hash-preimage":
        return run_hash(assumption, workers, seconds, checkpoint_path,
                        progress=progress,
                        rate_hint=rates.get(assumption["algorithm"]))
    if kind == "rsa-factor":
        return run_rsa(assumption, workers, seconds, checkpoint_path,
                       progress=progress,
                       rho_rate_hint=rates.get("pollard_rho_iterations"))
    if kind == "xor-key":
        return run_xor(assumption, workers, seconds, checkpoint_path,
                       progress=progress)
    if kind == "affine-relation":
        return run_affine(assumption, workers, seconds, checkpoint_path,
                          progress=progress)
    raise ValueError("unknown assumption type: %r" % (kind,))
