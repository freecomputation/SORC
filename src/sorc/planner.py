"""The planner: cost and probability estimates before any work starts.

Given an assumption, a time allotment, and a power parameter, the
planner estimates each applicable strategy using rates measured on
this machine by the census. It ranks the strategies, picks the best,
and refuses honestly when the assumption cannot fall inside the
allotment on this hardware, stating what would change that. No rate
is invented and no progress is faked; every figure traces back to a
measurement or to arithmetic on the assumption itself.
"""

import math
import re

from . import attacks

# Below this success probability the planner refuses rather than burn
# the allotment on a near-certain failure. The operator can override
# with --force, which is a deliberate choice, not a silent one.
MIN_SUCCESS_PROBABILITY = 0.01

TRIAL_DIVISION_LIMIT = 1000000


def parse_duration(text):
    """Parse durations like 90, 90s, 10m, 2h, 1h30m into seconds."""
    if isinstance(text, (int, float)):
        return float(text)
    text = str(text).strip().lower()
    if re.fullmatch(r"\d+(\.\d+)?", text):
        return float(text)
    total = 0.0
    position = 0
    for match in re.finditer(r"(\d+(?:\.\d+)?)([smhd])", text):
        if match.start() != position:
            raise ValueError("cannot parse duration: %r" % text)
        value = float(match.group(1))
        unit = match.group(2)
        total += value * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        position = match.end()
    if position != len(text) or total <= 0:
        raise ValueError("cannot parse duration: %r" % text)
    return total


def format_duration(seconds):
    if seconds < 1:
        return "%.2f seconds" % seconds
    if seconds < 90:
        return "%.1f seconds" % seconds
    if seconds < 5400:
        return "%.1f minutes" % (seconds / 60)
    if seconds < 172800:
        return "%.2f hours" % (seconds / 3600)
    if seconds < 31557600:
        return "%.1f days" % (seconds / 86400)
    return "%.3g years" % (seconds / 31557600)


def workers_for_power(cores, power):
    if not 0 < power <= 1:
        raise ValueError("power must be a fraction in (0, 1]")
    return max(1, int(round(cores * power)))


def _strategy(name, seconds_full, success_probability, coverage, notes):
    return {
        "name": name,
        "estimated_seconds_full": seconds_full,
        "success_probability": success_probability,
        "coverage": coverage,
        "notes": notes,
    }


def _plan_hash(assumption, census_data, seconds, workers):
    algorithm = assumption["algorithm"]
    rate = census_data["rates_per_core"][algorithm] * workers
    if assumption.get("wordlist"):
        total = assumption["_wordlist_size"]
        space = "wordlist of %s entries" % format(total, ",")
    else:
        charset = attacks.resolve_charset(assumption.get("charset", "lower"))
        total = attacks.keyspace_size(
            charset,
            int(assumption.get("min_length", 1)),
            int(assumption["max_length"]),
        )
        space = "keyspace of %s candidates" % format(total, ",")
    seconds_full = total / rate
    coverage = min(1.0, rate * seconds / total)
    strategy = _strategy(
        "parallel partitioned search",
        seconds_full,
        coverage,
        coverage,
        "%s at a measured %s candidates per second across %d workers; "
        "the preimage is assumed uniformly placed, so coverage equals "
        "success probability" % (space, format(int(rate), ","), workers),
    )
    feasible = coverage >= MIN_SUCCESS_PROBABILITY
    refusal = None
    changes = []
    if not feasible:
        refusal = (
            "coverage inside the allotment is %.3g percent, below the "
            "%.3g percent floor for a worthwhile run"
            % (coverage * 100, MIN_SUCCESS_PROBABILITY * 100))
        changes = [
            "an allotment of %s would reach 50 percent coverage"
            % format_duration(seconds_full / 2),
            "an allotment of %s would cover the whole space"
            % format_duration(seconds_full),
            "a narrower assumption, meaning a smaller charset, a shorter "
            "length range, or a wordlist, shrinks the space directly",
        ]
    return [strategy], feasible, refusal, changes


def _plan_rsa(assumption, census_data, seconds, workers):
    n = int(assumption["n"])
    bits = n.bit_length()
    rho_rate = census_data["rates_per_core"]["pollard_rho_iterations"] * workers
    strategies = []

    trial_covers = TRIAL_DIVISION_LIMIT ** 2 >= n
    strategies.append(_strategy(
        "trial division to %s" % format(TRIAL_DIVISION_LIMIT, ","),
        1.0,
        1.0 if trial_covers else 0.0,
        1.0 if trial_covers else 0.0,
        "instant, and decisive only when a factor is small; %s"
        % ("the bound covers sqrt(n), so this settles it" if trial_covers
           else "the bound does not cover sqrt(n), so this only rules out small factors"),
    ))

    # Fermat iterations k cover a prime gap of about sqrt(8 * sqrt(n) * k).
    # Computed in log space so huge moduli do not overflow float.
    fermat_iterations = int(rho_rate * seconds)
    log2_gap = 0.5 * (3 + bits / 2 + math.log2(max(fermat_iterations, 1)))
    if log2_gap < 60:
        gap_text = "%.3g" % (2 ** log2_gap)
    else:
        gap_text = "2^%.0f" % log2_gap
    strategies.append(_strategy(
        "Fermat search for close primes",
        seconds,
        None,
        None,
        "inside the allotment it can test about %s values of a, which "
        "covers a prime gap up to about %s; success depends entirely "
        "on how close the primes actually are"
        % (format(fermat_iterations, ","), gap_text),
    ))

    expected_iterations = 1.2533 * 2 ** (bits / 4)
    rho_seconds = expected_iterations / rho_rate
    rho_probability = 1.0 - math.exp(-seconds / rho_seconds) if rho_seconds > 0 else 1.0
    strategies.append(_strategy(
        "Pollard rho, parallel variants",
        rho_seconds,
        rho_probability,
        None,
        "expected work is about %.3g iterations for a balanced %d-bit "
        "modulus at a measured %s iterations per second across %d workers"
        % (expected_iterations, bits, format(int(rho_rate), ","), workers),
    ))

    feasible = trial_covers or rho_probability >= MIN_SUCCESS_PROBABILITY
    refusal = None
    changes = []
    if not feasible:
        refusal = (
            "Pollard rho expects about %s on this hardware and the "
            "allotment is %s, a success probability near %.3g percent; "
            "Fermat only helps if the primes are close, which the "
            "assumption does not state"
            % (format_duration(rho_seconds), format_duration(seconds),
               rho_probability * 100))
        changes = [
            "an allotment near %s would make rho a coin flip"
            % format_duration(rho_seconds * 0.693),
            "a stronger assumption, such as close primes or a small "
            "factor, would make Fermat or trial division decisive",
            "more hardware raises the iteration rate linearly and "
            "nothing more; a %d-bit balanced modulus is out of reach "
            "of rho at any plausible scale" % bits,
        ]
    return strategies, feasible, refusal, changes


def _plan_xor(assumption, census_data, seconds, workers):
    length = assumption["_ciphertext_length"]
    max_key = int(assumption.get("max_key_length", 16))
    strategy = _strategy(
        "key length by Hamming distance and coincidence, then frequency analysis",
        1.0,
        None,
        1.0,
        "deterministic analysis of %s ciphertext bytes; it always "
        "finishes, and confidence depends on ciphertext length against "
        "key length, here %s bytes against at most %d key bytes"
        % (format(length, ","), format(length, ","), max_key),
    )
    feasible = length >= 2
    refusal = None if feasible else "ciphertext is too short to analyze"
    changes = [] if feasible else ["supply a longer ciphertext"]
    return [strategy], feasible, refusal, changes


def _plan_affine(assumption, census_data, seconds, workers):
    width = int(assumption["width"])
    samples = assumption["_samples"]
    rank = attacks.affine_rank(samples, width)
    strategy = _strategy(
        "Gaussian elimination over GF(2)",
        1.0,
        1.0 if rank == width else 0.0,
        rank / width if width else 0.0,
        "%d samples span rank %d of %d; the map is determined exactly "
        "when the rank equals the width" % (len(samples), rank, width),
    )
    feasible = rank == width
    refusal = None
    changes = []
    if not feasible:
        refusal = (
            "the samples span rank %d of %d, so infinitely many affine "
            "maps fit them and any answer would be a guess" % (rank, width))
        changes = [
            "at least %d more independent samples would determine the map"
            % (width - rank),
        ]
    return [strategy], feasible, refusal, changes


_PLANNERS = {
    "hash-preimage": _plan_hash,
    "rsa-factor": _plan_rsa,
    "xor-key": _plan_xor,
    "affine-relation": _plan_affine,
}


def plan(assumption, census_data, seconds, workers):
    """Build the plan dict for an assumption under an allotment."""
    kind = assumption.get("type")
    if kind not in _PLANNERS:
        raise ValueError("unknown assumption type: %r" % (kind,))
    strategies, feasible, refusal, changes = _PLANNERS[kind](
        assumption, census_data, seconds, workers)
    ranked = sorted(
        strategies,
        key=lambda s: (
            -(s["success_probability"] if s["success_probability"] is not None else -1),
            s["estimated_seconds_full"],
        ),
    )
    return {
        "type": kind,
        "allotment_seconds": seconds,
        "workers": workers,
        "cores": census_data["cores"],
        "strategies": ranked,
        "chosen": ranked[0]["name"] if ranked else None,
        "feasible": feasible,
        "refusal_reason": refusal,
        "what_would_change": changes,
    }


def format_plan(plan_data):
    lines = []
    lines.append("Assumption type: %s" % plan_data["type"])
    lines.append("Allotment: %s across %d workers on %d cores" % (
        format_duration(plan_data["allotment_seconds"]),
        plan_data["workers"], plan_data["cores"]))
    for strategy in plan_data["strategies"]:
        lines.append("Strategy, %s: %s" % (strategy["name"], strategy["notes"]))
        if strategy["success_probability"] is not None:
            lines.append("  Success probability inside the allotment: %.4g percent"
                         % (strategy["success_probability"] * 100))
        lines.append("  Estimated time for the full strategy: %s"
                     % format_duration(strategy["estimated_seconds_full"]))
    if plan_data["feasible"]:
        lines.append("Verdict: feasible. Chosen strategy: %s" % plan_data["chosen"])
        if plan_data["type"] == "rsa-factor":
            lines.append("The engine runs the cheap decisive strategies "
                         "first, trial division and a bounded Fermat "
                         "slice, then gives the remaining allotment to "
                         "Pollard rho.")
    else:
        lines.append("Verdict: refused. %s" % plan_data["refusal_reason"])
        for change in plan_data["what_would_change"]:
            lines.append("What would change that: %s" % change)
        lines.append("Running anyway requires --force, as a deliberate override.")
    return "\n".join(lines)
