"""Known-answer tests for SORC. Run with python3 -m unittest discover."""

import hashlib
import io
import json
import os
import random
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from sorc import attacks, census as census_module, cli, engine, planner


def is_prime(n):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if a % n == 0:
            continue
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def next_prime(start):
    candidate = start | 1
    while not is_prime(candidate):
        candidate += 2
    return candidate


FAKE_CENSUS = {
    "cores": 4,
    "rates_per_core": {
        "md5": 500000.0,
        "sha1": 500000.0,
        "sha256": 500000.0,
        "pollard_rho_iterations": 1000000.0,
    },
}


class TestCandidateMapping(unittest.TestCase):
    def test_bijection_and_order(self):
        charset = "abc"
        total = attacks.keyspace_size(charset, 1, 2)
        self.assertEqual(total, 3 + 9)
        seen = [attacks.candidate_at(i, charset, 1, 2) for i in range(total)]
        self.assertEqual(len(set(seen)), total)
        self.assertEqual(seen[0], "a")
        self.assertEqual(seen[3], "aa")
        self.assertEqual(seen[-1], "cc")


class TestHashPreimage(unittest.TestCase):
    def test_engine_finds_preimage_in_parallel(self):
        digest = hashlib.sha256(b"sorc").hexdigest()
        assumption = cli.load_assumption(spec=json.dumps({
            "type": "hash-preimage", "algorithm": "sha256",
            "digest": digest, "charset": "lower",
            "min_length": 4, "max_length": 4,
        }))
        with tempfile.TemporaryDirectory() as tmp:
            result = engine.run_hash(
                assumption, workers=2, seconds=60,
                checkpoint_path=os.path.join(tmp, "cp.json"),
                rate_hint=500000)
        self.assertTrue(result["found"])
        self.assertEqual(result["candidate"], "sorc")

    def test_wordlist_mode(self):
        digest = hashlib.md5(b"hunter2").hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            wordlist = os.path.join(tmp, "words.txt")
            with open(wordlist, "w") as fh:
                fh.write("password\nletmein\nhunter2\ncorrect horse\n")
            assumption = cli.load_assumption(spec=json.dumps({
                "type": "hash-preimage", "algorithm": "md5",
                "digest": digest, "wordlist": wordlist,
            }))
            result = engine.run_hash(
                assumption, workers=1, seconds=10,
                checkpoint_path=os.path.join(tmp, "cp.json"))
        self.assertTrue(result["found"])
        self.assertEqual(result["candidate"], "hunter2")

    def test_checkpoint_resume(self):
        digest = hashlib.sha256(b"zzz").hexdigest()
        assumption = cli.load_assumption(spec=json.dumps({
            "type": "hash-preimage", "algorithm": "sha256",
            "digest": digest, "charset": "lower",
            "min_length": 3, "max_length": 3,
        }))
        with tempfile.TemporaryDirectory() as tmp:
            checkpoint = os.path.join(tmp, "cp.json")
            first = engine.run_hash(
                assumption, workers=1, seconds=60,
                checkpoint_path=checkpoint, rate_hint=10000, max_waves=1)
            self.assertFalse(first["found"])
            self.assertGreater(first["searched"], 0)
            self.assertLess(first["searched"], first["total"])
            with open(checkpoint) as fh:
                saved = json.load(fh)
            self.assertEqual(saved["next_index"], first["searched"])
            second = engine.run_hash(
                assumption, workers=1, seconds=60,
                checkpoint_path=checkpoint, rate_hint=10000)
            self.assertTrue(second["found"])
            self.assertEqual(second["candidate"], "zzz")

    def test_allotment_stop_saves_state(self):
        digest = hashlib.sha256(b"zzzzzz").hexdigest()
        assumption = cli.load_assumption(spec=json.dumps({
            "type": "hash-preimage", "algorithm": "sha256",
            "digest": digest, "charset": "lower",
            "min_length": 6, "max_length": 6,
        }))
        with tempfile.TemporaryDirectory() as tmp:
            checkpoint = os.path.join(tmp, "cp.json")
            result = engine.run_hash(
                assumption, workers=2, seconds=0.2,
                checkpoint_path=checkpoint, rate_hint=500000)
            self.assertFalse(result["found"])
            self.assertEqual(result["stopped_reason"], "allotment reached")
            self.assertTrue(os.path.exists(checkpoint))
            self.assertLess(result["coverage"], 1.0)


class TestRsaFactor(unittest.TestCase):
    def test_trial_division(self):
        p = next_prime(10 ** 9)
        factor = attacks.trial_division(101 * p)
        self.assertEqual(factor, 101)

    def test_fermat_close_primes(self):
        p = next_prime(10 ** 9)
        q = next_prime(p + 40)
        n = p * q
        factor, iterations = attacks.fermat(n, max_iterations=100000)
        self.assertIn(factor, (p, q))
        self.assertEqual(factor * (n // factor), n)
        self.assertLess(iterations, 1000)

    def test_pollard_rho_far_primes(self):
        p = next_prime(10 ** 9)
        q = next_prime(3 * 10 ** 9)
        n = p * q
        factor = attacks.pollard_rho(n, seed=2, constant=1,
                                     max_iterations=5000000)
        self.assertIn(factor, (p, q))
        self.assertEqual(factor * (n // factor), n)

    def test_engine_rsa_end_to_end(self):
        p = next_prime(10 ** 9)
        q = next_prime(3 * 10 ** 9)
        assumption = cli.load_assumption(spec=json.dumps({
            "type": "rsa-factor", "n": str(p * q)}))
        with tempfile.TemporaryDirectory() as tmp:
            result = engine.run_rsa(
                assumption, workers=2, seconds=30,
                checkpoint_path=os.path.join(tmp, "cp.json"),
                rho_rate_hint=1000000)
        self.assertTrue(result["found"])
        self.assertTrue(result["verified"])
        self.assertEqual(int(result["p"]) * int(result["q"]), p * q)


class TestXorKey(unittest.TestCase):
    def test_recovers_known_key(self):
        plaintext = (
            b"The history of secret writing is a history of patience. "
            b"Every cipher in this book was once trusted by someone who "
            b"believed that a clever arrangement of letters could keep a "
            b"message safe from every reader but one. Time and method "
            b"have answered each of them in turn, and the lesson repeats "
            b"itself in every generation: a system must remain secure "
            b"even when everything about it except the key is known. "
            b"That principle, stated plainly, is the whole of the art. "
            b"Frequency, patience, and careful counting do the rest, "
            b"and they have never yet failed a reader willing to work."
        )
        key = b"SECRETKEY"
        ciphertext = bytes(b ^ key[i % len(key)]
                           for i, b in enumerate(plaintext))
        solutions = attacks.solve_xor(ciphertext, max_key_length=16)
        self.assertTrue(solutions)
        self.assertEqual(solutions[0]["key"], key)
        self.assertEqual(solutions[0]["plaintext"], plaintext)


class TestAffineRelation(unittest.TestCase):
    def _known_map(self, width, seed):
        rng = random.Random(seed)
        masks = [rng.getrandbits(width) for _ in range(width)]
        constant = rng.getrandbits(width)

        def apply(vector):
            result = constant
            for bit in range(width):
                if vector >> bit & 1:
                    result ^= masks[bit]
            return result

        return apply

    def test_solve_verify_apply(self):
        width = 32
        known = self._known_map(width, seed=1234)
        rng = random.Random(99)
        samples = []
        for _ in range(width + 8):
            x = rng.getrandbits(width)
            samples.append((x, known(x)))
        solved = attacks.solve_affine(samples, width)
        for x, y in samples:
            self.assertEqual(solved.apply(x), y)
        for _ in range(20):
            block = rng.getrandbits(width)
            self.assertEqual(solved.apply(block), known(block))

    def test_solve_width_64(self):
        width = 64
        known = self._known_map(width, seed=777)
        rng = random.Random(5)
        samples = [(x := rng.getrandbits(width), known(x))
                   for _ in range(width + 4)]
        solved = attacks.solve_affine(samples, width)
        block = rng.getrandbits(width)
        self.assertEqual(solved.apply(block), known(block))

    def test_underdetermined_refused(self):
        width = 32
        known = self._known_map(width, seed=42)
        rng = random.Random(1)
        samples = [(x := rng.getrandbits(width), known(x))
                   for _ in range(10)]
        with self.assertRaises(attacks.UnderdeterminedError):
            attacks.solve_affine(samples, width)


class TestPlanner(unittest.TestCase):
    def test_duration_parsing(self):
        self.assertEqual(planner.parse_duration("90"), 90)
        self.assertEqual(planner.parse_duration("90s"), 90)
        self.assertEqual(planner.parse_duration("10m"), 600)
        self.assertEqual(planner.parse_duration("2h"), 7200)
        self.assertEqual(planner.parse_duration("1h30m"), 5400)
        with self.assertRaises(ValueError):
            planner.parse_duration("soon")

    def test_power_mapping(self):
        self.assertEqual(planner.workers_for_power(4, 1.0), 4)
        self.assertEqual(planner.workers_for_power(4, 0.5), 2)
        self.assertEqual(planner.workers_for_power(4, 0.1), 1)
        with self.assertRaises(ValueError):
            planner.workers_for_power(4, 1.5)

    def test_refuses_infeasible_hash(self):
        assumption = cli.load_assumption(spec=json.dumps({
            "type": "hash-preimage", "algorithm": "sha256",
            "digest": hashlib.sha256(b"whatever").hexdigest(),
            "charset": "alnum", "min_length": 12, "max_length": 12,
        }))
        plan_data = planner.plan(assumption, FAKE_CENSUS, seconds=1, workers=4)
        self.assertFalse(plan_data["feasible"])
        self.assertTrue(plan_data["refusal_reason"])
        self.assertTrue(plan_data["what_would_change"])

    def test_accepts_feasible_hash(self):
        assumption = cli.load_assumption(spec=json.dumps({
            "type": "hash-preimage", "algorithm": "sha256",
            "digest": hashlib.sha256(b"abc").hexdigest(),
            "charset": "lower", "min_length": 1, "max_length": 4,
        }))
        plan_data = planner.plan(assumption, FAKE_CENSUS, seconds=600, workers=4)
        self.assertTrue(plan_data["feasible"])
        self.assertEqual(
            plan_data["strategies"][0]["success_probability"], 1.0)

    def test_refuses_huge_rsa(self):
        n = (1 << 2048) - 159
        assumption = cli.load_assumption(spec=json.dumps({
            "type": "rsa-factor", "n": str(n)}))
        plan_data = planner.plan(assumption, FAKE_CENSUS, seconds=3600, workers=4)
        self.assertFalse(plan_data["feasible"])
        self.assertIn("Pollard rho", plan_data["refusal_reason"])

    def test_refuses_underdetermined_affine(self):
        assumption = cli.load_assumption(spec=json.dumps({
            "type": "affine-relation", "width": 32,
            "samples": [["00000001", "00000002"], ["00000002", "00000003"]],
        }))
        plan_data = planner.plan(assumption, FAKE_CENSUS, seconds=60, workers=1)
        self.assertFalse(plan_data["feasible"])


class TestCensus(unittest.TestCase):
    def test_census_smoke_and_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "census.json")
            data = census_module.census(state_path=state,
                                        calibrate_seconds=0.05)
            self.assertGreaterEqual(data["cores"], 1)
            self.assertIn("present", data["gpu"])
            for algorithm in ("md5", "sha1", "sha256"):
                self.assertGreater(data["rates_per_core"][algorithm], 0)
            self.assertGreater(
                data["rates_per_core"]["pollard_rho_iterations"], 0)
            cached = census_module.census(state_path=state,
                                          calibrate_seconds=0.05)
            self.assertIn("cached", cached["calibration"])
            self.assertEqual(cached["rates_per_core"], data["rates_per_core"])


class TestCli(unittest.TestCase):
    def test_plan_refusal_exit_code(self):
        spec = json.dumps({
            "type": "hash-preimage", "algorithm": "sha256",
            "digest": hashlib.sha256(b"whatever").hexdigest(),
            "charset": "alnum", "min_length": 12, "max_length": 12,
        })
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "census.json")
            census_module.census(state_path=state, calibrate_seconds=0.05)
            out = io.StringIO()
            with redirect_stdout(out):
                code = cli.main(["plan", "--spec", spec, "--time", "1s",
                                 "--state", state])
            self.assertEqual(code, 2)
            self.assertIn("refused", out.getvalue())

    def test_attack_xor_via_cli(self):
        plaintext = (b"meet me at the old bridge when the moon is up "
                     b"and bring the ledger with you, we have much to "
                     b"discuss before the others arrive in the morning")
        key = b"lemon"
        ciphertext = bytes(b ^ key[i % len(key)]
                           for i, b in enumerate(plaintext))
        spec = json.dumps({"type": "xor-key",
                           "ciphertext_hex": ciphertext.hex(),
                           "max_key_length": 12})
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "census.json")
            census_module.census(state_path=state, calibrate_seconds=0.05)
            out = io.StringIO()
            with redirect_stdout(out):
                code = cli.main(["attack", "--spec", spec, "--time", "1m",
                                 "--state", state,
                                 "--checkpoint", os.path.join(tmp, "cp.json")])
            self.assertEqual(code, 0)
            self.assertIn("lemon", out.getvalue())


if __name__ == "__main__":
    unittest.main()
