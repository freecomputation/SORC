# SORC

SORC is the Self-Orchestrating Research Cryptanalyzer, a software cryptology cracking agent. It configures itself from the hardware it starts on, takes a cryptography assumption from the operator together with a power parameter and an allotment of time, plans the attack against measured rates from that same hardware, and runs its engine in multiple parallels under tight control. The planner is the heart of the design. Most cracking tools assume the attack and grind. SORC assumes the budget and reasons backward to the attack, and when the assumption cannot fall inside the allotment on the hardware at hand, it says so plainly and states what would change that.

SORC is written in Python 3 using only the standard library. It runs straight from a clone with no installation step. The launcher at the repository root may need its executable bit set once after cloning, and running it through the interpreter works either way. Installing the package provides the same command on the path.

```bash
chmod +x sorc
./sorc census
python3 sorc census
pip install .
sorc census
```

## The census

The census reads the machine the process woke up on. It reports the operating system, the CPU model and core count, memory, instruction set features where the operating system exposes them, and GPU presence probed through vendor tools when they exist. Absence is reported as absence and nothing is invented. The census then calibrates by measuring real work on the machine, full candidate generation plus hashing for each supported digest and Pollard rho iterations against a large modulus. Calibration results are cached in a state file so later runs reuse them, and the `--refresh` flag measures again. Every rate the planner quotes traces back to this measurement.

## Assumptions

An assumption is a JSON file describing the target. The `examples` directory holds one working assumption of each type. A hash preimage assumption names the algorithm, the digest, and either a charset with a length range or a wordlist file. Named charsets are lower, upper, digits, alpha, alnum, printable, and hex, and any other string is taken as a literal set of characters.

```json
{
  "type": "hash-preimage",
  "algorithm": "sha256",
  "digest": "748cd4c53d0bd1242d8121a4ba0b0ce1728bb66880d8b15de9f2aa2c3f2889ff",
  "charset": "lower",
  "min_length": 4,
  "max_length": 4
}
```

An RSA factor assumption carries the modulus as a decimal string. The engine tries trial division by small primes first, then a Fermat search for close primes inside a bounded slice of the allotment, then Pollard rho with parallel variants for the remaining time. A factor is reported only after verification that p times q equals n.

```json
{
  "type": "rsa-factor",
  "n": "1000000004092000000158067"
}
```

A repeating key XOR assumption carries the ciphertext as hex or as a file path, with an optional maximum key length. Key length candidates are ranked by normalized Hamming distance and index of coincidence, each key column is solved by frequency analysis against English, and the report gives the recovered key with its scored plaintext. The snippet below is abbreviated, and the full runnable assumption is in the examples directory.

```json
{
  "type": "xor-key",
  "ciphertext_hex": "1b3a26682933362d3d31682c33373b37",
  "max_key_length": 16
}
```

An affine relation assumption carries sample input and output pairs as hex strings at a stated bit width, plus blocks to transform. SORC solves for the affine map over GF(2) by Gaussian elimination, verifies that the map reproduces every sample, and applies it to the supplied blocks. When the samples do not span the input space the map is not determined, and SORC refuses rather than guess. The snippet below shows the shape only, since a determined map at width 32 needs at least 33 independent samples, and the full runnable assumption is in the examples directory.

```json
{
  "type": "affine-relation",
  "width": 32,
  "samples": [["acaf7aba", "646ca3d2"], ["2e364a35", "e861ad58"]],
  "blocks": ["deadbeef"]
}
```

## Planning and attacking

The `plan` command estimates an assumption without running anything. It ranks the applicable strategies by success probability inside the allotment, using the calibrated rates, the worker count derived from the power parameter, and arithmetic on the assumption itself. The `attack` command plans first, prints the plan, and then runs the engine. When the planner refuses, the attack does not run unless the operator passes `--force` as a deliberate override.

```bash
./sorc plan --assumption examples/hash-preimage.json --time 10m --power 0.5
./sorc attack --assumption examples/hash-preimage.json --time 10m
./sorc attack --assumption examples/rsa-factor.json --time 2m --workers 4
./sorc attack --assumption examples/xor-key.json --time 1m
./sorc attack --assumption examples/affine-relation.json --time 1m
```

The example assumptions have known answers, so a first run can be checked. The hash example recovers the preimage sorc. The RSA example factors into primes near one trillion with a gap of about four thousand, which Fermat settles quickly. The XOR example recovers the key ORCHARD. The affine example maps the block deadbeef to ba1d3a6b.

## Control

The operator controls the run through flags and an optional JSON config file carrying defaults for time, power, workers, and checkpoint path. The `--time` flag sets the allotment and accepts values such as 90s, 10m, 2h, and 1h30m. The `--power` flag takes a fraction of the machine and maps it to a worker count, and `--workers` overrides it directly. The `--json` flag switches output to machine-readable form. Progress during a search is reported as coverage percent, observed rate, and estimated time remaining.

State is checkpointed to a JSON file after every wave of work. A run that reaches its allotment stops cleanly with state saved, and an interrupt with SIGINT checkpoints instead of dying. Running the same assumption again resumes from the checkpoint rather than starting over. The default checkpoint lives in the user cache directory under a name derived from the assumption, and `--checkpoint` sets the path explicitly.

## Honest limits of version 0.1

SORC runs on CPU only. A GPU is detected and reported by the census, but no attack uses it yet. Hash search runs at Python speed, hundreds of thousands of candidates per second per core on typical hardware, so it is suited to short preimages, wordlists, and teaching the economics of search rather than to breaking real password hashes. The planner assumes the preimage is uniformly placed in the keyspace, that RSA primes are balanced when it estimates Pollard rho, and that worker throughput scales linearly with worker count. Those assumptions are stated in every plan so the operator can judge them. Pollard rho reaches moduli of roughly sixty to seventy bits inside minutes on ordinary hardware and nothing like production RSA sizes, and the planner refuses those instead of pretending otherwise. XOR recovery assumes English plaintext and needs ciphertext long enough against the key length for frequency analysis to speak clearly. The affine solver needs samples whose input differences span the full width, and it refuses with the rank achieved when they do not.

## Tests

The test suite carries known-answer vectors for every attack, a planner refusal test, a checkpoint and resume test, and a census smoke test. It runs with the standard library test runner from the repository root.

```bash
python3 -m unittest discover -s tests
```

## License

SORC is licensed under the GNU Affero General Public License version 3. The full text is in the LICENSE file.
