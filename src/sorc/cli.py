"""Command line interface for SORC.

The command is sorc. Three subcommands cover the workflow: census
reads and calibrates the machine, plan estimates an assumption under
a time allotment and power parameter without running anything, and
attack plans first and then runs the engine inside the allotment.
"""

import argparse
import json
import os
import sys

from . import census as census_module
from . import engine
from . import planner

VERSION = "0.1.0"


class AssumptionError(ValueError):
    pass


def load_assumption(path=None, spec=None):
    """Load and validate an assumption, preparing private working data."""
    if spec:
        try:
            assumption = json.loads(spec)
        except ValueError as exc:
            raise AssumptionError("invalid --spec JSON: %s" % exc)
    elif path:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                assumption = json.load(fh)
        except OSError as exc:
            raise AssumptionError("cannot read assumption file: %s" % exc)
        except ValueError as exc:
            raise AssumptionError("assumption file is not valid JSON: %s" % exc)
    else:
        raise AssumptionError("supply --assumption FILE or --spec JSON")
    if not isinstance(assumption, dict):
        raise AssumptionError("assumption must be a JSON object")
    kind = assumption.get("type")
    if kind == "hash-preimage":
        _prepare_hash(assumption)
    elif kind == "rsa-factor":
        _prepare_rsa(assumption)
    elif kind == "xor-key":
        _prepare_xor(assumption)
    elif kind == "affine-relation":
        _prepare_affine(assumption)
    else:
        raise AssumptionError(
            "assumption type must be one of hash-preimage, rsa-factor, "
            "xor-key, affine-relation; got %r" % (kind,))
    return assumption


def _prepare_hash(assumption):
    algorithm = assumption.get("algorithm", "sha256")
    if algorithm not in ("md5", "sha1", "sha256"):
        raise AssumptionError("algorithm must be md5, sha1, or sha256")
    assumption["algorithm"] = algorithm
    digest = assumption.get("digest", "")
    try:
        raw = bytes.fromhex(digest)
    except ValueError:
        raise AssumptionError("digest must be hex")
    expected = {"md5": 16, "sha1": 20, "sha256": 32}[algorithm]
    if len(raw) != expected:
        raise AssumptionError(
            "%s digest must be %d bytes, got %d" % (algorithm, expected, len(raw)))
    if assumption.get("wordlist"):
        try:
            with open(assumption["wordlist"], "r", encoding="utf-8",
                      errors="replace") as fh:
                words = [line.rstrip("\n").rstrip("\r") for line in fh]
        except OSError as exc:
            raise AssumptionError("cannot read wordlist: %s" % exc)
        assumption["_words"] = words
        assumption["_wordlist_size"] = len(words)
    else:
        if "max_length" not in assumption:
            raise AssumptionError(
                "hash-preimage needs max_length or a wordlist")
        min_length = int(assumption.get("min_length", 1))
        max_length = int(assumption["max_length"])
        if min_length < 1 or max_length < min_length:
            raise AssumptionError("length range is invalid")
        assumption["min_length"] = min_length
        assumption["max_length"] = max_length


def _prepare_rsa(assumption):
    if "n" not in assumption:
        raise AssumptionError("rsa-factor needs n")
    try:
        n = int(str(assumption["n"]), 0)
    except ValueError:
        raise AssumptionError("n must be an integer, decimal or 0x hex")
    if n < 4:
        raise AssumptionError("n is too small to factor")
    assumption["n"] = str(n)


def _prepare_xor(assumption):
    if assumption.get("ciphertext_hex"):
        try:
            ciphertext = bytes.fromhex(assumption["ciphertext_hex"])
        except ValueError:
            raise AssumptionError("ciphertext_hex must be hex")
    elif assumption.get("ciphertext_file"):
        try:
            with open(assumption["ciphertext_file"], "rb") as fh:
                ciphertext = fh.read()
        except OSError as exc:
            raise AssumptionError("cannot read ciphertext file: %s" % exc)
    else:
        raise AssumptionError("xor-key needs ciphertext_hex or ciphertext_file")
    if not ciphertext:
        raise AssumptionError("ciphertext is empty")
    assumption["_ciphertext"] = ciphertext
    assumption["_ciphertext_length"] = len(ciphertext)


def _prepare_affine(assumption):
    raw_samples = assumption.get("samples")
    if not raw_samples:
        raise AssumptionError("affine-relation needs samples")
    samples = []
    width = assumption.get("width")
    for pair in raw_samples:
        if len(pair) != 2:
            raise AssumptionError("each sample is an [input, output] pair")
        try:
            x = int(str(pair[0]), 16)
            y = int(str(pair[1]), 16)
        except ValueError:
            raise AssumptionError("sample values must be hex strings")
        samples.append((x, y))
        inferred = max(len(str(pair[0]).lstrip("0x")), len(str(pair[1]).lstrip("0x"))) * 4
        width = max(width or 0, inferred)
    if not width:
        raise AssumptionError("affine-relation needs a width")
    assumption["width"] = int(width)
    assumption["_samples"] = samples
    blocks = []
    for block in assumption.get("blocks", []):
        try:
            blocks.append(int(str(block), 16))
        except ValueError:
            raise AssumptionError("blocks must be hex strings")
    assumption["_blocks"] = blocks


def _load_config(path):
    if not path:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            config = json.load(fh)
    except OSError as exc:
        raise AssumptionError("cannot read config file: %s" % exc)
    except ValueError as exc:
        raise AssumptionError("config file is not valid JSON: %s" % exc)
    if not isinstance(config, dict):
        raise AssumptionError("config must be a JSON object")
    return config


def _resolve_run_parameters(args, config, census_data):
    seconds = planner.parse_duration(
        args.time if args.time is not None else config.get("time", "10m"))
    if args.workers is not None:
        workers = int(args.workers)
    elif "workers" in config:
        workers = int(config["workers"])
    else:
        power = args.power if args.power is not None else config.get("power", 1.0)
        workers = planner.workers_for_power(census_data["cores"], float(power))
    if workers < 1:
        raise AssumptionError("workers must be at least 1")
    checkpoint = args.checkpoint or config.get("checkpoint")
    return seconds, workers, checkpoint


def _default_checkpoint(assumption):
    directory = os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"),
        "sorc")
    return os.path.join(directory, "checkpoint-%s.json"
                        % engine.fingerprint(assumption)[:16])


def _progress_printer(json_mode):
    def report(update):
        if json_mode:
            return
        if "phase" in update:
            print("%s (%.1f seconds elapsed)"
                  % (update["phase"], update["elapsed_seconds"]), flush=True)
            return
        eta = update.get("eta_seconds")
        eta_text = planner.format_duration(eta) if eta is not None else "unknown"
        print("Coverage %.2f percent, %s of %s searched, rate %s per "
              "second, ETA %s" % (
                  update["coverage"] * 100,
                  format(update["searched"], ","),
                  format(update["total"], ","),
                  format(int(update["rate"]), ","),
                  eta_text), flush=True)
    return report


def _format_result(assumption, result):
    kind = assumption["type"]
    lines = []
    if kind == "hash-preimage":
        if result["found"]:
            lines.append("Preimage found: %s" % result["candidate"])
        else:
            lines.append("No preimage found. %s" % result["stopped_reason"].capitalize())
        lines.append("Searched %s of %s candidates, coverage %.2f percent, "
                     "in %s at %s candidates per second." % (
                         format(result["searched"], ","),
                         format(result["total"], ","),
                         result["coverage"] * 100,
                         planner.format_duration(result["elapsed_seconds"]),
                         format(int(result["rate"]), ",")))
    elif kind == "rsa-factor":
        if result["found"]:
            lines.append("Factored by %s. p = %s" % (result["method"], result["p"]))
            lines.append("q = %s" % result["q"])
            lines.append("Verified: p times q equals n.")
        else:
            lines.append("Not factored. %s after %s." % (
                result["stopped_reason"].capitalize(),
                planner.format_duration(result["elapsed_seconds"])))
    elif kind == "xor-key":
        for candidate in result["candidates"]:
            lines.append("Key %r (hex %s, length %d, score %.3f): %s" % (
                candidate["key_text"], candidate["key_hex"],
                candidate["key_length"], candidate["score"],
                candidate["plaintext"][:200]))
    elif kind == "affine-relation":
        lines.append("Affine map solved at width %d and verified against "
                     "all %d samples." % (result["width"],
                                          result["samples_verified"]))
        for block, output in zip(assumption.get("blocks", []),
                                 result["outputs_hex"]):
            lines.append("Block %s maps to %s" % (block, output))
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="sorc",
        description="SORC, the Self-Orchestrating Research Cryptanalyzer. "
                    "It configures itself from the hardware it starts on "
                    "and attacks a stated cryptography assumption inside "
                    "a power parameter and a time allotment.")
    parser.add_argument("--version", action="version",
                        version="sorc " + VERSION)
    sub = parser.add_subparsers(dest="command", required=True)

    census_parser = sub.add_parser(
        "census", help="read and calibrate this machine")
    census_parser.add_argument("--refresh", action="store_true",
                               help="recalibrate instead of reusing the cache")
    census_parser.add_argument("--state", default=None,
                               help="calibration state file path")
    census_parser.add_argument("--json", action="store_true",
                               help="machine-readable output")

    for name, help_text in (
            ("plan", "estimate an assumption without running it"),
            ("attack", "plan, then run the engine inside the allotment")):
        sub_parser = sub.add_parser(name, help=help_text)
        sub_parser.add_argument("--assumption", default=None,
                                help="path to an assumption JSON file")
        sub_parser.add_argument("--spec", default=None,
                                help="assumption as an inline JSON string")
        sub_parser.add_argument("--time", default=None,
                                help="time allotment, such as 90s, 10m, 2h "
                                     "(default 10m)")
        sub_parser.add_argument("--power", type=float, default=None,
                                help="fraction of the machine to use, in "
                                     "(0, 1] (default 1.0)")
        sub_parser.add_argument("--workers", type=int, default=None,
                                help="worker count, overriding --power")
        sub_parser.add_argument("--checkpoint", default=None,
                                help="checkpoint file path")
        sub_parser.add_argument("--config", default=None,
                                help="JSON config file with time, power, "
                                     "workers, and checkpoint defaults")
        sub_parser.add_argument("--state", default=None,
                                help="calibration state file path")
        sub_parser.add_argument("--json", action="store_true",
                               help="machine-readable output")
        if name == "attack":
            sub_parser.add_argument(
                "--force", action="store_true",
                help="run even when the planner refuses, as a deliberate "
                     "override")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "census":
            data = census_module.census(state_path=args.state,
                                        refresh=args.refresh)
            if args.json:
                print(json.dumps(data, indent=2))
            else:
                print(census_module.format_census(data))
            return 0

        config = _load_config(args.config)
        assumption = load_assumption(path=args.assumption, spec=args.spec)
        data = census_module.census(state_path=args.state)
        seconds, workers, checkpoint = _resolve_run_parameters(
            args, config, data)
        plan_data = planner.plan(assumption, data, seconds, workers)

        if args.command == "plan":
            if args.json:
                print(json.dumps(plan_data, indent=2))
            else:
                print(planner.format_plan(plan_data))
            return 0 if plan_data["feasible"] else 2

        if not args.json:
            print(planner.format_plan(plan_data))
        if not plan_data["feasible"] and not args.force:
            if args.json:
                print(json.dumps({"plan": plan_data, "result": None},
                                 indent=2))
            return 2
        if checkpoint is None:
            checkpoint = _default_checkpoint(assumption)
        result = engine.run_attack(
            assumption, workers, seconds, checkpoint_path=checkpoint,
            progress=_progress_printer(args.json), census_data=data)
        if args.json:
            print(json.dumps({"plan": plan_data, "result": result}, indent=2))
        else:
            print(_format_result(assumption, result))
        return 0 if result.get("found") else 3
    except AssumptionError as exc:
        print("sorc: %s" % exc, file=sys.stderr)
        return 1
    except ValueError as exc:
        print("sorc: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
