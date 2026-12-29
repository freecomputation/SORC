"""Hardware census and calibration for SORC.

The census reads the machine the process woke up on: operating system,
CPU model and core count, memory, instruction set features where the
operating system exposes them, and GPU presence probed through vendor
tools when they exist. Absence is reported as absence. Nothing is
invented.

Calibration measures real work on this machine: full candidate
generation plus hashing for each supported digest, and Pollard rho
iterations against a large modulus. The planner uses these measured
rates, so its estimates are grounded in the hardware at hand rather
than in assumed figures. Calibration results are cached in a state
file so later runs reuse them.
"""

import hashlib
import json
import os
import platform
import shutil
import subprocess
import time

from . import attacks

DEFAULT_STATE_PATH = os.path.join(
    os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"),
    "sorc",
    "census.json",
)


def _cpu_info():
    model = platform.processor() or "unknown"
    features = []
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("model name"):
                    model = line.split(":", 1)[1].strip()
                if line.startswith("flags") and not features:
                    flags = line.split(":", 1)[1].split()
                    wanted = (
                        "avx", "avx2", "avx512f", "sse4_1", "sse4_2",
                        "sha_ni", "aes", "bmi1", "bmi2", "popcnt",
                    )
                    features = [f for f in flags if f in wanted]
                if model not in ("", "unknown") and features:
                    break
    except OSError:
        pass
    return model, features


def _memory_bytes():
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        return None


def _gpu_probe():
    """Probe for a GPU through vendor tools. Report absence honestly."""
    nvidia = shutil.which("nvidia-smi")
    if nvidia:
        try:
            out = subprocess.run(
                [nvidia, "--query-gpu=name", "--format=csv,noheader"],
                capture_output=True, text=True, timeout=5,
            )
            names = [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]
            if out.returncode == 0 and names:
                return {"present": True, "detail": "; ".join(names),
                        "usable_by_sorc": False,
                        "note": "detected, but SORC v0.1 runs on CPU only"}
        except (OSError, subprocess.TimeoutExpired):
            pass
    rocm = shutil.which("rocm-smi")
    if rocm:
        try:
            out = subprocess.run(
                [rocm, "--showproductname"],
                capture_output=True, text=True, timeout=5,
            )
            if out.returncode == 0 and out.stdout.strip():
                return {"present": True, "detail": out.stdout.strip().splitlines()[-1],
                        "usable_by_sorc": False,
                        "note": "detected, but SORC v0.1 runs on CPU only"}
        except (OSError, subprocess.TimeoutExpired):
            pass
    return {"present": False,
            "detail": "no nvidia-smi or rocm-smi found on PATH",
            "usable_by_sorc": False,
            "note": "no GPU detected; SORC v0.1 runs on CPU only"}


def _calibrate_hash(algorithm, seconds):
    """Measure candidate generation plus hashing throughput per core."""
    charset = attacks.CHARSETS["lower"]
    digest = hashlib.new(algorithm, b"sorc-calibration-target").digest()
    started = time.perf_counter()
    deadline = started + seconds
    count = 0
    index = 0
    batch = 5000
    while True:
        attacks.hash_search_range(algorithm, digest, charset, 6, 6,
                                  index, index + batch)
        index += batch
        count += batch
        if time.perf_counter() >= deadline:
            break
    return count / (time.perf_counter() - started)


def _calibrate_rho(seconds):
    """Measure Pollard rho style modular iterations per core per second."""
    n = (1 << 255) - 19
    x = 2
    started = time.perf_counter()
    deadline = started + seconds
    count = 0
    batch = 5000
    while True:
        for _ in range(batch):
            x = (x * x + 1) % n
        count += batch
        if time.perf_counter() >= deadline:
            break
    return count / (time.perf_counter() - started)


def calibrate(seconds_per_measure=0.3):
    rates = {}
    for algorithm in ("md5", "sha1", "sha256"):
        rates[algorithm] = _calibrate_hash(algorithm, seconds_per_measure)
    rates["pollard_rho_iterations"] = _calibrate_rho(seconds_per_measure)
    return rates


def census(state_path=None, refresh=False, calibrate_seconds=0.3):
    """Return the census as a dict, calibrating or reusing the cache."""
    state_path = state_path or DEFAULT_STATE_PATH
    model, features = _cpu_info()
    result = {
        "os": platform.system(),
        "os_release": platform.release(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "cpu_model": model,
        "cpu_features": features,
        "cores": os.cpu_count() or 1,
        "memory_bytes": _memory_bytes(),
        "gpu": _gpu_probe(),
    }
    cached = None
    if not refresh:
        try:
            with open(state_path, "r", encoding="utf-8") as fh:
                cached = json.load(fh)
        except (OSError, ValueError):
            cached = None
    if cached and cached.get("cores") == result["cores"] and "rates" in cached:
        result["rates_per_core"] = cached["rates"]
        result["calibration"] = "cached from " + str(cached.get("measured_at", "earlier run"))
    else:
        rates = calibrate(calibrate_seconds)
        result["rates_per_core"] = rates
        result["calibration"] = "measured this run"
        try:
            os.makedirs(os.path.dirname(state_path), exist_ok=True)
            with open(state_path, "w", encoding="utf-8") as fh:
                json.dump({
                    "cores": result["cores"],
                    "rates": rates,
                    "measured_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                }, fh, indent=2)
        except OSError:
            result["calibration"] += " (state file could not be written)"
    result["state_path"] = state_path
    return result


def format_census(data):
    lines = []
    lines.append("Operating system: %s %s (%s), Python %s" % (
        data["os"], data["os_release"], data["architecture"], data["python"]))
    lines.append("CPU: %s" % data["cpu_model"])
    lines.append("Cores available: %d" % data["cores"])
    if data["cpu_features"]:
        lines.append("Instruction set features seen: %s" % " ".join(data["cpu_features"]))
    else:
        lines.append("Instruction set features seen: none readable on this system")
    if data["memory_bytes"]:
        lines.append("Memory: %.1f GiB" % (data["memory_bytes"] / (1024 ** 3)))
    else:
        lines.append("Memory: not readable on this system")
    gpu = data["gpu"]
    if gpu["present"]:
        lines.append("GPU: %s (%s)" % (gpu["detail"], gpu["note"]))
    else:
        lines.append("GPU: none detected (%s)" % gpu["detail"])
    lines.append("Calibration: %s" % data["calibration"])
    rates = data["rates_per_core"]
    for algorithm in ("md5", "sha1", "sha256"):
        lines.append("Measured %s search rate: %s candidates per second per core" % (
            algorithm, format(int(rates[algorithm]), ",")))
    lines.append("Measured Pollard rho rate: %s iterations per second per core" % (
        format(int(rates["pollard_rho_iterations"]), ",")))
    return "\n".join(lines)
