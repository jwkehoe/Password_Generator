#!/usr/bin/env python3
# =============================================================================
# File:        pasgen.py
# Author:      John Kehoe & Kate Stewart
# Version:     1.3.2
# Created:     2025-12-16
#
# Purpose:
#   Generate human-friendly passwords using word pools and tailored preset
#   patterns, with deterministic modes and entropy estimation.
#
# Design Contracts:
#   - Determinism:
#       * With --seed, output is deterministic for identical inputs.
#       * Without --seed, output is unpredictable.
#   - Side effects:
#       * Reads JSON word-list files from DATA_DIR.
#       * Writes to stdout only.
#   - Security posture:
#       * Entropy is an estimate based on combinatorics, not a cryptographic proof.
#
# =============================================================================
# Copyright (c) 2025 Exotic Problems LLC
# License: GPL-2.0-only (https://www.gnu.org/licenses/old-licenses/gpl-2.0.en.html)
# Change log:
#   1.3.2:
#     - Dropped the PyInstaller bundle and helper binary (it was too slow) so only the supported Nuitka workflow remains.
"""pasgen — six-option password generator with curated textual pools.

Generated passwords are intended to be stored hashed (SHA-256) with
at least 4096 iterations.  Entropy numbers already include the 4096×
work factor (≈12 extra bits), and crack-time estimates mirror the same cost.

Usage:
  python3 pasgen.py [--option {1,2,3,4,5,6}] [--digits N] [--count M] [--seed HEX]

Available presets:
  1: Noun#-Adjective (default). Inline digits follow the noun; both words are ≥7 letters.
  2: Verb#-Adverb. 7+ letters per word, digits inline after the verb.
  3: Word#-Word-Word (fast triple-word pattern with digits inline after the first word).
  4: Noun#-Adjective-Verb-Adverb. Four parts with digits inserted between the noun and adjective.
  5: DoD style Word1-Word2-##. Combines two DoD lexicon words with a hyphen-separated digit suffix.
  6: Word-# quick variant for fast, single-word passwords.

Use `--use-words-txt` to swap the noun/verb/adj/adv pools for the larger `Data/words.txt` corpus (still filtered to ≥7 letters).

All data is read from the `Data/` directory (standard_[noun|verb|adj|adv].json plus `dod_*` files)."""

import argparse
import json
import math
import random
import secrets
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Sequence


import sys
from pathlib import Path

def resolve_data_dir() -> Path:
    """
    Resolve the Data/ directory for both source and bundled execution.
    """
    if getattr(sys, "frozen", False):
        # PyInstaller / Nuitka onefile extraction dir
        return Path(sys._MEIPASS) / "Data"
    return Path(__file__).resolve().parent / "Data"

DATA_DIR = resolve_data_dir()
STANDARD_FILES = {
    "noun": "standard_nouns.json",
    "verb": "standard_verbs.json",
    "adj": "standard_adjectives.json",
    "adv": "standard_adverbs.json",
}
DOD_FILES = {
    "adj": "dod_adjectives.json",
    "noun": "dod_nouns.json",
    "terrain": "dod_terrain.json",
}
WORDS_TXT_PATH = DATA_DIR / "words.txt"

DEFAULT_DIGITS = 2
MIN_LENGTH_STANDARD = 7
DO_RANGE = "0123456789"

OPTION_ALIASES = {
    "1": "option1",
    "2": "option2",
    "3": "option3",
    "4": "option4",
    "5": "option5",
    "6": "option6",
}

OPTIONS_DESCRIPTION = {
    "1": "Noun#-Adjective (default, 7+ letters for both words).",
    "2": "Verb#-Adverb (7+ letters each).",
    "3": "Word#-Word-Word (fast triple-word pattern with digits inline).",
    "4": "Noun#-Adjective-Verb-Adverb (each word 7+ letters).",
    "5": "DoD style Word1-Word2-## with two DoD words plus digits.",
    "6": "Quick Word-# (single noun followed by digits).",
}

OPTION_LAYOUTS = {
    "option1": ["noun", "adj"],
    "option2": ["verb", "adv"],
    "option3": ["noun", "adj", "verb"],
    "option4": ["noun", "adj", "verb", "adv"],
    "option5": ["dod_adj", "dod_noun"],
    "option6": ["noun"],
}

HASH_ITERATIONS = 4096
ATTACK_SPEEDS = [
    ("Online throttled (1K/s)", 1_000, False),
    ("Online fast (100K/s)", 100_000, False),
    ("Offline bcrypt (10K/s)", 10_000, True),
    ("Offline MD5+GPU (10B/s)", 10_000_000_000, True),
    ("State actor (1T/s)", 1_000_000_000_000, True),
]

_words_txt_cache: List[str] = []


def load_words_txt(min_length: int) -> List[str]:
    """Load lines from Data/words.txt and enforce minimum length."""
    global _words_txt_cache
    if _words_txt_cache:
        return [word for word in _words_txt_cache if len(word) >= min_length]
    if not WORDS_TXT_PATH.exists():
        raise FileNotFoundError(f"word list {WORDS_TXT_PATH} not found")
    words: List[str] = []
    with open(WORDS_TXT_PATH, encoding="utf-8") as handle:
        for line in handle:
            candidate = line.strip().capitalize()
            if len(candidate) >= min_length:
                words.append(candidate)
    if not words:
        raise ValueError("words.txt contains no entries with the requested minimum length")
    _words_txt_cache = words
    return words


def compute_entropy(layout: Sequence[str], digits: int, pools: Dict[str, List[str]]) -> float:
    """Estimate entropy from pool sizes, digits, and the hashing iterations."""
    pool_entropy = sum(math.log2(len(pools[cat])) for cat in layout)
    digit_entropy = digits * math.log2(10) if digits > 0 else 0.0
    hash_entropy = math.log2(HASH_ITERATIONS) if HASH_ITERATIONS > 0 else 0.0
    return pool_entropy + digit_entropy + hash_entropy


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds * 1000:.1f} ms"
    units = [
        (60, "seconds"),
        (60, "minutes"),
        (24, "hours"),
        (365, "days"),
        (10, "years"),
    ]
    value = seconds
    for scale, label in units:
        if value < scale:
            return f"{value:.1f} {label}"
        value /= scale
    return f"{value:.1f} decades"


def estimate_crack_times(entropy: float) -> List[str]:
    """Return formatted estimates for every attack speed."""
    results = []
    for label, rate, slows in ATTACK_SPEEDS:
        effective_rate = rate / HASH_ITERATIONS if slows else rate
        seconds = (2 ** entropy) / effective_rate
        extra = f" (includes {HASH_ITERATIONS} hashing iterations)" if slows else ""
        results.append(f"{label}: {format_duration(seconds)}{extra}")
    return results


def load_words(path: Path) -> List[str]:
    """Read a JSON wordlist and return capitalized words."""
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    entries = data.get("words") or []
    words = [entry.get("word", "").strip() for entry in entries if entry.get("word")]
    return [w.capitalize() for w in words]


def load_standard_pool(category: str, minimum_length: int) -> List[str]:
    """Return words of at least `minimum_length` from the standard pool."""
    filename = STANDARD_FILES[category]
    path = DATA_DIR / filename
    words = load_words(path)
    return [w for w in words if len(w) >= minimum_length]


def load_dod_pool(category: str) -> List[str]:
    """Pull the DoD vocabulary list for the requested category."""
    filename = DOD_FILES[category]
    path = DATA_DIR / filename
    return load_words(path)


def digits_str(rng: random.Random, count: int) -> str:
    return "".join(rng.choice(DO_RANGE) for _ in range(count))


def option1_gen(rng: random.Random, digits: int, pools: Dict[str, List[str]]) -> str:
    """Return `Noun#-Adjective` with digits inline after the noun."""
    noun = rng.choice(pools["noun"])
    adjective = rng.choice(pools["adj"])
    return f"{noun}{digits_str(rng, digits)}-{adjective}"


def option2_gen(rng: random.Random, digits: int, pools: Dict[str, List[str]]) -> str:
    """Return `Verb#-Adverb` with digits inline after the verb."""
    verb = rng.choice(pools["verb"])
    adverb = rng.choice(pools["adv"])
    return f"{verb}{digits_str(rng, digits)}-{adverb}"


def option3_gen(rng: random.Random, digits: int, pools: Dict[str, List[str]]) -> str:
    """Return `Word#-Word-Word` with digits inline after the first word."""
    first = rng.choice(pools["noun"])
    second = rng.choice(pools["adj"])
    third = rng.choice(pools["verb"])
    return f"{first}{digits_str(rng, digits)}-{second}-{third}"


def option4_gen(rng: random.Random, digits: int, pools: Dict[str, List[str]]) -> str:
    """Return `Noun#-Adjective-Verb-Adverb` with digits after the noun."""
    noun = rng.choice(pools["noun"])
    adjective = rng.choice(pools["adj"])
    verb = rng.choice(pools["verb"])
    adverb = rng.choice(pools["adv"])
    return f"{noun}{digits_str(rng, digits)}-{adjective}-{verb}-{adverb}"


def option5_gen(rng: random.Random, digits: int, pools: Dict[str, List[str]]) -> str:
    """Return DoD-style `Word1-Word2-##` with hyphen-separated digits."""
    word1 = rng.choice(pools["dod_adj"])
    word2 = rng.choice(pools["dod_noun"])
    return f"{word1}-{word2}-{digits_str(rng, digits)}"


def option6_gen(rng: random.Random, digits: int, pools: Dict[str, List[str]]) -> str:
    """Provide a quick `Word-#` password with a single noun plus digits."""
    word = rng.choice(pools["noun"])
    return f"{word}-{digits_str(rng, digits)}"


def build_pools(min_length: int, use_words_txt: bool = False) -> Dict[str, List[str]]:
    """Return every required pool (standard and DoD) filtered by `min_length`."""
    pools: Dict[str, List[str]] = {
        "noun": load_standard_pool("noun", min_length),
        "verb": load_standard_pool("verb", min_length),
        "adj": load_standard_pool("adj", min_length),
        "adv": load_standard_pool("adv", min_length),
        "dod_adj": load_dod_pool("adj"),
        "dod_noun": load_dod_pool("noun"),
    }
    if use_words_txt:
        raw = load_words_txt(min_length)
        for key in ("noun", "verb", "adj", "adv"):
            pools[key] = raw
    return pools
    return pools


def option_dispatch(option: str) -> Callable[[random.Random, int, Dict[str, List[str]]], str]:
    """Return the generator corresponding to a numeric option alias."""
    mapping: Dict[str, Callable[[random.Random, int, Dict[str, List[str]]], str]] = {
        "option1": lambda rng, digits, pools: option1_gen(rng, digits, pools),
        "option2": lambda rng, digits, pools: option2_gen(rng, digits, pools),
        "option3": lambda rng, digits, pools: option3_gen(rng, digits, pools),
        "option4": lambda rng, digits, pools: option4_gen(rng, digits, pools),
        "option5": lambda rng, digits, pools: option5_gen(rng, digits, pools),
        "option6": lambda rng, digits, pools: option6_gen(rng, digits, pools),
    }
    return mapping[option]


def resolve_rng(seed: str | None) -> random.Random:
    """Seed a deterministic RNG if `seed` is provided; otherwise use randomness."""
    if seed:
        seed_int = int(seed, 16)
        return random.Random(seed_int)
    return random.Random(secrets.randbelow(1 << 64))


def main() -> None:
    """Parse CLI flags, describe presets, and emit passwords."""
    parser = argparse.ArgumentParser(
        description="Four-option word-based password generator.",
        epilog="Options:\n" + "\n".join(f"  {key}: {desc}" for key, desc in OPTIONS_DESCRIPTION.items()),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--option",
        choices=list(OPTION_ALIASES.keys()),
        default="1",
        help="Select one of the four exclusive patterns by number.",
    )
    parser.add_argument("--digits", type=int, default=DEFAULT_DIGITS, help="Number of digits to inject.")
    parser.add_argument("--count", type=int, default=1, help="How many passwords to emit.")
    parser.add_argument("--seed", help="Hex digits to drive deterministic output.")
    parser.add_argument(
        "--use-words-txt",
        action="store_true",
        help="Replace standard noun/verb/adj/adv pools with Data/words.txt (>=7 letters).",
    )
    parser.add_argument(
        "--print-data-dir",
        action="store_true",
        help="Print the resolved Data directory and exit.",
    )
    args = parser.parse_args()

    if args.print_data_dir:
        print(f"Data directory: {DATA_DIR}")
        return

    pools = build_pools(min_length=MIN_LENGTH_STANDARD, use_words_txt=args.use_words_txt)
    rng = resolve_rng(args.seed)
    selected_alias = OPTION_ALIASES[args.option]
    generator = option_dispatch(selected_alias)
    layout = OPTION_LAYOUTS[selected_alias]
    entropy = compute_entropy(layout, args.digits, pools)
    crack_estimates = estimate_crack_times(entropy)

    print("Available options:")
    for key, desc in OPTIONS_DESCRIPTION.items():
        print(f"  {key}: {desc}")
    print(f"Selected option: {args.option} ({OPTIONS_DESCRIPTION[args.option]})")
    if args.use_words_txt:
        print("Using words from Data/words.txt for the standard pools.")

    for idx in range(1, args.count + 1):
        password = generator(rng, args.digits, pools)
        print(f"[{idx}] {password}")

    print(f"\nEstimated entropy: {entropy:.1f} bits")
    print("Crack time estimates:")
    for entry in crack_estimates:
        print(f"  {entry}")


if __name__ == "__main__":
    main()
