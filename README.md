# pasgen — Six-option password generator

**Repository:** [jwkehoe/Password_Generator](https://github.com/jwkehoe/Password_Generator)

`pasgen.py` is a minimal, self-contained utility that exposes **exactly six** password styles, each backed by curated word lists in `Data/`. Option 1 is the default and the CLI always explains what the presets do before printing passwords.

## Word sources

- **Standard words (all ≥7 letters)** are loaded from the json files in `Data/`:
  - `standard_nouns.json`
  - `standard_verbs.json`
  - `standard_adjectives.json`
  - `standard_adverbs.json`
- **DoD lists** come from:
  - `dod_adjectives.json`
  - `dod_nouns.json`
  - `dod_terrain.json`

The generator capitalizes every word it draws and filters the standard pools so that only words with the configured minimum length (7 letters by default) are used.

## Options

Every run outputs a short summary of the options, and users choose one of the presets by number:

| Option | Pattern | Notes |
|--------|---------|-------|
| `1` (default) | `Noun#-Adjective` | Two rare nouns/adjectives, digits inline after the noun, both words ≥7 letters. |
| `2` | `Verb#-Adverb` | Verb/adverb pair, digits inline after the verb. |
| `3` | `Word#-Word-Word` | Triple-word pattern with digits inline after the first word. |
| `4` | `Noun#-Adjective-Verb-Adverb` | Four-part phrase with digits immediately after the first noun. |
| `5` | `Word1-Word2-##` | DoD-style two-word phrase followed by digits separated by `-`. |
| `6` | `Word-#` | Quick single noun plus digits; minimal but fast. |

## Usage

```bash
python3 pasgen.py --count 10
python3 pasgen.py --option 2 --digits 3
python3 pasgen.py --option 4 --count 5 --seed a1b2c3d4
python3 pasgen.py --use-words-txt --count 5
python3 pasgen.py --option 6 --count 3
```

Command-line flags:

- `--option {1,2,3,4,5,6}`: selects the preset; `1` is the default.
- `--digits`: how many digits to append/inline (default: 2).
- `--count`: how many passwords to emit per run (default: 1).
- `--seed`: hexadecimal seed to drive deterministic output (`random.Random` is seeded when provided).
- `--use-words-txt`: swap the standard noun/verb/adj/adv pools for the larger `Data/words.txt` list (still filtered to ≥7 letters).

Each invocation prints the preset descriptions, the active preset, and the requested number of passwords.

## Crack-time context

- `Online throttled (1K/s)` and `Online fast (100K/s)` cover rate-limited versus full-speed API or web logins.
- `Offline bcrypt (10K/s)` models a stolen bcrypt hash attacked with CPU/GPU resources; bcrypt deliberately slows each attempt.
- `Offline MD5+GPU (10B/s)` assumes a GPU cluster running fast MD5 kernels (e.g., Hashcat); because the stored passwords are salted SHA-256 with 4096 iterations, each guess multiplies the calculation cost, so the table quotes reduced effective rates.
- `State actor (1T/s)` is an upper bound for nation-state-capable setups using many ASICs/FPGAs and massive infrastructure.

## Notes

- All data is read from the `Data/` directory; no external downloads are required once the repo is cloned.
- The script enforces the ≥7-letter rule on the standard pools so the adjectives/adverbs used in options 1-3 are consistently lengthy.
- To change patterns or add more presets, edit `pasgen.py`’s generators and update the option descriptions instead of introducing a general-purpose entropy calculator.
- Generated passwords are intended to be stored as SHA-256 digests (4096 iterations); entropy estimates already include that work factor (~12 bits).

## Packaging

The PyInstaller distribution was removed because its first-response latency exceeded the desired threshold; only the Nuitka standalone bundle remains actively supported.

```bash
python3 -m nuitka --standalone --output-dir=build_nuitka --include-data-dir=Data=Data pasgen.py
```

Nuitka compiles `pasgen.py` to C and links in the standard library, producing a standalone directory (`pasgen-nuitka.dist/`) that bundles the `Data/` contents plus any required shared libraries. A lightweight wrapper at `pasgen-nuitka` is provided so you can run `./pasgen-nuitka` instead of digging inside the dist folder, and you can still inspect `pasgen-nuitka.dist/pasgen.bin` directly. Limitations: the build relies on clang/`scons`, produces a directory rather than a single file, and is only tested here on macOS 11+ (arm64); rebuild the dist whenever dependencies or `pasgen.py` change.

## License

`pasgen.py` and the accompanying files are Copyright (c) 2025 Exotic Problems LLC and distributed under the GNU General Public License version 2 only. The full license text is in `LICENSE`.
