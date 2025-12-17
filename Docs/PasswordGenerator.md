# pasgen — Password Generator Specification

## Overview

`pasgen.py` is a streamlined CLI that exposes six exclusive password patterns curated from the `Data/` word lists. It assumes every generated password will be stored as a salted SHA-256 hash with 4,096 iterations, so entropy calculations and crack-time estimates already include that work factor.

## Word Sources

- `Data/standard_nouns.json`, `standard_verbs.json`, `standard_adjectives.json`, `standard_adverbs.json`: freeze the 7+ letter English vocabulary used for most presets.
- `Data/dod_adjectives.json` and `dod_nouns.json`: feed the DoD-style option.
- `Data/words.txt`: optional fallback (via `--use-words-txt`) that replaces the standard pools with the long newline list filtered to the configured length floor.

## Presets

| Option | Pattern | Description |
|--------|---------|-------------|
| `1` (default) | `Noun#-Adjective` | Two words, digits inline after the noun, both ≥7 letters. |
| `2` | `Verb#-Adverb` | Verb/adverb pair with digits inline after the verb. |
| `3` | `Word#-Word-Word` | Triple-word quick variant: noun + adjective + verb with digits after the first word. |
| `4` | `Noun#-Adjective-Verb-Adverb` | Four-part pattern chosen for tiered entropy demonstrations. |
| `5` | `Word1-Word2-##` | DoD-style operation name with two specialized words and digit suffix. |
| `6` | `Word-#` | Minimal quick entry: single noun plus digits.

Digits default to 2 but can be changed with `--digits N`. `--count` controls how many passwords to emit.

## Entropy & Crack Times

Entropy is computed as:

```
Σ log₂(pool_size) + log₂(10^digits) + log₂(4096)
```

The final term reflects the SHA-256 hashing iterations (4,096). `pasgen.py` also reports crack-time estimates for the following adversary profiles:

| Attacker | Rate | Notes |
|----------|------|-------|
| Online throttled | 1K/s | Login forms with strict rate limits. |
| Online fast | 100K/s | APIs or services without throttling. |
| Offline bcrypt | 10K/s | Hashed passwords attacked via CPU/GPU bcrypt crackers (multiplied by 4,096 work factor). |
| Offline MD5+GPU | 10B/s | GPU-driven MD5 brute force (each guess still pays the 4,096× SHA-256 cost). |
| State actor | 1T/s | Nation-state clusters (ASICs/FPGAs) executing salted SHA-256 guesses with the same per-guess cost.

## CLI Behavior

- `--option {1,…,6}` selects the preset.
- `--use-words-txt` replaces the standard pools with `Data/words.txt` (≥7 letters).
- `--seed` seeds the RNG for reproducible output.
- The tool prints the available presets, chosen option, generated passwords, and the entropy/crack-time summary.

## Licensing & Deployment

`pasgen.py` and accompanying files are licensed under GPL-2.0-only by Exotic Problems LLC. The repository is intended for hosting under [jwkehoe/Password_Generator](https://github.com/jwkehoe/Password_Generator); include the `LICENSE`, `README.md`, `pasgen.py`, `.gitignore`, and `Data/` contents when publishing.
