# Contributing

## Workflow

1. Pull the latest `main` before starting work.
2. Create a branch per task, for example `feature/rsa-keygen` or `fix/aes-tag-check`.
3. Keep commits small with clear messages (`Add SHA-256 file hashing`).
4. Open a pull request into `main` and get at least one teammate to review it before merging.
5. Run `pytest` locally before asking for review; there is no CI, so this is the only check.

## Code guidelines

- Each spec module lives in its own subpackage under `src/securecomm/`.
- Add unit tests in `tests/unit/test_<module>.py` for every public function.
- Use `pycryptodome` and `argon2-cffi` primitives; do not write custom crypto primitives.
- Compare digests, MACs and other secret values with `hmac.compare_digest` from the standard library, never `==`, so the comparison takes the same time wherever the inputs differ.
- Never hard-code keys, passwords or secrets, and never commit anything under `data/`.
- Generate randomness with `Crypto.Random.get_random_bytes` or `secrets`, never `random`.
