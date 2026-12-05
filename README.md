# bot-signature-check

Check HTTP message signatures on synthetic web bot requests offline.

[![Checks](https://github.com/bde-labs/bot-signature-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/bot-signature-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

This offline engineering demo examines saved synthetic requests against draft-ietf-webbotauth-httpsig-protocol-01 (October 29, 2026) and RFC 9421. The Internet-Draft can change. It never signs or verifies signatures. It prints each signature base SHA-256 for comparison with a separate verifier. Samples use published RFC test material and synthetic requests.

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing. --now is a Unix timestamp and is required.
uvx --from git+https://github.com/bde-labs/bot-signature-check bot-signature-check --now 1767225600 path/to/requests.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/bot-signature-check
bot-signature-check --now 1767225600 path/to/requests.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/bot-signature-check.git && cd bot-signature-check
python3 -B -m bot_signature_check --now 1767225600 samples/valid.json
```

The bundled sample exits 0 and prints:

```
samples/valid.json profile warning: [sig2] covers only @authority, so the signature is reusable for any method, path and body on that authority until it expires
samples/valid.json profile warning: [sig2] validity exceeds 24 hours
samples/valid.json time info: [sig2] valid, 3122064000 seconds remaining
samples/valid.json signature-agent info: [sig2] https://signature-agent.test/
signature-base sig2 sha256=4d6a57d1cd24e01713bec9595855e57001755d890fe8acdd3da679f2da1b1fe2
not verified offline: signature value, key directory, key ownership
```

## Run

```sh
python3 -B -m bot_signature_check --now 1767225600 [--json] [--print-base] samples/valid.json
```

Supply one or more JSON files and an explicit Unix timestamp with `--now`. Exit 0 means no errors, 1 means findings include errors, and 2 means invalid input or usage. Warnings and informational findings do not change an otherwise clean exit. Run `bash check` for the offline tests.

## Contributing

Bug reports, sanitized request fixtures, and rule ideas are welcome. Open an [issue](https://github.com/bde-labs/bot-signature-check/issues) or start a [discussion](https://github.com/bde-labs/bot-signature-check/discussions). Run `bash check` from the repository root to verify all tests offline.
