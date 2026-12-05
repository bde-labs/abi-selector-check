# abi-selector-check

Offline checker for Solidity ABI selectors and event topics using Keccak-256.

[![Checks](https://github.com/bde-labs/abi-selector-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/abi-selector-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

This offline Python 3.9+ tool checks Solidity ABI files using Keccak-256. It follows the [Solidity ABI specification](https://docs.soliditylang.org/en/latest/abi-spec.html).

Run `python3 -B -m abi_selector_check [--json] [--impl IMPL.json] ABI.json [ABI.json ...]` from this directory. The implementation file is compared against each positional file. JSON output is available with `--json`.

Checks include:

- `noncanonical-type`: `uint` is hashed as `uint256`.
- `bad-type`: `uint7` is not a valid ABI type.
- `selector-mismatch`: a stated function selector differs from the computed selector.
- `event-topic-mismatch`: a stated event topic differs from the computed topic.
- `selector-collision`: two functions share a selector.
- `reserved-selector`: a custom error has a reserved selector.
- `builtin-clash`: a custom error uses the selector of `Error(string)`.
- `proxy-clash`: a proxy function shares a selector with a different implementation function.
- `shadowed`: a proxy function also exists in the implementation.
- `anonymous`: an anonymous event has no topic0.
- `too-many-indexed`: an event has more indexed inputs than its limit.

Exit 0 means no errors were found. Exit 1 means at least one error finding. Exit 2 means invalid input.

Engineering demo on made-up interfaces. Not a security audit. It says nothing about any real contract.

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own ABI JSON file
uvx --from git+https://github.com/bde-labs/abi-selector-check abi-selector-check path/to/abi.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/abi-selector-check
abi-selector-check path/to/abi.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/abi-selector-check.git && cd abi-selector-check
python3 -B -m abi_selector_check samples/token-clean.json
```

A clean sample prints the computed selectors and exits 0:

```
file	kind	signature	selector
samples/token-clean.json	function	transfer(address,uint256)	0xa9059cbb
samples/token-clean.json	function	approve(address,uint256)	0x095ea7b3
samples/token-clean.json	function	balanceOf(address)	0x70a08231
samples/token-clean.json	event	Transfer(address,address,uint256)	0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef
samples/token-clean.json	error	InsufficientBalance(uint256,uint256)	0xcf479181
```

## Contributing

Bug reports, sanitized fixtures, and rule ideas are welcome. Open an [issue](https://github.com/bde-labs/abi-selector-check/issues) or start a [discussion](https://github.com/bde-labs/abi-selector-check/discussions). Run `bash check` from the repository root.
