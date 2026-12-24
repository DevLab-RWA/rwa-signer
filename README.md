# rwa-signer

Command-line signer for the auditor of a tokenized real-world asset. It opens an issuance package on a
machine without a network, checks it against your own policy file, shows what you are about to authorize,
and signs exactly one mint or burn.

It works with projects issued by [rwa-platform-evm](https://github.com/DevLab-RWA/rwa-platform-evm) and
uses the formats from [rwa-spec](https://github.com/DevLab-RWA/rwa-spec).

## Quick start

Install with Go 1.26.12 or later, or download a binary from the
[releases](https://github.com/DevLab-RWA/rwa-signer/releases):

```
go install github.com/devlab-rwa/rwa-signer/cmd/signer@latest
```

Create a key and note the printed address:

```
signer keystore create --out auditor.json
```

Describe the deployment you sign for in `policy.json`. Take the values from a trusted source, never from
the package:

```json
{
  "chainId": "1",
  "controller": "<SupplyController address>",
  "vault": "<Vault address>",
  "auditor": "<your address>",
  "projectId": "<project ID>",
  "profileDigest": "<digest of the active profile>"
}
```

Review and sign, then check the result:

```
signer sign request.rwa --keystore auditor.json --policy policy.json
signer verify request.rwa signed-result.json --policy policy.json
```

The admin submits `signed-result.json` on chain. Before using a real key, read
[docs/key-ceremony.md](docs/key-ceremony.md).

## Commands

| Command | What it does |
| --- | --- |
| `signer sign` | checks a package, shows it for review and signs it |
| `signer verify` | checks a finished result against its package and policy, without a key |
| `signer combine` | joins signature shares of Safe owners into one result |
| `signer keystore create` | creates an encrypted key |
| `signer keystore import` | encrypts an existing private key |

Errors exit with a nonzero status. [docs/reference.md](docs/reference.md) describes every check, the key
format, Safe support and the audit log.

The Go package `pkg/rwapkg` reads `.rwa` packages and checks their manifest. Everything else is
internal.

## Checking a release

Each release has binaries for Linux and macOS (amd64 and arm64) and a `SHA256SUMS` file. The release
workflow signs them with a GitHub build attestation:

```
gh attestation verify SHA256SUMS --repo DevLab-RWA/rwa-signer
shasum -a 256 -c SHA256SUMS --ignore-missing
```

The macOS binaries are not notarized by Apple.

## Reproducible build

The same source and Go version give the same bytes on Linux and macOS. The script pins the Go version
and downloads the dependencies into `/tmp/rwa-signer-build`, which it removes at the end:

```
git clone --branch v1.0.0 https://github.com/DevLab-RWA/rwa-signer.git
cd rwa-signer
./scripts/build-release.sh v1.0.0
cat dist/SHA256SUMS
```

Compare the output with `SHA256SUMS` from the release. A binary from `go install` has a different
checksum because it is built with other flags.

## Limitations

- The signer checks that a package is consistent and matches your policy. It cannot tell whether the asset
  exists or the documents are true. That is the auditor's job.
- It does not isolate the machine. It makes no network requests, but keeping the machine offline is up to
  you.
- It does not read the chain, so it cannot see used nonces, a paused project or a changed auditor.
- Hardware wallets are not supported. `--hardware` returns an error for every device.
- Windows is not supported: the checks of key file permissions rely on Unix modes.
- The audit log detects changes only if its anchor is stored where an attacker cannot rewrite it.
- Key material is cleared from memory where Go allows it; copies made by the runtime or libraries can
  remain.
- The code has not had an external security review.

## License

Apache-2.0. See [LICENSE](LICENSE).
