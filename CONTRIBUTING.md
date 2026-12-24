# Contributing

Before opening a pull request, run:

```
gofmt -l .
go mod tidy -diff
go vet ./...
go test -race ./...
```

`gofmt` must print nothing. File formats, EIP-712 types and canonicalization are defined in
[rwa-spec](https://github.com/DevLab-RWA/rwa-spec); change them there first. Do not add dependencies that
open network connections: `cmd/signer/offline_test.go` checks this.
