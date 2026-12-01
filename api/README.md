Warden API
=================

This module is the Go client for a Warden server: `github.com/stephnangue/warden/api`.

It is a Go module of its own, so a program that talks to Warden depends on the
client alone, not on the server. It is tagged `api/vX.Y.Z` with each Warden
release, at the same version:

```bash
go get github.com/stephnangue/warden/api@v0.23.0
```

```go
import "github.com/stephnangue/warden/api"

client, err := api.NewClient(api.DefaultConfig()) // reads WARDEN_ADDR and the other WARDEN_* variables
```

Inside this repository the server builds against the working copy, through a
`replace` directive in the root `go.mod`, so a change to the client and the
server lands in one commit.
