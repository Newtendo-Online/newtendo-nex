# Newtendo NEX

Newtendo NEX is a Go library for Nintendo Switch NEX services over PRUDPLite
and WebSocket. The public API and source files stay at the module root.

## Server

Create one endpoint for each virtual PRUDPLite port and register the NEX
protocols that endpoint serves:

```go
package main

import (
	"log"
	"time"

	"github.com/Newtendo-Online/newtendo-nex"
)

const (
	AccessKey     = "09c1c475"
	NEXversion    = 40000
	SessionKeyLen = 32
)

func main() {
	settings := nex.NewSettings(AccessKey, NEXVersion)
	settings.FragmentSize = 1300
	settings.KeySize = 32

	server, err := nex.NewServerWithConfig(nex.ServerConfig{
		Settings: settings,
	})
	if err != nil {
		log.Fatal(err)
	}

	echo := func(_ *nex.Session, params []byte) ([]byte, uint32) {
		return params, 0
	}
	rankingHandlers := map[uint32]nex.MethodHandler{1: echo}
	matchmakingHandlers := map[uint32]nex.MethodHandler{1: echo}

	server.AddEndpoint(1, "",
		&nex.TicketGrantingProtocol{Provider: accountStore},
	)

	secure := server.AddEndpoint(2, "",
		&nex.SecureConnectionProtocol{},
		&nex.NATTraversalProtocol{},
		&nex.RankingProtocol{Handlers: rankingHandlers},
		&nex.MatchmakingProtocol{Handlers: matchmakingHandlers},
	)
	secure.ConnectHandler = nex.SecureConnectHandlerWithSettings(
		[]byte("target-ticket-key"), settings, 2*time.Minute,
	)

	log.Fatal(server.ListenAndServe(":8080"))
}
```

Application methods can be attached directly to an endpoint with `Handle`.
Handlers receive the session and raw NEX method parameters; encode and decode
those values with `Writer` and `Reader`.

`NewSettings(accessKey, nexVersion)` sets the server-wide access key and NEX
version. Adjust `FragmentSize` to change the maximum payload before PRUDPLite
fragmentation. `KeySize` controls the Kerberos session key length in bytes.
Pass the same profile through `ServerConfig.Settings` or `ClientConfig.Settings`
when constructing a transport.

## Client

```go
func callUtility() error {
	ctx := context.Background()
	transport, err := nex.DialAndConnect(ctx,
		nex.DefaultClientConfig("wss://example.test/", "auth-access-key"),
	)
	if err != nil {
		return err
	}
	defer transport.Close()

	_, err = transport.Call(ctx, nex.ProtocolUtility, 1, nil)
	return err
}
```

`DialSwitchPort` accepts a service port and secure CONNECT payload. The ticket
helpers `IssueTicket`, `ParseClientTicket`, and `BuildSecureConnectPayload`
provide the pieces for a Switch ticket-based secure connection.

The protocol wire methods vary by title and service configuration. This module
implements the shared Switch transport, NEX data types, RMC envelope, and
service building blocks; a game backend still supplies account, ranking,
matchmaking, and title-specific method behavior.

## Verify

```sh
go test ./...
```
