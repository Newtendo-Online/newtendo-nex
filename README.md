# Newtendo NEX

Newtendo NEX is a Go library for Nintendo Switch NEX services over PRUDPLite
and WebSocket. The public API and source files stay at the module root.

## Development Progress

`[x]` means functional and close to complete; `[ ]` means partial, incomplete,
or not started. A protocol is complete only when its method handlers and wire
structures are implemented, not just its protocol ID and registration API.

- [x] PRUDPLite packet encoding, parsing, signatures, options, and fragmentation.
- [ ] PRUDPLite transport reliability and Switch behavior (partial).
- [ ] PRUDP server over WebSocket and endpoint routing (partial).
- [ ] Kerberos ticket primitives and secure CONNECT validation (partial; login
  behavior and account storage are supplied by the application).
- [x] RMCMessage request, response, and error encoding and parsing.
- [ ] NEX common types (partial; core types are present, but the complete
  structure and collection set is not).
- [ ] Ticket Granting (typed login request/result codecs, account lookup, and
  ticket methods are implemented; title authentication and account policy
  remain application-provided).
- [ ] Secure Connection (all eight common method IDs have codecs and client
  calls; principal lookup and report storage are application callbacks).
- [ ] NAT Traversal (all seven common method IDs have codecs and client calls;
  probe dispatch and relay credentials are application callbacks).
- [ ] Ranking (partial; common structures, codecs, and typed client methods
  are implemented, while server storage and game-specific ranking rules remain
  application-defined).
- [ ] Matchmaking (partial; generic handler/client scaffolding, without common
  method schemas).
- [ ] DataStore (partial; common method IDs and generic handlers/client are
  present, without DataStore structure codecs).
- [ ] Utility (common Switch method IDs, `UniqueIDInfo`, and typed client calls
  are implemented; service policy and server-side handlers remain application
  supplied).
- [ ] Other NEX protocols and title-specific extensions (not started).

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
	datastoreHandlers := map[uint32]nex.MethodHandler{
		nex.DataStoreGetMeta: echo,
	}

	server.AddEndpoint(1, "",
		&nex.TicketGrantingProtocol{Provider: accountStore},
	)

	secure := server.AddEndpoint(2, "",
		&nex.SecureConnectionProtocol{},
		&nex.NATTraversalProtocol{},
		&nex.RankingProtocol{Handlers: rankingHandlers},
		&nex.MatchmakingProtocol{Handlers: matchmakingHandlers},
		&nex.DataStoreProtocol{Handlers: datastoreHandlers},
	)
	secure.ConnectHandler = nex.SecureConnectHandlerWithSettings(
		[]byte("target-ticket-key"), settings, 2*time.Minute,
	)

	log.Fatal(server.ListenAndServe(":8080"))
}
```

Application methods can be attached directly to an endpoint with `Handle`.
Handlers receive the session and raw NEX method parameters; encode and decode
those values with `StreamOut` and `StreamIn`.
Create them with `nex.NewStreamOut()` and `nex.NewStreamIn(data)`. Shared NEX
types such as `nex.ResultRange` can encode and decode themselves through these
streams. DataStore method handlers receive raw parameters because games can
define different DataStore structures; clients can use
`nex.NewDataStoreClient(transport).Call(ctx, methodID, parameters)`.
`NewSettings(accessKey, nexVersion)` sets the server-wide access key and NEX
version. Adjust `FragmentSize` to change the maximum payload before PRUDPLite
fragmentation. `KeySize` controls the Kerberos session key length in bytes.
Pass the same profile through `ServerConfig.Settings` or `ClientConfig.Settings`
when constructing a transport.

## Client

```go
const (
	AccessKey     = "auth-access-key"
	ClientHost    = "wss://example.test/"
)

func callUtility() error {
	ctx := context.Background()
	transport, err := nex.DialAndConnect(ctx,
		nex.DefaultClientConfig(ClientHost, AccessKey),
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

