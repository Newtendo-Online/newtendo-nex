# nex

Librairie Go pour NEX sur Nintendo Switch V1. Le package racine est `nex` et
les types NEX communs restent dans `types.go`. L’organisation suit les briques
du protocole : codecs et settings, PRUDPLite, enveloppe RMC, Kerberos et
protocoles de service.

## Modules

- `settings.go` définit les paramètres de wire-format et le profil Switch V1.
- `stream.go` fournit les flux little-endian, buffers, strings, PID et résultats.
- `types.go` contient `StationURL`, `DateTime`, `Structure`, `ResultRange`,
  `Variant`, `AnyDataHolder`, les listes/maps et le registre de données.
- `packet.go` et `fragment.go` codent les paquets PRUDPLite et la fragmentation.
- `client.go`, `server.go` et `endpoint.go` gèrent WSS, sessions et ports
  virtuels. Les handlers serveur sont rangés par ID de protocole puis par ID
  de méthode; les implémentations de protocole s’installent sur un endpoint.
- `rmc.go` encode les requêtes, réponses et erreurs dans un seul `RMCMessage`.
- `kerberos.go` couvre la dérivation de clés, RC4/HMAC-MD5 et tickets.
- `protocols.go` et les fichiers de protocoles exposent les IDs et méthodes
  NintendoClients retenus pour Switch V1, avec clients RMC dédiés.
- `ticket_granting.go` contient le protocole Ticket Granting Switch, son
  client typé, ses handlers serveur et les méthodes d’authentification.
- `ranking.go`, `nat_traversal.go`, `secure_connection.go` et `notification.go`
  incluent des structures et appels typés pour les flux Switch communs.
- `service_clients.go`, `account_management.go`, `data_store.go`,
  `messaging.go`, `persistent_store.go` et `matchmaking.go`
  regroupent les autres services communs et leurs méthodes.
- `errors.go` rassemble les codes NEX connus et leur nom lisible.

## Codec

```go
settings := nex.SwitchV1Settings()
writer, err := nex.NewWriterWithSettings(settings)
if err != nil {
    return err
}

writer.PID(nex.PID(1234))
writer.String("joueur")
writer.Result(nex.ErrorResult(nex.ErrRVNotAuthenticated))

data, err := writer.Bytes()
if err != nil {
    return err
}

reader, err := nex.NewReaderWithSettings(data, settings)
if err != nil {
    return err
}
pid := reader.PID()
name := reader.String()
result := reader.Result()
if err := reader.Err(); err != nil {
    return err
}
_ = pid
_ = name
_ = result
```

Les structures de titre implémentent `StructureCodec` avec `MaxVersion`,
`SaveNEX` et `LoadNEX`. `EncodeStructure` et `DecodeStructure` gèrent
l’enveloppe versionnée; la structure interne reste définie par le protocole du
jeu.

## Serveur

```go
server := nex.NewPRUDPServer()

auth := nex.NewPRUDPEndPoint(1)
auth.AccessKey = "cle-access-du-jeu"
auth.Register(&nex.TicketGrantingProtocol{Provider: accountStore})
auth.Register(&nex.UtilityProtocol{})
server.BindPRUDPEndPoint(auth)

secure := nex.NewPRUDPEndPoint(2)
secure.AccessKey = "cle-access-du-jeu"
secure.ConnectHandler = nex.SecureConnectHandler(
    targetKey,
    16,
    true,
    2*time.Minute,
)
secure.Register(nex.SecureConnectionProtocol{})
secure.Register(&nex.NATTraversalProtocol{})
secure.Register(&nex.RankingProtocol{})
secure.Handle(gameProtocolID, gameMethodID, gameHandler)
server.BindPRUDPEndPoint(secure)

log.Fatal(server.ListenAndServe(":8080"))
```

`EndPoint.ProtocolIDs` liste les protocoles installés sur un endpoint.
`nex.KnownProtocols` et `nex.ProtocolName` donnent les noms des IDs communs;
les IDs propres à un jeu restent valides et peuvent être enregistrés avec
`Handle(protocolID, methodID, handler)`.

Les endpoints exposent le registre des sessions actives (`Sessions`, `Session`,
`SessionForPID`), des hooks de connexion/RMC/NAT, un fallback de méthode et des
handlers de paquets personnalisés. `NATTraversalProtocol` décode les rapports
NAT et remet les demandes de probe à un callback applicatif. `UtilityProtocol`
répond aux requêtes de paramètres et d’identifiant unique. `RankingProtocol`
stocke en mémoire les scores et blobs communs et répond aux méthodes de
classement standard. Les services qui dépendent d’un jeu ou d’un backend
restent configurés par l’application.

Le serveur HTTP doit être publié derrière TLS pour recevoir les connexions WSS
de la console. L’application fournit les comptes, clés, politiques de ticket
et méthodes propres au jeu.

## Client

```go
client, err := nex.Dial(ctx, nex.ClientConfig{
    URL:               "wss://serveur.example/nex",
    SourcePort:        3,
    DestinationPort:   1,
    AccessKey:         "cle-access-du-jeu",
    MinorVersion:      3,
})
if err != nil {
    return err
}
defer client.Close()

if err := client.Connect(ctx); err != nil {
    return err
}

params := nex.NewWriter()
params.String("joueur")
encoded, err := params.Bytes()
if err != nil {
    return err
}

response, err := client.Call(
    ctx,
    nex.ProtocolTicketGranting,
    nex.TicketGrantingMethodGetPID,
    encoded,
)
```

Les clients de protocole exposent `CallTyped` et `NotifyTyped` pour encoder les
paramètres et décoder strictement les réponses. Les extensions de jeu peuvent
conserver leurs propres structures tout en réutilisant le transport commun.

```go
tournaments, err := nex.NewTournamentClient(client).Search(ctx)
if err != nil {
    return err
}
for _, tournament := range tournaments {
    log.Printf("MK8 tournament version=%d, blob=%d bytes", tournament.Version, len(tournament.Data))
}
```

Le client conserve le blob de tournoi opaque, car son contenu varie selon le
jeu et sa version. Les IDs et l’enveloppe version/taille sont validés à partir
du format documenté dans la capture MK8; les autres jeux peuvent réutiliser ces
IDs avec un contenu différent. Les tests vérifient aussi le rejet des réponses
tronquées ou incohérentes.

## Portée

Le serveur utilise une pile WebSocket qui accepte le handshake NEX envoyé par
la console, y compris les clés non standard, tandis que le client conserve
l’implémentation WebSocket Go standard. Le profil réseau est PRUDPLite Switch :
les types exposés sont SYN, CONNECT,
DATA, DISCONNECT, PING et le keepalive Pia type 8. `RMCMessage` accepte les IDs
de protocoles étendus et encode les réponses réussies ou en erreur. Les clients de service
exposent `Call(ctx, methodID, paramètresEncodés)` pour conserver l’accès aux
méthodes dont les paramètres changent selon la version NEX ou le jeu. Les
structures de ces variantes doivent être fournies par le code du jeu via
`StructureCodec`.

La table des méthodes s’appuie sur les protocoles documentés par NintendoClients
et les sources Switch locales. Les extensions de jeu (par exemple les classements
ou matchmaking propres à un titre) ne partagent pas toutes un format unique et
doivent être enregistrées par le serveur du jeu.

Référence d’organisation et de protocoles :
[NintendoClients NEX](https://github.com/kinnay/NintendoClients/tree/master/nintendo/nex).
