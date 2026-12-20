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
  virtuels avec dispatch par protocole et méthode.
- `rmc.go` encode les requêtes/réponses RMC.
- `kerberos.go` couvre la dérivation de clés, RC4/HMAC-MD5 et tickets.
- `protocols.go` et `protocols_common.go` exposent les IDs communs, Ticket
  Granting et Health; les méthodes de jeu se branchent comme handlers.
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
auth.Register(&nex.HealthProtocol{})
server.BindPRUDPEndPoint(auth)

secure := nex.NewPRUDPEndPoint(2)
secure.AccessKey = "cle-access-du-jeu"
secure.ConnectHandler = nex.SecureConnectHandler(
    targetKey,
    16,
    true,
    2*time.Minute,
)
secure.Handle(gameProtocolID, gameMethodID, gameHandler)
server.BindPRUDPEndPoint(secure)

log.Fatal(server.ListenAndServe(":8080"))
```

`EndPoint.ProtocolIDs` liste les protocoles installés sur un endpoint.
`nex.KnownProtocols` et `nex.ProtocolName` donnent les noms des IDs communs;
les IDs propres à un jeu restent valides et peuvent être enregistrés avec
`Handle(protocolID, methodID, handler)`.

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
    nex.MethodGetPID,
    encoded,
)
```

## Portée

La bibliothèque fournit les couches communes nécessaires à un serveur NEX
Switch V1 et des points d’extension pour les protocoles RMC. Les modules
NintendoClients qui implémentent des jeux ou des variantes de matchmaking ne
sont pas des protocoles universels : leurs méthodes et structures doivent être
portées dans des packages de jeu à partir de leurs schémas.

Référence d’organisation et de protocoles :
[NintendoClients NEX](https://github.com/kinnay/NintendoClients/tree/master/nintendo/nex).
