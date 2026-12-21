package nex

import (
	"context"
	"reflect"
	"testing"
)

type recordingInvoker struct {
	protocol uint16
	method   uint32
	params   []byte
	response []byte
}

func (invoker *recordingInvoker) Call(_ context.Context, protocol uint16, method uint32, params []byte) (RMCMessage, error) {
	invoker.protocol = protocol
	invoker.method = method
	invoker.params = append([]byte(nil), params...)
	return RMCMessage{IsSuccess: true, Parameters: append([]byte(nil), invoker.response...)}, nil
}

func (invoker *recordingInvoker) SendRMC(context.Context, uint16, uint32, []byte) error {
	return nil
}

func TestConvenienceClientAndEndpointHelpers(t *testing.T) {
	config := SwitchV1ClientConfig("wss://example.test/nex", "game-key")
	if config.SourcePort != 3 || config.DestinationPort != 1 || config.MinorVersion != 3 || config.AccessKey != "game-key" {
		t.Fatalf("unexpected default Switch config: %#v", config)
	}

	transport := &Client{}
	services := NewSwitchClient(transport)
	if got := services.TicketGranting.ProtocolID; got != ProtocolTicketGranting {
		t.Fatalf("TicketGranting protocol = %d", got)
	}
	if got := services.NATTraversal.ProtocolID; got != ProtocolNATTraversal {
		t.Fatalf("NATTraversal protocol = %d", got)
	}
	if got := services.Ranking.ProtocolID; got != ProtocolRanking {
		t.Fatalf("Ranking protocol = %d", got)
	}

	server := NewServer()
	endpoint := server.AddEndpoint(2, "game-key", &UtilityProtocol{})
	if endpoint == nil || endpoint.AccessKey != "game-key" || server.Endpoint(2) != endpoint {
		t.Fatal("AddEndpoint did not configure and bind the endpoint")
	}
	if endpoint.Protocol(ProtocolUtility) == nil {
		t.Fatal("AddEndpoint did not register the utility protocol")
	}
}

func TestSwitchClientGroupsTypedProtocolClients(t *testing.T) {
	client := NewSwitchClient(&Client{})
	if client == nil || client.Transport == nil {
		t.Fatal("NewSwitchClient did not retain the transport")
	}
	protocols := []struct {
		name string
		got  uint16
		want uint16
	}{
		{"ticket granting", client.TicketGranting.ProtocolID, ProtocolTicketGranting},
		{"secure connection", client.SecureConnection.ProtocolID, ProtocolSecureConnection},
		{"NAT traversal", client.NATTraversal.ProtocolID, ProtocolNATTraversal},
		{"matchmaking", client.Matchmaking.ProtocolID, ProtocolMatchmaking},
		{"ranking", client.Ranking.ProtocolID, ProtocolRanking},
		{"utility", client.Utility.ProtocolID, ProtocolUtility},
		{"data store", client.DataStore.ProtocolID, ProtocolDataStore},
		{"messaging", client.Messaging.ProtocolID, ProtocolMessaging},
		{"persistent store", client.PersistentStore.ProtocolID, ProtocolPersistentStore},
		{"account management", client.AccountManagement.ProtocolID, ProtocolAccountManagement},
		{"tournament", client.Tournament.ProtocolID, ProtocolMatchmakingExtension},
	}
	for _, protocol := range protocols {
		if protocol.got != protocol.want {
			t.Errorf("%s protocol ID = %d, want %d", protocol.name, protocol.got, protocol.want)
		}
	}
}

func TestTournamentFindByIDsUsesExpectedWireShape(t *testing.T) {
	responseWriter := NewWriter()
	responseWriter.Uint32(1)
	responseWriter.Uint8(1)
	responseWriter.Uint32(3)
	responseWriter.data = append(responseWriter.data, 0xaa, 0xbb, 0xcc)
	response, err := responseWriter.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	invoker := &recordingInvoker{response: response}
	client := NewTournamentClient(invoker)

	tournaments, err := client.FindByIDs(context.Background(), []uint32{0x11223344, 9})
	if err != nil {
		t.Fatal(err)
	}
	wantRequest := []byte{2, 0, 0, 0, 0x44, 0x33, 0x22, 0x11, 9, 0, 0, 0}
	if invoker.protocol != ProtocolMatchmakingExtension || invoker.method != TournamentMethodFind {
		t.Fatalf("RMC route = (%d, %d), want (%d, %d)", invoker.protocol, invoker.method, ProtocolMatchmakingExtension, TournamentMethodFind)
	}
	if !reflect.DeepEqual(invoker.params, wantRequest) {
		t.Fatalf("request bytes = %x, want %x", invoker.params, wantRequest)
	}
	want := []Tournament{{Version: 1, Data: []byte{0xaa, 0xbb, 0xcc}}}
	if !reflect.DeepEqual(tournaments, want) {
		t.Fatalf("tournaments = %#v, want %#v", tournaments, want)
	}
}

func TestTournamentCreateRoundTrip(t *testing.T) {
	invoker := &recordingInvoker{response: []byte{2, 3, 0, 0, 0, 0xde, 0xad, 0xbe}}
	client := NewTournamentClient(invoker)
	got, err := client.Create(context.Background(), Tournament{Version: 1, Data: []byte{1, 2, 3, 4}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(invoker.params, []byte{1, 4, 0, 0, 0, 1, 2, 3, 4}) {
		t.Fatalf("create request bytes = %x", invoker.params)
	}
	if invoker.method != TournamentMethodCreate || got.Version != 2 || !reflect.DeepEqual(got.Data, []byte{0xde, 0xad, 0xbe}) {
		t.Fatalf("create response route/result: method=%#x tournament=%#v", invoker.method, got)
	}
}

func TestTournamentClientRejectsMalformedLists(t *testing.T) {
	invoker := &recordingInvoker{response: []byte{1, 0, 0, 0}}
	client := NewTournamentClient(invoker)
	if _, err := client.Search(context.Background()); err == nil {
		t.Fatal("Search accepted a tournament count with no item bytes")
	}

	invoker.response = []byte{1, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0x7f}
	if _, err := client.Search(context.Background()); err == nil {
		t.Fatal("Search accepted a tournament blob size beyond the response")
	}
}
