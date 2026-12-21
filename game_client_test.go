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

func TestMarioKart8FindTournamentsUsesExpectedWireShape(t *testing.T) {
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
	client := NewMarioKart8TournamentClient(invoker)

	tournaments, err := client.FindByIDs(context.Background(), []uint32{0x11223344, 9})
	if err != nil {
		t.Fatal(err)
	}
	wantRequest := []byte{2, 0, 0, 0, 0x44, 0x33, 0x22, 0x11, 9, 0, 0, 0}
	if invoker.protocol != ProtocolMatchmakingExtension || invoker.method != MarioKart8MethodFindTournaments {
		t.Fatalf("RMC route = (%d, %d), want (%d, %d)", invoker.protocol, invoker.method, ProtocolMatchmakingExtension, MarioKart8MethodFindTournaments)
	}
	if !reflect.DeepEqual(invoker.params, wantRequest) {
		t.Fatalf("request bytes = %x, want %x", invoker.params, wantRequest)
	}
	want := []MarioKart8Tournament{{Version: 1, Data: []byte{0xaa, 0xbb, 0xcc}}}
	if !reflect.DeepEqual(tournaments, want) {
		t.Fatalf("tournaments = %#v, want %#v", tournaments, want)
	}
}

func TestMarioKart8CreateTournamentRoundTrip(t *testing.T) {
	invoker := &recordingInvoker{response: []byte{2, 3, 0, 0, 0, 0xde, 0xad, 0xbe}}
	client := NewMarioKart8TournamentClient(invoker)
	got, err := client.Create(context.Background(), MarioKart8Tournament{Version: 1, Data: []byte{1, 2, 3, 4}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(invoker.params, []byte{1, 4, 0, 0, 0, 1, 2, 3, 4}) {
		t.Fatalf("create request bytes = %x", invoker.params)
	}
	if invoker.method != MarioKart8MethodCreateTournament || got.Version != 2 || !reflect.DeepEqual(got.Data, []byte{0xde, 0xad, 0xbe}) {
		t.Fatalf("create response route/result: method=%#x tournament=%#v", invoker.method, got)
	}
}

func TestMarioKart8RejectsMalformedTournamentLists(t *testing.T) {
	invoker := &recordingInvoker{response: []byte{1, 0, 0, 0}}
	client := NewMarioKart8TournamentClient(invoker)
	if _, err := client.Search(context.Background()); err == nil {
		t.Fatal("Search accepted a tournament count with no item bytes")
	}

	invoker.response = []byte{1, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0x7f}
	if _, err := client.Search(context.Background()); err == nil {
		t.Fatal("Search accepted a tournament blob size beyond the response")
	}
}
