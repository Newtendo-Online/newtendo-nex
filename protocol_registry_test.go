package nex

import (
	"context"
	"reflect"
	"testing"
)

type registryTestProtocol struct {
	id      uint16
	methods map[uint32]MethodHandler
}

func (protocol registryTestProtocol) ID() uint16 { return protocol.id }

func (protocol registryTestProtocol) RegisterEndpoint(endpoint *EndPoint) {
	for method, handler := range protocol.methods {
		endpoint.Handle(uint32(protocol.id), method, handler)
	}
}

func TestEndpointProtocolRegistrationAndReplacement(t *testing.T) {
	endpoint := NewEndPoint(1)
	firstHandler := func(context.Context, *Session, []byte) ([]byte, uint32) {
		return []byte("old"), 0
	}
	replacementHandler := func(context.Context, *Session, []byte) ([]byte, uint32) {
		return []byte("new"), 0
	}
	const protocolID = 0x7e
	endpoint.Register(registryTestProtocol{
		id: protocolID,
		methods: map[uint32]MethodHandler{
			1: firstHandler,
			2: firstHandler,
		},
	})
	endpoint.Register(registryTestProtocol{
		id: protocolID,
		methods: map[uint32]MethodHandler{
			1: replacementHandler,
		},
	})

	if endpoint.Protocol(protocolID) == nil {
		t.Fatal("registered protocol was not discoverable")
	}
	if got := endpoint.ProtocolIDs(); !reflect.DeepEqual(got, []uint16{protocolID}) {
		t.Fatalf("ProtocolIDs() = %v, want [%d]", got, protocolID)
	}
	if got := endpoint.lookup(uint32(protocolID), 1); got == nil {
		t.Fatal("replacement method was not installed")
	} else if response, _ := got(context.Background(), nil, nil); string(response) != "new" {
		t.Fatalf("replacement returned %q, want new", response)
	}
	if got := endpoint.lookup(uint32(protocolID), 2); got != nil {
		t.Fatal("stale method remained after protocol replacement")
	}
}

func TestKnownProtocolCatalog(t *testing.T) {
	protocols := KnownProtocols()
	if len(protocols) == 0 {
		t.Fatal("protocol catalogue is empty")
	}
	for index := 1; index < len(protocols); index++ {
		if protocols[index-1].ID >= protocols[index].ID {
			t.Fatalf("protocol catalogue is not strictly sorted: %#v", protocols)
		}
	}
	if got := ProtocolName(ProtocolTicketGranting); got != "TicketGranting" {
		t.Fatalf("Ticket Granting name = %q", got)
	}
	if got := ProtocolName(0xffff); got != "" {
		t.Fatalf("unknown protocol name = %q, want empty", got)
	}
	protocols[0].Name = "changed"
	if got := KnownProtocols()[0].Name; got == "changed" {
		t.Fatal("KnownProtocols exposed its internal catalogue")
	}
}
