package nex

import (
	"context"
	"testing"
)

type testTicketProvider struct{}

func (testTicketProvider) RequestTicket(context.Context, uint64, uint64) ([]byte, string, NEXError) {
	return []byte{1, 2, 3}, "source-key", 0
}

func (testTicketProvider) PIDForName(_ context.Context, name string) (uint64, bool) {
	return 1234, name == "player"
}

func (testTicketProvider) NameForPID(_ context.Context, pid uint64) (string, bool) {
	return "player", pid == 1234
}

func TestTicketGrantingProtocolHandlers(t *testing.T) {
	endpoint := NewEndpoint(1)
	endpoint.Register(&TicketGrantingProtocol{Provider: testTicketProvider{}})

	parameters, err := encodeMethodParameters(func(writer *Writer) error {
		writer.PID(10)
		writer.PID(20)
		return writer.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := endpoint.lookup(uint32(ProtocolTicketGranting), TicketGrantingMethodRequestTicket)
	if handler == nil {
		t.Fatal("RequestTicket handler was not registered")
	}
	response, result := handler(context.Background(), nil, parameters)
	if result != 0 {
		t.Fatalf("RequestTicket returned result %#x", result)
	}
	reader := NewReader(response)
	if got := reader.Uint32(); got != 0 {
		t.Fatalf("ticket result = %#x", got)
	}
	if got := reader.Buffer(); string(got) != string([]byte{1, 2, 3}) {
		t.Fatalf("ticket = %v", got)
	}
	if got := reader.String(); got != "source-key" || reader.Err() != nil || reader.Remaining() != 0 {
		t.Fatalf("source key = %q; err=%v remaining=%d", got, reader.Err(), reader.Remaining())
	}

	getPID := endpoint.lookup(uint32(ProtocolTicketGranting), TicketGrantingMethodGetPID)
	parameters, err = encodeMethodParameters(func(writer *Writer) error {
		writer.String("player")
		return writer.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	response, result = getPID(context.Background(), nil, parameters)
	if result != 0 || NewReader(response).PID() != 1234 {
		t.Fatalf("GetPID response=%x result=%#x", response, result)
	}
}
