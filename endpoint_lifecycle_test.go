package nex

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestEndpointTracksSessionsAndNotifiesLifecycle(t *testing.T) {
	endpoint := NewEndpoint(2)
	connected := 0
	disconnected := 0
	endpoint.OnConnect = func(*Session) { connected++ }
	endpoint.OnDisconnect = func(*Session) { disconnected++ }

	first := &Session{PID: 42}
	second := &Session{PID: 42}
	endpoint.registerSession(first)
	endpoint.registerSession(second)

	if connected != 2 || len(endpoint.Sessions()) != 2 {
		t.Fatalf("connected=%d live sessions=%d; want 2 and 2", connected, len(endpoint.Sessions()))
	}
	if got := endpoint.SessionForPID(42); got != second {
		t.Fatalf("SessionForPID returned %p, want newest session %p", got, second)
	}
	if endpoint.Session(first.SessionID) != first {
		t.Fatal("session lookup did not return the registered session")
	}

	endpoint.unregisterSession(first)
	endpoint.unregisterSession(first)
	if disconnected != 1 || len(endpoint.Sessions()) != 1 {
		t.Fatalf("disconnected=%d live sessions=%d; want 1 and 1", disconnected, len(endpoint.Sessions()))
	}
	endpoint.unregisterSession(second)
}

func TestServerAcknowledgesMultiACKRanges(t *testing.T) {
	server := NewServer()
	server.ReliableRetryInterval = time.Hour
	session := &Session{server: server, reliable: make(map[uint16]*pendingPacket)}
	for _, id := range []uint16{8, 9, 10, 11, 12} {
		session.reliable[id] = &pendingPacket{timer: time.AfterFunc(time.Hour, func() {})}
	}
	defer session.cleanup()

	payload := []byte{0, 1, 10, 0, 12, 0}
	if got := binary.LittleEndian.Uint16(payload[2:4]); got != 10 {
		t.Fatal("bad test multi-ack payload")
	}
	if err := session.handleData(Packet{Flags: FlagMultiACK, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	if len(session.reliable) != 1 || session.reliable[11] == nil {
		t.Fatalf("multi-ack left pending packet IDs %v; want only [11]", pendingIDs(session.reliable))
	}
}

func pendingIDs(pending map[uint16]*pendingPacket) []uint16 {
	ids := make([]uint16, 0, len(pending))
	for id := range pending {
		ids = append(ids, id)
	}
	return ids
}

func TestEndpointDispatchesRegisteredPacketAndRMCObserver(t *testing.T) {
	endpoint := NewEndpoint(2)
	session := &Session{endpoint: endpoint}
	packetSeen := false
	endpoint.RegisterPacketHandler(TypePiaKeepalive, func(got *Session, packet Packet) error {
		packetSeen = got == session && packet.PacketID == 17
		return nil
	})
	if err := session.handlePacket(Packet{Type: TypePiaKeepalive, PacketID: 17}); err != nil {
		t.Fatal(err)
	}
	if !packetSeen {
		t.Fatal("registered packet handler was not called")
	}

	rmcSeen := false
	endpoint.OnRMC = func(got *Session, message RMCMessage) {
		rmcSeen = got == session && message.ProtocolID == 9 && message.MethodID == 3
	}
	endpoint.notifyRMC(session, RMCMessage{ProtocolID: 9, MethodID: 3})
	if !rmcSeen {
		t.Fatal("RMC observer was not called")
	}
}
