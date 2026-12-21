package nex

import "fmt"

const (
	ProtocolNATTraversal      uint16 = 0x03
	ProtocolTicketGranting    uint16 = 0x0A
	ProtocolSecureConnection  uint16 = 0x0B
	ProtocolNotifications     uint16 = 0x0E
	ProtocolMatchmaking       uint16 = 0x15
	ProtocolMessaging         uint16 = 0x17
	ProtocolPersistentStore   uint16 = 0x18
	ProtocolAccountManagement uint16 = 0x19
	ProtocolMatchmakingExt    uint16 = 0x32
	ProtocolUtility           uint16 = 0x6E
	ProtocolRanking           uint16 = 0x70
	ProtocolDataStore         uint16 = 0x73
)

// MethodHandler is one endpoint method. A zero result means success.
type MethodHandler func(*Session, []byte) ([]byte, uint32)

// Protocol installs one service's handlers on an endpoint.
type Protocol interface {
	ID() uint16
	Register(*Endpoint)
}

func methodKey(protocolID uint16, methodID uint32) uint64 {
	return uint64(protocolID)<<32 | uint64(methodID)
}

func checkMethodPayload(reader *Reader) error {
	if err := reader.Err(); err != nil {
		return err
	}
	if reader.Remaining() != 0 {
		return fmt.Errorf("nex: method has %d trailing bytes", reader.Remaining())
	}
	return nil
}
