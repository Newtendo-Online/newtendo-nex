package nex

import (
	"context"
	"testing"
)

func TestUtilityProtocolSettingsAndUniqueID(t *testing.T) {
	protocol := &UtilityProtocol{
		IntegerSettings: map[uint16]int32{9: 90, 2: 20},
		StringSettings:  map[uint16]string{7: "seven"},
	}
	endpoint := NewEndpoint(1)
	protocol.RegisterEndpoint(endpoint)
	session := &Session{PID: 0x11223344}

	unique, code := endpoint.lookup(uint32(ProtocolUtility), UtilityMethodAcquireUniqueID)(context.Background(), session, nil)
	if code != 0 {
		t.Fatalf("AcquireUniqueID returned error %#x", code)
	}
	if got := NewReader(unique).Uint64(); got != session.PID {
		t.Fatalf("unique ID = %#x, want PID %#x", got, session.PID)
	}

	encoded, code := endpoint.lookup(uint32(ProtocolUtility), UtilityMethodGetIntegerSettings)(context.Background(), session, nil)
	reader := NewReader(encoded)
	if code != 0 || reader.Uint32() != 2 || reader.Uint16() != 2 || reader.Int32() != 20 || reader.Uint16() != 9 || reader.Int32() != 90 || reader.Err() != nil || reader.Remaining() != 0 {
		t.Fatalf("integer settings are malformed: code=%#x err=%v remaining=%d", code, reader.Err(), reader.Remaining())
	}

	encoded, code = endpoint.lookup(uint32(ProtocolUtility), UtilityMethodAcquireUniqueIDWithPassword)(context.Background(), session, nil)
	reader = NewReader(encoded)
	var info UniqueIDInfo
	if err := DecodeStructure(reader, &info); code != 0 || err != nil || reader.Remaining() != 0 {
		t.Fatalf("unique ID structure decode: code=%#x err=%v", code, err)
	}
	if info.ID != session.PID || info.Password != session.PID^utilityPasswordSalt {
		t.Fatalf("unexpected unique ID info %#v", info)
	}
}
