package nex

import (
	"context"
	"sort"
	"sync"
)

const utilityPasswordSalt uint64 = 0x4e45585f50574421

// UniqueIDInfo is returned by Utility AcquireUniqueIDWithPassword.
type UniqueIDInfo struct {
	ID       uint64
	Password uint64
}

func (UniqueIDInfo) MaxVersion(Settings) uint8 { return 0 }
func (info UniqueIDInfo) SaveNEX(writer *Writer, _ uint8) error {
	writer.Uint64(info.ID)
	writer.Uint64(info.Password)
	return writer.Err()
}
func (info *UniqueIDInfo) LoadNEX(reader *Reader, _ uint8) error {
	info.ID = reader.Uint64()
	info.Password = reader.Uint64()
	return reader.Err()
}

// UtilityProtocol implements the common Utility methods that have stable
// Switch wire formats. Settings are copied when encoded, so callers may update
// them between requests without exposing the internal maps.
type UtilityProtocol struct {
	mu              sync.RWMutex
	IntegerSettings map[uint16]int32
	StringSettings  map[uint16]string
}

func (protocol *UtilityProtocol) SetIntegerSetting(key uint16, value int32) {
	protocol.mu.Lock()
	if protocol.IntegerSettings == nil {
		protocol.IntegerSettings = make(map[uint16]int32)
	}
	protocol.IntegerSettings[key] = value
	protocol.mu.Unlock()
}

func (protocol *UtilityProtocol) SetStringSetting(key uint16, value string) {
	protocol.mu.Lock()
	if protocol.StringSettings == nil {
		protocol.StringSettings = make(map[uint16]string)
	}
	protocol.StringSettings[key] = value
	protocol.mu.Unlock()
}

func (*UtilityProtocol) ID() uint16 { return ProtocolUtility }

func (protocol *UtilityProtocol) RegisterEndpoint(endpoint *Endpoint) {
	if endpoint == nil {
		return
	}
	endpoint.Handle(uint32(ProtocolUtility), UtilityMethodAcquireUniqueID, protocol.acquireUniqueID)
	endpoint.Handle(uint32(ProtocolUtility), UtilityMethodAcquireUniqueIDWithPassword, protocol.acquireUniqueIDWithPassword)
	endpoint.Handle(uint32(ProtocolUtility), UtilityMethodGetIntegerSettings, protocol.getIntegerSettings)
	endpoint.Handle(uint32(ProtocolUtility), UtilityMethodGetStringSettings, protocol.getStringSettings)
}

func (protocol *UtilityProtocol) acquireUniqueID(_ context.Context, session *Session, params []byte) ([]byte, uint32) {
	if len(params) != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	writer := NewWriter()
	writer.Uint64(session.PID)
	data, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return data, 0
}

func (protocol *UtilityProtocol) acquireUniqueIDWithPassword(_ context.Context, session *Session, params []byte) ([]byte, uint32) {
	if len(params) != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	writer := NewWriter()
	info := &UniqueIDInfo{ID: session.PID, Password: session.PID ^ utilityPasswordSalt}
	if err := EncodeStructure(writer, info); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	data, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return data, 0
}

func (protocol *UtilityProtocol) getIntegerSettings(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	if len(params) != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.mu.RLock()
	values := make(map[uint16]int32, len(protocol.IntegerSettings))
	for key, value := range protocol.IntegerSettings {
		values[key] = value
	}
	protocol.mu.RUnlock()
	keys := make([]int, 0, len(values))
	for key := range values {
		keys = append(keys, int(key))
	}
	sort.Ints(keys)
	writer := NewWriter()
	writer.Uint32(uint32(len(keys)))
	for _, key := range keys {
		writer.Uint16(uint16(key))
		writer.Int32(values[uint16(key)])
	}
	data, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return data, 0
}

func (protocol *UtilityProtocol) getStringSettings(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	if len(params) != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.mu.RLock()
	values := make(map[uint16]string, len(protocol.StringSettings))
	for key, value := range protocol.StringSettings {
		values[key] = value
	}
	protocol.mu.RUnlock()
	keys := make([]int, 0, len(values))
	for key := range values {
		keys = append(keys, int(key))
	}
	sort.Ints(keys)
	writer := NewWriter()
	writer.Uint32(uint32(len(keys)))
	for _, key := range keys {
		writer.Uint16(uint16(key))
		writer.String(values[uint16(key)])
	}
	data, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return data, 0
}
