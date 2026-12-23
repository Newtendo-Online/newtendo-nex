package nex

import "context"

const (
	UtilityAcquireNexUniqueID                         uint32 = 0x01
	UtilityAcquireNexUniqueIDWithPassword             uint32 = 0x02
	UtilityAssociateNexUniqueIDWithMyPrincipalID      uint32 = 0x03
	UtilityAssociateNexUniqueIDsWithMyPrincipalID     uint32 = 0x04
	UtilityGetAssociatedNexUniqueIDWithMyPrincipalID  uint32 = 0x05
	UtilityGetAssociatedNexUniqueIDsWithMyPrincipalID uint32 = 0x06
	UtilityGetIntegerSettings                         uint32 = 0x07
	UtilityGetStringSettings                          uint32 = 0x08
)

// UniqueIDInfo stores a NEX unique ID and its associated password value.
type UniqueIDInfo struct {
	UniqueID uint64
	Password uint64
}

// MarshalNEX writes the unique ID pair using the active structure profile.
func (value UniqueIDInfo) MarshalNEX(w *StreamOut) error {
	return marshalNEXStructure(w, func(fields *StreamOut) error {
		fields.Uint64(value.UniqueID)
		fields.Uint64(value.Password)
		return fields.Err()
	})
}

// UnmarshalNEX reads a unique ID pair using the active structure profile.
func (value *UniqueIDInfo) UnmarshalNEX(r *StreamIn) error {
	return unmarshalNEXStructure(r, func(fields *StreamIn) error {
		value.UniqueID = fields.Uint64()
		value.Password = fields.Uint64()
		return fields.Err()
	})
}

// UtilityProtocol registers Utility methods supplied by an application.
// Implementations vary with Switch service revisions and title policy.
type UtilityProtocol struct{ Handlers map[uint32]MethodHandler }

// ID returns the NEX protocol number for Utility.
func (*UtilityProtocol) ID() uint16 { return ProtocolUtility }

// Register installs the configured application handlers.
func (p *UtilityProtocol) Register(endpoint *Endpoint) {
	registerMethodMap(endpoint, ProtocolUtility, p.Handlers)
}

// UtilityClient provides typed common Utility calls.
type UtilityClient struct{ ProtocolClient }

// NewUtilityClient creates a Utility client.
func NewUtilityClient(invoker RMCInvoker) *UtilityClient {
	return &UtilityClient{ProtocolClient: NewProtocolClient(invoker, ProtocolUtility)}
}

// AcquireNexUniqueID requests a unique ID from the Utility service.
func (c *UtilityClient) AcquireNexUniqueID(ctx context.Context) (uint64, error) {
	var value uint64
	err := c.CallTyped(ctx, UtilityAcquireNexUniqueID, nil, func(r *StreamIn) error { value = r.Uint64(); return r.Err() })
	return value, err
}

// AcquireNexUniqueIDWithPassword requests a unique ID and password pair.
func (c *UtilityClient) AcquireNexUniqueIDWithPassword(ctx context.Context) (UniqueIDInfo, error) {
	var value UniqueIDInfo
	err := c.CallTyped(ctx, UtilityAcquireNexUniqueIDWithPassword, nil, value.UnmarshalNEX)
	return value, err
}

// AssociateNexUniqueIDWithMyPrincipalID associates one unique ID with the caller.
func (c *UtilityClient) AssociateNexUniqueIDWithMyPrincipalID(ctx context.Context, value UniqueIDInfo) error {
	return c.CallTyped(ctx, UtilityAssociateNexUniqueIDWithMyPrincipalID, value.MarshalNEX, nil)
}

// AssociateNexUniqueIDsWithMyPrincipalID associates several unique IDs with the caller.
func (c *UtilityClient) AssociateNexUniqueIDsWithMyPrincipalID(ctx context.Context, values []UniqueIDInfo) error {
	return c.CallTyped(ctx, UtilityAssociateNexUniqueIDsWithMyPrincipalID, func(w *StreamOut) error {
		w.Uint32(uint32(len(values)))
		for _, value := range values {
			if err := value.MarshalNEX(w); err != nil {
				return err
			}
		}
		return w.Err()
	}, nil)
}

// GetAssociatedNexUniqueIDWithMyPrincipalID reads the caller's associated unique ID.
func (c *UtilityClient) GetAssociatedNexUniqueIDWithMyPrincipalID(ctx context.Context) (UniqueIDInfo, error) {
	var value UniqueIDInfo
	err := c.CallTyped(ctx, UtilityGetAssociatedNexUniqueIDWithMyPrincipalID, nil, value.UnmarshalNEX)
	return value, err
}

// GetAssociatedNexUniqueIDsWithMyPrincipalID reads the caller's associated unique IDs.
func (c *UtilityClient) GetAssociatedNexUniqueIDsWithMyPrincipalID(ctx context.Context) ([]UniqueIDInfo, error) {
	var values []UniqueIDInfo
	err := c.CallTyped(ctx, UtilityGetAssociatedNexUniqueIDsWithMyPrincipalID, nil, func(r *StreamIn) error {
		count := r.Uint32()
		if r.Err() != nil || count > 4096 || uint64(count) > uint64(r.Remaining()) {
			return ErrCoreInvalidArgument
		}
		values = make([]UniqueIDInfo, 0, count)
		for i := uint32(0); i < count; i++ {
			var value UniqueIDInfo
			if err := value.UnmarshalNEX(r); err != nil {
				return err
			}
			values = append(values, value)
		}
		return r.Err()
	})
	return values, err
}

// GetIntegerSettings retrieves a settings map for the requested index.
func (c *UtilityClient) GetIntegerSettings(ctx context.Context, index uint32) (map[uint16]int32, error) {
	values := map[uint16]int32{}
	err := c.CallTyped(ctx, UtilityGetIntegerSettings, func(w *StreamOut) error { w.Uint32(index); return w.Err() }, func(r *StreamIn) error {
		count := r.Uint32()
		if r.Err() != nil || count > 4096 || uint64(count)*6 > uint64(r.Remaining()) {
			return ErrCoreInvalidArgument
		}
		for i := uint32(0); i < count; i++ {
			values[r.Uint16()] = r.Int32()
		}
		return r.Err()
	})
	return values, err
}

// GetStringSettings retrieves a string settings map for the requested index.
func (c *UtilityClient) GetStringSettings(ctx context.Context, index uint32) (map[uint16]string, error) {
	values := map[uint16]string{}
	err := c.CallTyped(ctx, UtilityGetStringSettings, func(w *StreamOut) error { w.Uint32(index); return w.Err() }, func(r *StreamIn) error {
		count := r.Uint32()
		if r.Err() != nil || count > 4096 || uint64(count) > uint64(r.Remaining()) {
			return ErrCoreInvalidArgument
		}
		for i := uint32(0); i < count; i++ {
			key, value := r.Uint16(), r.String()
			values[key] = value
		}
		return r.Err()
	})
	return values, err
}
