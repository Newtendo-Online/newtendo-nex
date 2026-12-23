package nex

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const (
	TicketGrantingValidateAndRequestTicket               uint32 = 0x01
	TicketGrantingValidateAndRequestTicketWithCustomData uint32 = 0x02
	TicketGrantingRequestTicket                          uint32 = 0x03
	TicketGrantingGetPID                                 uint32 = 0x04
	TicketGrantingGetName                                uint32 = 0x05
	TicketGrantingValidateAndRequestTicketWithParam      uint32 = 0x06
)

// AuthenticationTokenType identifies the account system that issued a token.
type AuthenticationTokenType uint8

const (
	// AuthenticationTokenTypeNASC identifies a token issued through NASC.
	AuthenticationTokenTypeNASC AuthenticationTokenType = iota
	// AuthenticationTokenTypeNNAS identifies a token issued through NNAS.
	AuthenticationTokenTypeNNAS
	// AuthenticationTokenTypeSwitch identifies a token issued through Switch authentication.
	AuthenticationTokenTypeSwitch
)

// String returns the readable name of an authentication token type.
func (tokenType AuthenticationTokenType) String() string {
	switch tokenType {
	case AuthenticationTokenTypeNASC:
		return "NASC"
	case AuthenticationTokenTypeNNAS:
		return "NNAS"
	case AuthenticationTokenTypeSwitch:
		return "Switch"
	default:
		return fmt.Sprintf("AuthenticationTokenType(%d)", uint8(tokenType))
	}
}

// MarshalNEX writes the token type as its one-byte NEX value.
func (tokenType AuthenticationTokenType) MarshalNEX(stream *StreamOut) error {
	stream.Uint8(uint8(tokenType))
	return stream.Err()
}

// UnmarshalNEX reads the one-byte NEX token type.
func (tokenType *AuthenticationTokenType) UnmarshalNEX(stream *StreamIn) error {
	*tokenType = AuthenticationTokenType(stream.Uint8())
	return stream.Err()
}

// TicketProvider supplies account identity and source-to-target ticket operations.
type TicketProvider interface {
	RequestTicket(context.Context, PID, PID) ([]byte, string, NEXError)
	PIDForName(context.Context, string) (PID, bool)
	NameForPID(context.Context, PID) (string, bool)
}

// TicketGrantingLoginRequest contains decoded parameters for a login method.
type TicketGrantingLoginRequest struct {
	MethodID  uint32
	UserName  string
	ExtraData DataHolder
	Param     ValidateAndRequestTicketParam
}

// TicketGrantingLoginResult contains the successful result of a login flow.
type TicketGrantingLoginResult struct {
	Result         NEXError
	PrincipalID    PID
	Ticket         []byte
	ConnectionData RVConnectionData
	BuildName      string
	SourceKey      string
	PlatformPID    *PID
}

// ValidateAndRequestTicketResult is the typed result returned by login method six.
type ValidateAndRequestTicketResult struct {
	PrincipalID  PID
	Ticket       []byte
	SecureServer StationURL
	CurrentUTC   DateTime
	BuildName    string
	SourceKey    string
	PlatformPID  *PID
}

// TicketGrantingAuthenticator validates title-specific Switch credentials and issues login tickets.
type TicketGrantingAuthenticator interface {
	Authenticate(context.Context, *Session, TicketGrantingLoginRequest) (TicketGrantingLoginResult, NEXError)
}

// TicketGrantingProtocol registers Switch authentication, ticket, and identity methods.
type TicketGrantingProtocol struct {
	Provider      TicketProvider
	Authenticator TicketGrantingAuthenticator
	// LoginHandler keeps compatibility with the earlier raw-payload API.
	LoginHandler func(*Session, uint32, []byte) ([]byte, uint32)
}

// ID returns the NEX protocol number for Ticket Granting.
func (*TicketGrantingProtocol) ID() uint16 { return ProtocolTicketGranting }

// Register installs login, ticket, and identity handlers on an endpoint.
func (p *TicketGrantingProtocol) Register(endpoint *Endpoint) {
	endpoint.Handle(ProtocolTicketGranting, TicketGrantingRequestTicket, p.requestTicket)
	endpoint.Handle(ProtocolTicketGranting, TicketGrantingGetPID, p.getPID)
	endpoint.Handle(ProtocolTicketGranting, TicketGrantingGetName, p.getName)
	for _, methodID := range []uint32{
		TicketGrantingValidateAndRequestTicket,
		TicketGrantingValidateAndRequestTicketWithCustomData,
		TicketGrantingValidateAndRequestTicketWithParam,
	} {
		id := methodID
		endpoint.Handle(ProtocolTicketGranting, id, func(session *Session, params []byte) ([]byte, uint32) {
			return p.validateAndRequestTicket(session, id, params)
		})
	}
}

// login decodes one supported login request and delegates credential policy to the authenticator.
func (p *TicketGrantingProtocol) validateAndRequestTicket(session *Session, methodID uint32, params []byte) ([]byte, uint32) {
	if p.LoginHandler != nil {
		return p.LoginHandler(session, methodID, params)
	}
	if p.Authenticator == nil {
		return nil, uint32(ErrCoreNotImplemented)
	}
	reader := newSessionReader(session, params)
	request := TicketGrantingLoginRequest{MethodID: methodID}
	switch methodID {
	case TicketGrantingValidateAndRequestTicket:
		request.UserName = reader.String()
	case TicketGrantingValidateAndRequestTicketWithCustomData:
		request.UserName = reader.String()
		if err := request.ExtraData.UnmarshalNEX(reader); err != nil {
			return nil, uint32(ErrCoreInvalidArgument)
		}
	case TicketGrantingValidateAndRequestTicketWithParam:
		if err := request.Param.UnmarshalNEX(reader); err != nil {
			return nil, uint32(ErrCoreInvalidArgument)
		}
	default:
		return nil, uint32(ErrCoreInvalidArgument)
	}
	if checkMethodPayload(reader) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	result, nexErr := p.Authenticator.Authenticate(context.Background(), session, request)
	if nexErr != 0 {
		return nil, uint32(nexErr)
	}
	if methodID == TicketGrantingValidateAndRequestTicketWithParam {
		if result.Result != 0 {
			return nil, uint32(result.Result)
		}
		writer := newSessionWriter(session)
		loginResult := ValidateAndRequestTicketResult{
			PrincipalID:  result.PrincipalID,
			Ticket:       result.Ticket,
			SecureServer: result.ConnectionData.StationURL,
			CurrentUTC:   result.ConnectionData.CurrentUTC,
			BuildName:    result.BuildName,
			SourceKey:    result.SourceKey,
			PlatformPID:  result.PlatformPID,
		}
		if err := loginResult.MarshalNEX(writer); err != nil {
			return nil, uint32(ErrCoreInvalidArgument)
		}
		body, err := writer.Bytes()
		if err != nil {
			return nil, uint32(ErrCoreInvalidArgument)
		}
		return body, 0
	}
	writer := newSessionWriter(session)
	writer.Result(Result(result.Result))
	writer.PID(result.PrincipalID)
	writer.Buffer(result.Ticket)
	if err := result.ConnectionData.MarshalNEX(writer); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	writer.String(result.BuildName)
	if methodID == TicketGrantingValidateAndRequestTicketWithCustomData && writer.Settings().NEXVersion >= 40000 {
		writer.String(result.SourceKey)
	}
	body, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return body, 0
}

// requestTicket asks the configured provider for a source-to-target ticket.
func (p *TicketGrantingProtocol) requestTicket(session *Session, params []byte) ([]byte, uint32) {
	if p.Provider == nil {
		return nil, uint32(ErrCoreInitialization)
	}
	reader := newSessionReader(session, params)
	source, target := reader.PID(), reader.PID()
	if checkMethodPayload(reader) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	ticket, sourceKey, result := p.Provider.RequestTicket(context.Background(), source, target)
	writer := newSessionWriter(session)
	writer.Result(Result(result))
	writer.Buffer(ticket)
	if sessionNEXVersion(session) >= 40000 {
		writer.String(sourceKey)
	}
	response, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return response, 0
}

// getPID resolves a principal name, returning zero when the name is unknown.
func (p *TicketGrantingProtocol) getPID(session *Session, params []byte) ([]byte, uint32) {
	if p.Provider == nil {
		return nil, uint32(ErrCoreInitialization)
	}
	reader := newSessionReader(session, params)
	name := reader.String()
	if checkMethodPayload(reader) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	pid, ok := p.Provider.PIDForName(context.Background(), name)
	if !ok {
		pid = 0
	}
	writer := newSessionWriter(session)
	writer.PID(pid)
	response, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return response, 0
}

// getName resolves a principal ID, returning an empty string when it is unknown.
func (p *TicketGrantingProtocol) getName(session *Session, params []byte) ([]byte, uint32) {
	if p.Provider == nil {
		return nil, uint32(ErrCoreInitialization)
	}
	reader := newSessionReader(session, params)
	pid := reader.PID()
	if checkMethodPayload(reader) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	name, ok := p.Provider.NameForPID(context.Background(), pid)
	if !ok {
		name = ""
	}
	writer := newSessionWriter(session)
	writer.String(name)
	response, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return response, 0
}

// AuthenticationInfo is the token payload accepted by the Switch NEX login flow.
type AuthenticationInfo struct {
	Structure
	Data
	Token         string
	NGSVersion    uint32
	TokenType     AuthenticationTokenType
	ServerVersion uint32
}

// MarshalNEX encodes authentication fields using the active structure-header setting.
func (value AuthenticationInfo) MarshalNEX(stream *StreamOut) error {
	if err := value.Data.MarshalNEX(stream); err != nil {
		return err
	}
	return marshalNEXStructureRevision(stream, value.Structure.Version, func(fields *StreamOut) error {
		fields.String(value.Token)
		fields.Uint32(value.NGSVersion)
		if fields.Settings().NEXVersion >= 30000 {
			if err := value.TokenType.MarshalNEX(fields); err != nil {
				return err
			}
			fields.Uint32(value.ServerVersion)
		}
		return fields.Err()
	})
}

// UnmarshalNEX decodes authentication fields and validates their structure bounds.
func (value *AuthenticationInfo) UnmarshalNEX(stream *StreamIn) error {
	if err := value.Data.UnmarshalNEX(stream); err != nil {
		return err
	}
	version, err := unmarshalNEXStructureVersion(stream, func(fields *StreamIn) error {
		value.Token = fields.String()
		value.NGSVersion = fields.Uint32()
		if fields.Settings().NEXVersion >= 30000 {
			if err := value.TokenType.UnmarshalNEX(fields); err != nil {
				return err
			}
			value.ServerVersion = fields.Uint32()
		}
		return fields.Err()
	})
	value.Structure.Version = version
	return err
}

// ValidateAndRequestTicketParam contains the Switch login-with-context request fields.
type ValidateAndRequestTicketParam struct {
	PlatformType               uint32
	UserName                   string
	ExtraData                  DataHolder
	IgnoreAPIVersionCheck      bool
	APIVersionGeneral          uint32
	APIVersionCustom           uint32
	PlatformTypeForPlatformPID *uint8
}

// MarshalNEX encodes the login-with-context parameter structure.
func (value ValidateAndRequestTicketParam) MarshalNEX(stream *StreamOut) error {
	return marshalNEXStructure(stream, func(fields *StreamOut) error {
		fields.Uint32(value.PlatformType)
		fields.String(value.UserName)
		if err := value.ExtraData.MarshalNEX(fields); err != nil {
			return err
		}
		fields.Bool(value.IgnoreAPIVersionCheck)
		fields.Uint32(value.APIVersionGeneral)
		fields.Uint32(value.APIVersionCustom)
		if value.PlatformTypeForPlatformPID != nil {
			fields.Uint8(*value.PlatformTypeForPlatformPID)
		}
		return fields.Err()
	})
}

// UnmarshalNEX decodes login-with-context fields, including the optional platform PID selector.
func (value *ValidateAndRequestTicketParam) UnmarshalNEX(stream *StreamIn) error {
	return unmarshalNEXStructure(stream, func(fields *StreamIn) error {
		value.PlatformType = fields.Uint32()
		value.UserName = fields.String()
		if err := value.ExtraData.UnmarshalNEX(fields); err != nil {
			return err
		}
		value.IgnoreAPIVersionCheck = fields.Bool()
		value.APIVersionGeneral = fields.Uint32()
		value.APIVersionCustom = fields.Uint32()
		if fields.Remaining() > 0 {
			platformType := fields.Uint8()
			value.PlatformTypeForPlatformPID = &platformType
		}
		return fields.Err()
	})
}

// MarshalNEX encodes the method-six ticket result structure.
func (value ValidateAndRequestTicketResult) MarshalNEX(stream *StreamOut) error {
	return marshalNEXStructure(stream, func(fields *StreamOut) error {
		fields.PID(value.PrincipalID)
		fields.Buffer(value.Ticket)
		if err := value.SecureServer.MarshalNEX(fields); err != nil {
			return err
		}
		fields.Uint64(uint64(value.CurrentUTC))
		fields.String(value.BuildName)
		fields.String(value.SourceKey)
		if value.PlatformPID != nil {
			fields.PID(*value.PlatformPID)
		}
		return fields.Err()
	})
}

// UnmarshalNEX decodes the method-six ticket result structure.
func (value *ValidateAndRequestTicketResult) UnmarshalNEX(stream *StreamIn) error {
	return unmarshalNEXStructure(stream, func(fields *StreamIn) error {
		value.PrincipalID = fields.PID()
		value.Ticket = fields.Buffer()
		if err := value.SecureServer.UnmarshalNEX(fields); err != nil {
			return err
		}
		value.CurrentUTC = DateTime(fields.Uint64())
		value.BuildName = fields.String()
		value.SourceKey = fields.String()
		if fields.Remaining() > 0 {
			pid := fields.PID()
			value.PlatformPID = &pid
		}
		return fields.Err()
	})
}

// sessionNEXVersion returns the negotiated NEX version when available.
func sessionNEXVersion(session *Session) uint32 {
	if session == nil {
		return DefaultSettings().NEXVersion
	}
	return session.Settings().NEXVersion
}

// newSessionWriter creates a stream using the session's negotiated profile.
func newSessionWriter(session *Session) *StreamOut {
	if session == nil {
		return NewStreamOut()
	}
	writer, err := NewStreamOutWithSettings(session.Settings())
	if err != nil {
		return NewStreamOut()
	}
	return writer
}

// newSessionReader creates a stream using the session's negotiated profile.
func newSessionReader(session *Session, data []byte) *StreamIn {
	if session == nil {
		return NewStreamIn(data)
	}
	reader, err := NewStreamInWithSettings(data, session.Settings())
	if err != nil {
		return NewStreamIn(data)
	}
	return reader
}

// TicketGrantingClient exposes typed calls to the Ticket Granting protocol.
type TicketGrantingClient struct {
	ProtocolClient
	Settings Settings
}

// NewTicketGrantingClient creates a client using default Switch NEX settings.
func NewTicketGrantingClient(invoker RMCInvoker) *TicketGrantingClient {
	return NewTicketGrantingClientWithSettings(invoker, DefaultSettings())
}

// NewTicketGrantingClientWithSettings creates a client with an explicit NEX profile.
func NewTicketGrantingClientWithSettings(invoker RMCInvoker, settings Settings) *TicketGrantingClient {
	return &TicketGrantingClient{ProtocolClient: NewProtocolClient(invoker, ProtocolTicketGranting), Settings: settings}
}

// GetPID resolves a principal name through the remote Ticket Granting service.
func (c *TicketGrantingClient) GetPID(ctx context.Context, name string) (PID, error) {
	var pid PID
	err := c.CallTypedWithSettings(ctx, c.Settings, TicketGrantingGetPID, func(w *StreamOut) error { w.String(name); return w.Err() }, func(r *StreamIn) error { pid = r.PID(); return r.Err() })
	return pid, err
}

// GetName resolves a principal ID through the remote Ticket Granting service.
func (c *TicketGrantingClient) GetName(ctx context.Context, pid PID) (string, error) {
	var name string
	err := c.CallTypedWithSettings(ctx, c.Settings, TicketGrantingGetName, func(w *StreamOut) error { w.PID(pid); return w.Err() }, func(r *StreamIn) error { name = r.String(); return r.Err() })
	return name, err
}

// RequestTicket requests a ticket and reads the version-dependent source key.
func (c *TicketGrantingClient) RequestTicket(ctx context.Context, source, target PID) ([]byte, string, error) {
	var ticket []byte
	var sourceKey string
	err := c.CallTypedWithSettings(ctx, c.Settings, TicketGrantingRequestTicket, func(w *StreamOut) error { w.PID(source); w.PID(target); return w.Err() }, func(r *StreamIn) error {
		result := r.Result()
		if result.IsError() {
			return NEXError(result)
		}
		ticket = r.Buffer()
		if c.Settings.NEXVersion >= 40000 {
			sourceKey = r.String()
		}
		return r.Err()
	})
	return ticket, sourceKey, err
}

// ValidateAndRequestTicketWithCustomData performs the token-bearing method-two login.
func (c *TicketGrantingClient) ValidateAndRequestTicketWithCustomData(ctx context.Context, name string, extra DataHolder) (TicketGrantingLoginResult, error) {
	var result TicketGrantingLoginResult
	err := c.CallTypedWithSettings(ctx, c.Settings, TicketGrantingValidateAndRequestTicketWithCustomData, func(w *StreamOut) error {
		w.String(name)
		return extra.MarshalNEX(w)
	}, func(r *StreamIn) error {
		result.Result = NEXError(r.Result())
		if result.Result != 0 {
			return result.Result
		}
		result.PrincipalID = r.PID()
		result.Ticket = r.Buffer()
		if err := result.ConnectionData.UnmarshalNEX(r); err != nil {
			return err
		}
		result.BuildName = r.String()
		if c.Settings.NEXVersion >= 40000 {
			result.SourceKey = r.String()
		}
		return r.Err()
	})
	return result, err
}

// ValidateAndRequestTicketWithParam performs method-six login with its typed parameter structure.
func (c *TicketGrantingClient) ValidateAndRequestTicketWithParam(ctx context.Context, param ValidateAndRequestTicketParam) (TicketGrantingLoginResult, error) {
	var result ValidateAndRequestTicketResult
	err := c.CallTypedWithSettings(ctx, c.Settings, TicketGrantingValidateAndRequestTicketWithParam, param.MarshalNEX, result.UnmarshalNEX)
	return TicketGrantingLoginResult{
		PrincipalID:    result.PrincipalID,
		Ticket:         result.Ticket,
		ConnectionData: RVConnectionData{StationURL: result.SecureServer, CurrentUTC: result.CurrentUTC},
		BuildName:      result.BuildName,
		SourceKey:      result.SourceKey,
		PlatformPID:    result.PlatformPID,
	}, err
}

// ValidateAndRequestTicket performs the legacy username-only login method.
func (c *TicketGrantingClient) ValidateAndRequestTicket(ctx context.Context, name string) (TicketGrantingLoginResult, error) {
	var result TicketGrantingLoginResult
	err := c.CallTypedWithSettings(ctx, c.Settings, TicketGrantingValidateAndRequestTicket, func(w *StreamOut) error { w.String(name); return w.Err() }, func(r *StreamIn) error {
		result.Result = NEXError(r.Result())
		if result.Result != 0 {
			return result.Result
		}
		result.PrincipalID = r.PID()
		result.Ticket = r.Buffer()
		if err := result.ConnectionData.UnmarshalNEX(r); err != nil {
			return err
		}
		result.BuildName = r.String()
		return r.Err()
	})
	return result, err
}

// AuthenticationInfoHolder creates a runtime-typed DataHolder for Switch token login.
func AuthenticationInfoHolder(settings Settings, value AuthenticationInfo) (DataHolder, error) {
	writer, err := NewStreamOutWithSettings(settings)
	if err != nil {
		return DataHolder{}, err
	}
	if err := value.MarshalNEX(writer); err != nil {
		return DataHolder{}, err
	}
	data, err := writer.Bytes()
	if err != nil {
		return DataHolder{}, err
	}
	return DataHolder{TypeName: "nn::nex::AuthenticationInfo", Data: data}, nil
}

// DecodeAuthenticationInfo decodes a token holder and checks its runtime type name.
func DecodeAuthenticationInfo(settings Settings, holder DataHolder) (AuthenticationInfo, error) {
	if !strings.HasSuffix(holder.TypeName, "AuthenticationInfo") {
		return AuthenticationInfo{}, errors.New("nex: DataHolder is not AuthenticationInfo")
	}
	reader, err := NewStreamInWithSettings(holder.Data, settings)
	if err != nil {
		return AuthenticationInfo{}, err
	}
	var value AuthenticationInfo
	if err := value.UnmarshalNEX(reader); err != nil {
		return AuthenticationInfo{}, err
	}
	if err := checkMethodPayload(reader); err != nil {
		return AuthenticationInfo{}, err
	}
	return value, nil
}
