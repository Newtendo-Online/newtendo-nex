package nex

import "fmt"

// NEXError is a wire result code returned by an RMC error response.
type NEXError uint32

const (
	ErrCoreUnknown             NEXError = 0x80010002
	ErrCoreNotImplemented      NEXError = 0x80010003
	ErrCoreInvalidPointer      NEXError = 0x80010004
	ErrCoreOperationAborted    NEXError = 0x80010005
	ErrCoreException           NEXError = 0x80010006
	ErrCoreAccessDenied        NEXError = 0x80010007
	ErrCoreInvalidHandle       NEXError = 0x80010008
	ErrCoreInvalidIndex        NEXError = 0x80010009
	ErrCoreOutOfMemory         NEXError = 0x8001000a
	ErrCoreInvalidArgument     NEXError = 0x8001000b
	ErrCoreTimeout             NEXError = 0x8001000c
	ErrCoreInitialization      NEXError = 0x8001000d
	ErrCoreCallInitiation      NEXError = 0x8001000e
	ErrCoreRegistration        NEXError = 0x8001000f
	ErrCoreBufferOverflow      NEXError = 0x80010010
	ErrCoreInvalidLockState    NEXError = 0x80010011
	ErrCoreInvalidSequence     NEXError = 0x80010012
	ErrCoreSystem              NEXError = 0x80010013
	ErrCoreCancelled           NEXError = 0x80010014
	ErrDDLInvalidSignature     NEXError = 0x80010201
	ErrDDLIncorrectVersion     NEXError = 0x80010202
	ErrRVConnectionFailure     NEXError = 0x80010301
	ErrRVNotAuthenticated      NEXError = 0x80010302
	ErrRVInvalidUsername       NEXError = 0x80010303
	ErrRVInvalidPassword       NEXError = 0x80010304
	ErrRVUsernameExists        NEXError = 0x80010305
	ErrRVAccountDisabled       NEXError = 0x80010306
	ErrRVAccountExpired        NEXError = 0x80010307
	ErrRVInvalidPrincipal      NEXError = 0x8001030a
	ErrRVConnectionLimit       NEXError = 0x8001030b
	ErrTransportUnknown        NEXError = 0x80010501
	ErrTransportConnection     NEXError = 0x80010502
	ErrTransportInvalidURL     NEXError = 0x80010503
	ErrTransportInvalidKey     NEXError = 0x80010504
	ErrTransportIO             NEXError = 0x80010507
	ErrTransportTimeout        NEXError = 0x80010508
	ErrTransportReset          NEXError = 0x80010509
	ErrTransportAuthentication NEXError = 0x8001050a
	ErrTransportServerRequest  NEXError = 0x8001050b
	ErrTransportNotFound       NEXError = 0x80010518
)

var errorNames = map[NEXError]string{
	ErrCoreUnknown:             "Core::Unknown",
	ErrCoreNotImplemented:      "Core::NotImplemented",
	ErrCoreInvalidPointer:      "Core::InvalidPointer",
	ErrCoreOperationAborted:    "Core::OperationAborted",
	ErrCoreException:           "Core::Exception",
	ErrCoreAccessDenied:        "Core::AccessDenied",
	ErrCoreInvalidHandle:       "Core::InvalidHandle",
	ErrCoreInvalidIndex:        "Core::InvalidIndex",
	ErrCoreOutOfMemory:         "Core::OutOfMemory",
	ErrCoreInvalidArgument:     "Core::InvalidArgument",
	ErrCoreTimeout:             "Core::Timeout",
	ErrCoreInitialization:      "Core::InitializationFailure",
	ErrCoreCallInitiation:      "Core::CallInitiationFailure",
	ErrCoreRegistration:        "Core::RegistrationError",
	ErrCoreBufferOverflow:      "Core::BufferOverflow",
	ErrCoreInvalidLockState:    "Core::InvalidLockState",
	ErrCoreInvalidSequence:     "Core::InvalidSequence",
	ErrCoreSystem:              "Core::SystemError",
	ErrCoreCancelled:           "Core::Cancelled",
	ErrDDLInvalidSignature:     "DDL::InvalidSignature",
	ErrDDLIncorrectVersion:     "DDL::IncorrectVersion",
	ErrRVConnectionFailure:     "RendezVous::ConnectionFailure",
	ErrRVNotAuthenticated:      "RendezVous::NotAuthenticated",
	ErrRVInvalidUsername:       "RendezVous::InvalidUsername",
	ErrRVInvalidPassword:       "RendezVous::InvalidPassword",
	ErrRVUsernameExists:        "RendezVous::UsernameAlreadyExists",
	ErrRVAccountDisabled:       "RendezVous::AccountDisabled",
	ErrRVAccountExpired:        "RendezVous::AccountExpired",
	ErrRVInvalidPrincipal:      "RendezVous::InvalidPrincipalID",
	ErrRVConnectionLimit:       "RendezVous::MaxConnectionNumberReached",
	ErrTransportUnknown:        "Transport::Unknown",
	ErrTransportConnection:     "Transport::ConnectionFailure",
	ErrTransportInvalidURL:     "Transport::InvalidUrl",
	ErrTransportInvalidKey:     "Transport::InvalidKey",
	ErrTransportIO:             "Transport::IOError",
	ErrTransportTimeout:        "Transport::Timeout",
	ErrTransportReset:          "Transport::ConnectionReset",
	ErrTransportAuthentication: "Transport::IncorrectRemoteAuthentication",
	ErrTransportServerRequest:  "Transport::ServerRequestError",
	ErrTransportNotFound:       "Transport::NotFound",
}

// Error formats an NEX result code with its known symbolic name.
func (code *NEXError) Error() string {
	if code == nil {
		return "NEX error <nil>"
	}
	if name, ok := errorNames[*code]; ok {
		return fmt.Sprintf("%s (0x%08x)", name, uint32(*code))
	}
	return fmt.Sprintf("NEX error 0x%08x", uint32(*code))
}

// IsError reports whether the high bit marks this result as an error.
func (code NEXError) IsError() bool { return uint32(code)&0x80000000 != 0 }

// ErrorCode finds a known NEX code by its symbolic name.
func ErrorCode(name string) (NEXError, bool) {
	for code, registeredName := range errorNames {
		if registeredName == name {
			return code, true
		}
	}
	return 0, false
}
