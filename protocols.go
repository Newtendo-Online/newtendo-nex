package nex

// Common NEX RMC protocol IDs shared by many titles. Games may define more.
const (
	ProtocolRemoteLog             uint16 = 1
	ProtocolNATTraversal          uint16 = 3
	ProtocolTicketGranting        uint16 = 10
	ProtocolSecureConnection      uint16 = 11
	ProtocolNotifications         uint16 = 14
	ProtocolHealth                uint16 = 18
	ProtocolMonitoring            uint16 = 19
	ProtocolFriends               uint16 = 20
	ProtocolMatchmaking           uint16 = 21
	ProtocolMessaging             uint16 = 23
	ProtocolPersistentStore       uint16 = 24
	ProtocolAccountManagement     uint16 = 25
	ProtocolMessageDelivery       uint16 = 27
	ProtocolMatchmakingExtension  uint16 = 50
	ProtocolNintendoNotifications uint16 = 100
)

const (
	MethodPingDaemon uint32 = iota + 1
	MethodPingDatabase
	MethodRunSanityCheck
	MethodFixSanityErrors
)

// Ticket granting method identifiers used by the Switch authentication service.
const (
	MethodValidateAndRequestTicket               uint32 = 1
	MethodValidateAndRequestTicketWithCustomData uint32 = 2
	MethodRequestTicket                          uint32 = 3
	MethodGetPID                                 uint32 = 4
	MethodGetName                                uint32 = 5
	MethodValidateAndRequestTicketWithParam      uint32 = 6
)

// Protocol is a title-aware service that can register its methods on a Server.
type Protocol interface {
	ID() uint16
	RegisterEndpoint(*EndPoint)
}
