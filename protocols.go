package nex

// Common NEX RMC protocol IDs shared by many titles. Games may define more.
const (
	ProtocolRemoteLog             uint16 = 1
	ProtocolNATTraversal          uint16 = 3
	ProtocolTicketGranting        uint16 = 10
	ProtocolSecureConnection      uint16 = 11
	ProtocolNotifications         uint16 = 14
	ProtocolMonitoring            uint16 = 19
	ProtocolMatchmaking           uint16 = 21
	ProtocolMessaging             uint16 = 23
	ProtocolPersistentStore       uint16 = 24
	ProtocolAccountManagement     uint16 = 25
	ProtocolMatchmakingExtension  uint16 = 50
	ProtocolNintendoNotifications uint16 = 100
	ProtocolNintendoMatchmaking   uint16 = 109
	ProtocolUtility               uint16 = 110
	ProtocolRanking               uint16 = 112
	ProtocolDataStore             uint16 = 115
	ProtocolDebug                 uint16 = 116
	ProtocolServiceItem           uint16 = 119
	ProtocolMatchmakeReferee      uint16 = 120
	ProtocolSubscriber            uint16 = 121
	ProtocolRanking2              uint16 = 122
	ProtocolAAUser                uint16 = 123
	ProtocolScreening             uint16 = 124
)

// Protocol is a service implementation that registers its method handlers on
// an endpoint. ID identifies the protocol namespace used in each RMC message.
type Protocol interface {
	ID() uint16
	RegisterEndpoint(*Endpoint)
}
