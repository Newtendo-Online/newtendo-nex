package nex

import "sort"

// ProtocolInfo describes a protocol ID commonly used by Switch NEX.
type ProtocolInfo struct {
	ID   uint16
	Name string
}

var knownProtocols = []ProtocolInfo{
	{ProtocolRemoteLog, "RemoteLog"},
	{ProtocolNATTraversal, "NATTraversal"},
	{ProtocolTicketGranting, "TicketGranting"},
	{ProtocolSecureConnection, "SecureConnection"},
	{ProtocolNotifications, "Notifications"},
	{ProtocolMonitoring, "Monitoring"},
	{ProtocolMatchmaking, "Matchmaking"},
	{ProtocolMessaging, "Messaging"},
	{ProtocolPersistentStore, "PersistentStore"},
	{ProtocolAccountManagement, "AccountManagement"},
	{ProtocolMatchmakingExtension, "MatchmakingExtension"},
	{ProtocolNintendoNotifications, "NintendoNotifications"},
	{ProtocolNintendoMatchmaking, "NintendoMatchmaking"},
	{ProtocolUtility, "Utility"},
	{ProtocolRanking, "Ranking"},
	{ProtocolDataStore, "DataStore"},
	{ProtocolDebug, "Debug"},
	{ProtocolServiceItem, "ServiceItem"},
	{ProtocolMatchmakeReferee, "MatchmakeReferee"},
	{ProtocolSubscriber, "Subscriber"},
	{ProtocolRanking2, "Ranking2"},
	{ProtocolAAUser, "AAUser"},
	{ProtocolScreening, "Screening"},
}

// KnownProtocols returns the common protocol IDs in ascending order.
// The returned slice is independent of the package's internal catalogue.
func KnownProtocols() []ProtocolInfo {
	protocols := append([]ProtocolInfo(nil), knownProtocols...)
	sort.Slice(protocols, func(i, j int) bool { return protocols[i].ID < protocols[j].ID })
	return protocols
}

// ProtocolName returns the common name for id, or an empty string when the ID
// belongs to a title-specific extension.
func ProtocolName(id uint16) string {
	for _, protocol := range knownProtocols {
		if protocol.ID == id {
			return protocol.Name
		}
	}
	return ""
}
