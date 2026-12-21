package nex

// These service clients preserve NintendoClients' protocol and method IDs.
// Their Call methods accept encoded NEX parameters because many structures are
// versioned by the individual NEX revision or game title.

const (
	RemoteLogMethodLog uint32 = 1
)

type RemoteLogClient struct{ ProtocolClient }

func NewRemoteLogClient(invoker RMCInvoker) *RemoteLogClient {
	return &RemoteLogClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolRemoteLog}}
}

const (
	MonitoringMethodPingDaemon uint32 = iota + 1
	MonitoringMethodGetClusterMembers
)

type MonitoringClient struct{ ProtocolClient }

func NewMonitoringClient(invoker RMCInvoker) *MonitoringClient {
	return &MonitoringClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolMonitoring}}
}

const (
	NintendoNotificationMethodProcessEvent uint32 = iota + 1
	NintendoNotificationMethodProcessEventAlt
)

type NintendoNotificationClient struct{ ProtocolClient }

func NewNintendoNotificationClient(invoker RMCInvoker) *NintendoNotificationClient {
	return &NintendoNotificationClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolNintendoNotifications}}
}

const (
	UtilityMethodAcquireUniqueID uint32 = iota + 1
	UtilityMethodAcquireUniqueIDWithPassword
	UtilityMethodAssociateUniqueIDWithPID
	UtilityMethodAssociateUniqueIDsWithPID
	UtilityMethodGetAssociatedUniqueIDWithPID
	UtilityMethodGetAssociatedUniqueIDsWithPID
	UtilityMethodGetIntegerSettings
	UtilityMethodGetStringSettings
)

type UtilityClient struct{ ProtocolClient }

func NewUtilityClient(invoker RMCInvoker) *UtilityClient {
	return &UtilityClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolUtility}}
}

const (
	SubscriberMethodHello uint32 = iota + 1
	SubscriberMethodPostContent
	SubscriberMethodGetContent
	SubscriberMethodFollow
	SubscriberMethodUnfollowAllAndFollow
	SubscriberMethodUnfollow
	SubscriberMethodGetFollowing
	SubscriberMethodGetFollower
	SubscriberMethodGetNumberOfFollowers
	SubscriberMethodGetTimeline
	SubscriberMethodDeleteContent
	SubscriberMethodGetContentMulti
	SubscriberMethodUpdateUserStatus
	SubscriberMethodGetFriendUserStatuses
	SubscriberMethodGetUserStatuses
)

type SubscriberClient struct{ ProtocolClient }

func NewSubscriberClient(invoker RMCInvoker) *SubscriberClient {
	return &SubscriberClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolSubscriber}}
}

const (
	ScreeningMethodReportDataStoreContent uint32 = iota + 1
	ScreeningMethodReportUser
)

type ScreeningClient struct{ ProtocolClient }

func NewScreeningClient(invoker RMCInvoker) *ScreeningClient {
	return &ScreeningClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolScreening}}
}

const (
	DebugMethodEnableAPIRecorder uint32 = iota + 1
	DebugMethodDisableAPIRecorder
	DebugMethodIsAPIRecorderEnabled
	DebugMethodGetAPICalls
	DebugMethodSetExcludeJoinedMatchmakeSession
	DebugMethodGetExcludeJoinedMatchmakeSession
	DebugMethodGetAPICallSummary
)

type DebugClient struct{ ProtocolClient }

func NewDebugClient(invoker RMCInvoker) *DebugClient {
	return &DebugClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolDebug}}
}

const (
	AAUserMethodRegisterApplication uint32 = iota + 1
	AAUserMethodUnregisterApplication
	AAUserMethodSetApplicationInfo
	AAUserMethodGetApplicationInfo
)

type AAUserClient struct{ ProtocolClient }

func NewAAUserClient(invoker RMCInvoker) *AAUserClient {
	return &AAUserClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolAAUser}}
}

const (
	Ranking2MethodPutScore uint32 = iota + 1
	Ranking2MethodGetCommonData
	Ranking2MethodPutCommonData
	Ranking2MethodDeleteCommonData
	Ranking2MethodGetRanking
	Ranking2MethodGetRankingByPrincipalID
	Ranking2MethodGetCategorySetting
	Ranking2MethodGetRankingChart
	Ranking2MethodGetRankingCharts
	Ranking2MethodGetEstimateScoreRank
)

type Ranking2Client struct{ ProtocolClient }

func NewRanking2Client(invoker RMCInvoker) *Ranking2Client {
	return &Ranking2Client{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolRanking2}}
}

const (
	MatchmakeRefereeMethodStartRound uint32 = iota + 1
	MatchmakeRefereeMethodGetStartRoundParam
	MatchmakeRefereeMethodEndRound
	MatchmakeRefereeMethodEndRoundWithoutReport
	MatchmakeRefereeMethodGetRoundParticipants
	MatchmakeRefereeMethodGetNotSummarizedRound
	MatchmakeRefereeMethodGetRound
	MatchmakeRefereeMethodGetStatsPrimary
	MatchmakeRefereeMethodGetStatsPrimaries
	MatchmakeRefereeMethodGetStatsAll
	MatchmakeRefereeMethodCreateStats
	MatchmakeRefereeMethodGetOrCreateStats
	MatchmakeRefereeMethodResetStats
)

type MatchmakeRefereeClient struct{ ProtocolClient }

func NewMatchmakeRefereeClient(invoker RMCInvoker) *MatchmakeRefereeClient {
	return &MatchmakeRefereeClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolMatchmakeReferee}}
}

// ServiceItemClient forwards title/version-specific Service Item calls.
type ServiceItemClient struct{ ProtocolClient }

func NewServiceItemClient(invoker RMCInvoker) *ServiceItemClient {
	return &ServiceItemClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolServiceItem}}
}
