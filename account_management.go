package nex

// Account Management (protocol 25) method identifiers.
const (
	AccountMethodCreateAccount uint32 = iota + 1
	AccountMethodDeleteAccount
	AccountMethodDisableAccount
	AccountMethodChangePassword
	AccountMethodTestCapability
	AccountMethodGetName
	AccountMethodGetAccountData
	AccountMethodGetPrivateData
	AccountMethodGetPublicData
	AccountMethodGetMultiplePublicData
	AccountMethodUpdateAccountName
	AccountMethodUpdateAccountEmail
	AccountMethodUpdateCustomData
	AccountMethodFindByNameRegex
	AccountMethodUpdateAccountExpiryDate
	AccountMethodUpdateAccountEffectiveDate
	AccountMethodUpdateStatus
	AccountMethodGetStatus
	AccountMethodGetLastConnectionStats
	AccountMethodResetPassword
	AccountMethodCreateAccountWithCustomData
	AccountMethodRetrieveAccount
	AccountMethodUpdateAccount
	AccountMethodChangePasswordByGuest
	AccountMethodFindByNameLike
	AccountMethodCustomCreateAccount
	AccountMethodNintendoCreateAccount
	AccountMethodLookupOrCreateAccount
	AccountMethodDisconnectPrincipal
	AccountMethodDisconnectAllPrincipals
)

// AccountManagementClient forwards packed method parameters to protocol 25.
// The service varies by NEX version; Call keeps those method payloads explicit.
type AccountManagementClient struct{ ProtocolClient }

func NewAccountManagementClient(invoker RMCInvoker) *AccountManagementClient {
	return &AccountManagementClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolAccountManagement}}
}
