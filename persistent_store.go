package nex

// Persistent Store method identifiers (protocol 24).
const (
	PersistentStoreMethodFindByGroup uint32 = iota + 1
	PersistentStoreMethodInsertItem
	PersistentStoreMethodRemoveItem
	PersistentStoreMethodGetItem
	PersistentStoreMethodInsertCustomItem
	PersistentStoreMethodGetCustomItem
	PersistentStoreMethodFindItemsBySQLQuery
)

// PersistentStoreClient provides access to protocol 24.
type PersistentStoreClient struct{ ProtocolClient }

func NewPersistentStoreClient(invoker RMCInvoker) *PersistentStoreClient {
	return &PersistentStoreClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolPersistentStore}}
}
