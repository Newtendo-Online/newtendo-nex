package nex

import "context"

// MessageRecipientType describes the NEX messaging destination.
type MessageRecipientType uint32

// Messaging method IDs (protocol 23).
const (
	MessagingMethodDeliverMessage uint32 = iota + 1
	MessagingMethodGetNumberOfMessages
	MessagingMethodGetMessageHeaders
	MessagingMethodRetrieveAllMessagesWithinRange
	MessagingMethodRetrieveMessages
	MessagingMethodDeleteMessages
	MessagingMethodDeleteAllMessages
)

const (
	MessageRecipientPrincipal uint32 = 1
	MessageRecipientGathering uint32 = 2
)

// MessageRecipient identifies a NEX account or gathering recipient.
type MessageRecipient struct {
	Type        MessageRecipientType
	PID         uint64
	GatheringID uint32
}

func (MessageRecipient) MaxVersion(Settings) uint8 { return 0 }

func (value MessageRecipient) SaveNEX(writer *Writer, _ uint8) error {
	writer.Uint32(uint32(value.Type))
	writer.Uint64(value.PID)
	writer.Uint32(value.GatheringID)
	return writer.Err()
}

func (value *MessageRecipient) LoadNEX(reader *Reader, _ uint8) error {
	value.Type = MessageRecipientType(reader.Uint32())
	value.PID = reader.Uint64()
	value.GatheringID = reader.Uint32()
	return reader.Err()
}

func (value MessageRecipient) MarshalNEX() ([]byte, error) {
	writer := NewWriter()
	if err := EncodeStructure(writer, &value); err != nil {
		return nil, err
	}
	return writer.Bytes()
}

// MessagingClient exposes common Messaging calls with raw method payloads.
// Use Call for title-specific message structures.
type MessagingClient struct{ ProtocolClient }

func NewMessagingClient(invoker RMCInvoker) *MessagingClient {
	return &MessagingClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolMessaging}}
}

func (client *MessagingClient) GetNumberOfMessages(ctx context.Context) (uint32, error) {
	data, err := client.Call(ctx, MessagingMethodGetNumberOfMessages, nil)
	if err != nil {
		return 0, err
	}
	var result uint32
	err = decodeMethodResponse(data, func(reader *Reader) error { result = reader.Uint32(); return reader.Err() })
	return result, err
}

func (client *MessagingClient) DeleteAllMessages(ctx context.Context) error {
	_, err := client.Call(ctx, MessagingMethodDeleteAllMessages, nil)
	return err
}
