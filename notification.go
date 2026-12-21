package nex

const NotificationMethodProcessEvent uint32 = 1

const (
	NotificationParticipate           uint32 = 3001
	NotificationEndParticipation      uint32 = 3008
	NotificationAddedToGathering      uint32 = 122000
	NotificationGatheringUnregistered uint32 = 109000
	NotificationHostChanged           uint32 = 110000
)

// NotificationEvent is the Switch NEX notification event structure.
type NotificationEvent struct {
	PID    PID
	Type   uint32
	Param1 uint64
	Param2 uint64
	Text   string
	Param3 uint64
}

func (NotificationEvent) MaxVersion(Settings) uint8 { return 0 }

func (event NotificationEvent) SaveNEX(writer *Writer, _ uint8) error {
	writer.PID(event.PID)
	writer.Uint32(event.Type)
	writer.Uint64(event.Param1)
	writer.Uint64(event.Param2)
	writer.String(event.Text)
	writer.Uint64(event.Param3)
	return writer.Err()
}

func (event *NotificationEvent) LoadNEX(reader *Reader, _ uint8) error {
	event.PID = reader.PID()
	event.Type = reader.Uint32()
	event.Param1 = reader.Uint64()
	event.Param2 = reader.Uint64()
	event.Text = reader.String()
	event.Param3 = reader.Uint64()
	return reader.Err()
}
