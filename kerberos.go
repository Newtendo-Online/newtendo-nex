package nex

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// DeriveKey returns MD5(MD5(password) || littleEndian(PID)). Token-based
// Switch login may receive its source key from a different authentication flow.
func DeriveKey(password string, pid uint64) []byte {
	key, _ := DeriveKeyNew([]byte(password), pid, 1, 1)
	return key
}

// DeriveKeyForSettings applies the key derivation selected by a NEX profile.
func DeriveKeyForSettings(settings Settings, password []byte, pid uint64) ([]byte, error) {
	return settings.DeriveKey(password, pid)
}

// DeriveKeyOld applies the legacy repeated-MD5 NEX key derivation profile.
func DeriveKeyOld(password []byte, pid uint64, baseCount, pidCount uint32) ([]byte, error) {
	if baseCount == 0 || pidCount == 0 {
		return nil, errors.New("nex: key derivation counts must be positive")
	}
	count := uint64(baseCount) + pid%uint64(pidCount)
	if count > 1<<20 {
		return nil, errors.New("nex: key derivation count exceeds safety limit")
	}
	key := append([]byte(nil), password...)
	for index := uint64(0); index < count; index++ {
		digest := md5.Sum(key)
		key = append(key[:0], digest[:]...)
	}
	return key, nil
}

// DeriveKeyNew applies the NEX derivation that mixes the little-endian PID.
func DeriveKeyNew(password []byte, pid uint64, baseCount, pidCount uint32) ([]byte, error) {
	if baseCount == 0 || pidCount == 0 {
		return nil, errors.New("nex: key derivation counts must be positive")
	}
	key := append([]byte(nil), password...)
	for index := uint32(0); index < baseCount; index++ {
		digest := md5.Sum(key)
		key = append(key[:0], digest[:]...)
	}
	var principal [8]byte
	binary.LittleEndian.PutUint64(principal[:], pid)
	key = append(key, principal[:]...)
	if pidCount > 1<<20 {
		return nil, errors.New("nex: key derivation count exceeds safety limit")
	}
	for index := uint32(0); index < pidCount; index++ {
		digest := md5.Sum(key)
		key = append(key[:0], digest[:]...)
	}
	return key, nil
}

// KerberosEncrypt applies NEX RC4 encryption and appends an HMAC-MD5 checksum.
func KerberosEncrypt(key, plaintext []byte) ([]byte, error) {
	if len(key) == 0 {
		return nil, errors.New("nex: empty Kerberos key")
	}

	cipher, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}

	result := make([]byte, len(plaintext)+md5.Size)
	cipher.XORKeyStream(result[:len(plaintext)], plaintext)

	mac := hmac.New(md5.New, key)
	_, _ = mac.Write(result[:len(plaintext)])
	copy(result[len(plaintext):], mac.Sum(nil))
	return result, nil
}

// KerberosDecrypt verifies the appended HMAC-MD5 before decrypting.
func KerberosDecrypt(key, ciphertext []byte) ([]byte, error) {
	if len(key) == 0 || len(ciphertext) < md5.Size {
		return nil, errors.New("nex: invalid Kerberos ciphertext")
	}

	body := ciphertext[:len(ciphertext)-md5.Size]
	tag := ciphertext[len(ciphertext)-md5.Size:]
	mac := hmac.New(md5.New, key)
	_, _ = mac.Write(body)
	if !hmac.Equal(tag, mac.Sum(nil)) {
		return nil, errors.New("nex: Kerberos ticket HMAC mismatch")
	}

	cipher, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plaintext := make([]byte, len(body))
	cipher.XORKeyStream(plaintext, body)
	return plaintext, nil
}

// ClientTicket is the user-decryptable Kerberos ticket returned by service 10.
type ClientTicket struct {
	SessionKey []byte
	TargetPID  uint64
	Internal   []byte
	Attributes string
}

// ServerTicket is the inner ticket encrypted for the secure server.
type ServerTicket struct {
	Issued     DateTime
	SourcePID  uint64
	SessionKey []byte
}

// Fresh reports whether a ticket was issued within maxAge of now.
func (ticket ServerTicket) Fresh(now time.Time, maxAge time.Duration) bool {
	issued := ticket.Issued.Time()
	age := now.Sub(issued)
	return age >= 0 && age <= maxAge
}

// MarshalBinary serializes the server-side ticket fields without encryption.
func (ticket ServerTicket) MarshalBinary() ([]byte, error) {
	writer := NewStreamOut()
	writer.Uint64(uint64(ticket.Issued))
	writer.Uint64(ticket.SourcePID)
	writer.data = append(writer.data, ticket.SessionKey...)
	return writer.Bytes()
}

// ParseServerTicket decodes the plaintext fields of an internal server ticket.
func ParseServerTicket(data []byte, keySize int) (ServerTicket, error) {
	if keySize != 16 && keySize != 32 {
		return ServerTicket{}, errors.New("nex: invalid ticket session key size")
	}
	if len(data) != 16+keySize {
		return ServerTicket{}, errors.New("nex: invalid internal ticket length")
	}

	reader := NewStreamIn(data)
	ticket := ServerTicket{
		Issued:    DateTime(reader.Uint64()),
		SourcePID: reader.Uint64(),
	}
	ticket.SessionKey = append([]byte(nil), reader.take(keySize)...)
	return ticket, reader.Err()
}

// MarshalBinary serializes and encrypts a client ticket with the source key.
func (ticket ClientTicket) MarshalBinary(sourceKey []byte) ([]byte, error) {
	if len(ticket.SessionKey) != 16 && len(ticket.SessionKey) != 32 {
		return nil, errors.New("nex: Switch session key must be 16 or 32 bytes")
	}

	writer := NewStreamOut()
	writer.data = append(writer.data, ticket.SessionKey...)
	writer.Uint64(ticket.TargetPID)
	writer.Buffer(ticket.Internal)
	if ticket.Attributes != "" {
		writer.String(ticket.Attributes)
	}

	plaintext, err := writer.Bytes()
	if err != nil {
		return nil, err
	}
	return KerberosEncrypt(sourceKey, plaintext)
}

// ParseClientTicket authenticates and decodes a client ticket.
func ParseClientTicket(data, sourceKey []byte, keySize int) (ClientTicket, error) {
	if keySize != 16 && keySize != 32 {
		return ClientTicket{}, errors.New("nex: invalid ticket session key size")
	}
	plaintext, err := KerberosDecrypt(sourceKey, data)
	if err != nil {
		return ClientTicket{}, err
	}

	reader := NewStreamIn(plaintext)
	ticket := ClientTicket{
		SessionKey: append([]byte(nil), reader.take(keySize)...),
		TargetPID:  reader.Uint64(),
		Internal:   reader.Buffer(),
	}
	if reader.Remaining() > 0 {
		ticket.Attributes = reader.String()
	}
	if err := reader.Err(); err != nil {
		return ClientTicket{}, err
	}
	return ticket, nil
}

// ParseClientTicketWithSettings parses a ticket using the configured key size.
func ParseClientTicketWithSettings(settings Settings, data, sourceKey []byte) (ClientTicket, error) {
	if err := settings.Validate(); err != nil {
		return ClientTicket{}, err
	}
	return ParseClientTicket(data, sourceKey, int(settings.KeySize))
}

// MakeInternalTicket creates the newer Switch inner-ticket format. It wraps
// encrypted ticket data with a random Buffer key as used by current servers.
func MakeInternalTicket(targetKey []byte, ticket ServerTicket) ([]byte, error) {
	if len(targetKey) == 0 {
		return nil, errors.New("nex: empty target key")
	}
	plaintext, err := ticket.MarshalBinary()
	if err != nil {
		return nil, err
	}

	randomKey := make([]byte, 16)
	if _, err := rand.Read(randomKey); err != nil {
		return nil, err
	}
	material := append(append([]byte(nil), targetKey...), randomKey...)
	derivedKey := md5.Sum(material)
	ciphertext, err := KerberosEncrypt(derivedKey[:], plaintext)
	if err != nil {
		return nil, err
	}

	writer := NewStreamOut()
	writer.Buffer(randomKey)
	writer.Buffer(ciphertext)
	return writer.Bytes()
}

// MakeLegacyInternalTicket creates the older ticket format without a random
// wrapper key. Some NEX backends still use this format.
func MakeLegacyInternalTicket(targetKey []byte, ticket ServerTicket) ([]byte, error) {
	if len(targetKey) == 0 {
		return nil, errors.New("nex: empty target key")
	}
	plaintext, err := ticket.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return KerberosEncrypt(targetKey, plaintext)
}

// OpenInternalTicket parses old or new Switch inner tickets. Set newFormat for
// the random-key wrapper used by current Nintendo Switch NEX servers.
func OpenInternalTicket(data, targetKey []byte, keySize int, newFormat bool) (ServerTicket, error) {
	key := append([]byte(nil), targetKey...)
	ciphertext := data
	if newFormat {
		reader := NewStreamIn(data)
		randomKey := reader.Buffer()
		ciphertext = reader.Buffer()
		if err := reader.Err(); err != nil {
			return ServerTicket{}, err
		}
		key = append(key, randomKey...)
		derivedKey := md5.Sum(key)
		key = derivedKey[:]
	}

	plaintext, err := KerberosDecrypt(key, ciphertext)
	if err != nil {
		return ServerTicket{}, err
	}
	return ParseServerTicket(plaintext, keySize)
}

// OpenInternalTicketWithSettings selects ticket layout and key size from the
// configured NEX profile.
func OpenInternalTicketWithSettings(settings Settings, data, targetKey []byte) (ServerTicket, error) {
	if err := settings.Validate(); err != nil {
		return ServerTicket{}, err
	}
	return OpenInternalTicket(data, targetKey, int(settings.KeySize), settings.TicketVersion == 1)
}

// IssueTicket builds both halves of a Switch ticket using the newer internal
// format. Callers still decide account policy and which target key to use.
func IssueTicket(sourceKey, targetKey []byte, sourcePID, targetPID uint64, sessionKey []byte, issued DateTime, attributes string) ([]byte, error) {
	inner := ServerTicket{Issued: issued, SourcePID: sourcePID, SessionKey: sessionKey}
	internal, err := MakeInternalTicket(targetKey, inner)
	if err != nil {
		return nil, err
	}
	outer := ClientTicket{SessionKey: sessionKey, TargetPID: targetPID, Internal: internal, Attributes: attributes}
	return outer.MarshalBinary(sourceKey)
}

// IssueTicketWithSettings generates a session key and builds both ticket
// halves according to the profile's key size and ticket version.
func IssueTicketWithSettings(settings Settings, sourceKey, targetKey []byte, sourcePID, targetPID uint64, issued DateTime, attributes string) ([]byte, []byte, error) {
	if err := settings.Validate(); err != nil {
		return nil, nil, err
	}
	sessionKey := make([]byte, int(settings.KeySize))
	if _, err := rand.Read(sessionKey); err != nil {
		return nil, nil, err
	}
	inner := ServerTicket{Issued: issued, SourcePID: sourcePID, SessionKey: sessionKey}
	var internal []byte
	var err error
	if settings.TicketVersion == 1 {
		internal, err = MakeInternalTicket(targetKey, inner)
	} else {
		internal, err = MakeLegacyInternalTicket(targetKey, inner)
	}
	if err != nil {
		return nil, nil, err
	}
	outer := ClientTicket{
		SessionKey: sessionKey,
		TargetPID:  targetPID,
		Internal:   internal,
		Attributes: attributes,
	}
	clientTicket, err := outer.MarshalBinary(sourceKey)
	if err != nil {
		return nil, nil, err
	}
	return clientTicket, sessionKey, nil
}

// BuildSecureConnectPayload creates the pair of NEX Buffers used by secure
// server CONNECT: the internal ticket and encrypted PID/CID/check value.
func BuildSecureConnectPayload(ticket ClientTicket, sourcePID uint64, connectionID, responseCheck uint32) ([]byte, error) {
	writer := NewStreamOut()
	writer.Buffer(ticket.Internal)

	authenticator := NewStreamOut()
	authenticator.Uint64(sourcePID)
	authenticator.Uint32(connectionID)
	authenticator.Uint32(responseCheck)
	plaintext, err := authenticator.Bytes()
	if err != nil {
		return nil, err
	}
	ciphertext, err := KerberosEncrypt(ticket.SessionKey, plaintext)
	if err != nil {
		return nil, err
	}
	writer.Buffer(ciphertext)
	return writer.Bytes()
}

// ParseSecureConnectPayload reverses BuildSecureConnectPayload for servers.
func ParseSecureConnectPayload(data, targetKey []byte, keySize int, newFormat bool) (ServerTicket, uint32, uint32, error) {
	reader := NewStreamIn(data)
	internal := reader.Buffer()
	authenticator := reader.Buffer()
	if err := reader.Err(); err != nil {
		return ServerTicket{}, 0, 0, err
	}

	ticket, err := OpenInternalTicket(internal, targetKey, keySize, newFormat)
	if err != nil {
		return ServerTicket{}, 0, 0, err
	}
	plaintext, err := KerberosDecrypt(ticket.SessionKey, authenticator)
	if err != nil {
		return ServerTicket{}, 0, 0, err
	}
	authReader := NewStreamIn(plaintext)
	pid := authReader.Uint64()
	connectionID := authReader.Uint32()
	responseCheck := authReader.Uint32()
	if err := authReader.Err(); err != nil {
		return ServerTicket{}, 0, 0, err
	}
	if pid != ticket.SourcePID {
		return ServerTicket{}, 0, 0, fmt.Errorf("nex: Kerberos source PID mismatch")
	}
	return ticket, connectionID, responseCheck, nil
}

// SecureConnectHandler creates a PRUDPLite CONNECT callback for a secure
// endpoint. It validates the ticket and returns the NEX response-check buffer.
func SecureConnectHandler(targetKey []byte, keySize int, newFormat bool, maxAge time.Duration) func(context.Context, *Session, []byte) ([]byte, uint32) {
	if maxAge <= 0 {
		maxAge = 2 * time.Minute
	}
	return func(_ context.Context, session *Session, payload []byte) ([]byte, uint32) {
		ticket, connectionID, responseCheck, err := ParseSecureConnectPayload(payload, targetKey, keySize, newFormat)
		if err != nil || !ticket.Fresh(time.Now().UTC(), maxAge) {
			return nil, uint32(ErrRVNotAuthenticated)
		}
		session.PID = PID(ticket.SourcePID)
		session.ConnectionID = connectionID

		checkWriter := NewStreamOut()
		checkWriter.Uint32(responseCheck + 1)
		checkData, err := checkWriter.Bytes()
		if err != nil {
			return nil, uint32(ErrCoreInitialization)
		}
		responseWriter := NewStreamOut()
		responseWriter.Buffer(checkData)
		response, err := responseWriter.Bytes()
		if err != nil {
			return nil, uint32(ErrCoreInitialization)
		}
		return response, 0
	}
}

// SecureConnectHandlerWithSettings configures ticket validation from Settings.
func SecureConnectHandlerWithSettings(targetKey []byte, settings Settings, maxAge time.Duration) func(context.Context, *Session, []byte) ([]byte, uint32) {
	if err := settings.Validate(); err != nil {
		return func(context.Context, *Session, []byte) ([]byte, uint32) {
			return nil, uint32(ErrCoreInvalidArgument)
		}
	}
	return SecureConnectHandler(targetKey, int(settings.KeySize), settings.TicketVersion == 1, maxAge)
}
