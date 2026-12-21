package nex

import (
	"bytes"
	"testing"
)

func TestKerberosRejectsTamperedCiphertext(t *testing.T) {
	ciphertext, err := KerberosEncrypt([]byte("account-key"), []byte("ticket-data"))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext[len(ciphertext)/2] ^= 0x80
	if _, err := KerberosDecrypt([]byte("account-key"), ciphertext); err == nil {
		t.Fatal("KerberosDecrypt accepted a modified ciphertext")
	}
}

func TestLegacyInternalTicketRoundTrip(t *testing.T) {
	key := []byte("legacy-server-key")
	want := ServerTicket{
		Issued:     DateTimeNow(),
		SourcePID:  0x1020304050607080,
		SessionKey: bytes.Repeat([]byte{0x3c}, 16),
	}
	ciphertext, err := MakeLegacyInternalTicket(key, want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenInternalTicket(ciphertext, key, len(want.SessionKey), false)
	if err != nil {
		t.Fatal(err)
	}
	if got.SourcePID != want.SourcePID || got.Issued != want.Issued || !bytes.Equal(got.SessionKey, want.SessionKey) {
		t.Fatalf("legacy ticket round trip mismatch: got %#v want %#v", got, want)
	}
}
