package covenant

import (
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/no-way-labs/cauldron/internal/frame"
	"github.com/no-way-labs/cauldron/internal/pqsession"
	"github.com/no-way-labs/cauldron/internal/secretbox"
)

const pqDomain = "covenant-v2"

func sendEncrypted(writer io.Writer, writeMu *sync.Mutex, session *pqsession.Session, messageType byte, sender string, payload []byte, now time.Time) error {
	if len(payload) > frame.MaxPayloadLen {
		return frame.ErrPayload
	}
	if session == nil {
		return fmt.Errorf("covenant: nil pq session")
	}
	timestamp := uint64(now.Unix())
	aad := frame.AAD(messageType, timestamp, sender, len(payload))
	if writeMu != nil {
		writeMu.Lock()
		defer writeMu.Unlock()
	}
	box, err := session.Seal(payload, aad)
	if err != nil {
		return err
	}
	defer secretbox.Zero(box.Ciphertext)
	value := frame.Frame{
		Type: messageType, Timestamp: timestamp, Sender: sender,
		Nonce: box.Nonce, Tag: box.Tag, Ciphertext: box.Ciphertext,
	}
	if err := frame.Write(writer, value, ValidMessageType); err != nil {
		return fmt.Errorf("covenant: send frame: %w", err)
	}
	return nil
}

func readEncrypted(reader io.Reader, session *pqsession.Session) (frame.Frame, []byte, error) {
	value, err := frame.Read(reader, ValidMessageType)
	if err != nil {
		return frame.Frame{}, nil, err
	}
	if session == nil {
		secretbox.Zero(value.Ciphertext)
		return value, nil, fmt.Errorf("covenant: nil pq session")
	}
	aad := frame.AAD(value.Type, value.Timestamp, value.Sender, len(value.Ciphertext))
	plaintext, err := session.Open(secretbox.Box{
		Nonce: value.Nonce, Tag: value.Tag, Ciphertext: value.Ciphertext,
	}, aad)
	secretbox.Zero(value.Ciphertext)
	if err != nil {
		return value, nil, fmt.Errorf("covenant: decrypt frame: %w", err)
	}
	return value, plaintext, nil
}
