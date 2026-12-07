//lint:file-ignore ST1005 Legacy error capitalization is part of mitt's CLI compatibility surface.
package mitt

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/no-way-labs/cauldron/internal/pqsession"
	"github.com/no-way-labs/cauldron/internal/secretbox"
)

const (
	MaxPayloadBytes = uint64(1 << 30)
	pqDomain        = "mitt-v2"
)

var ErrTimeout = errors.New("mitt: transfer timed out")

type payloadKind uint8

const (
	payloadFile payloadKind = iota
	payloadStdin
	payloadText
)

// Payload describes one file, stdin stream, or literal text transfer.
type Payload struct {
	kind   payloadKind
	path   string
	reader io.Reader
	text   string
}

func FilePayload(path string) Payload       { return Payload{kind: payloadFile, path: path} }
func StdinPayload(reader io.Reader) Payload { return Payload{kind: payloadStdin, reader: reader} }
func TextPayload(text string) Payload       { return Payload{kind: payloadText, text: text} }

type payloadData struct {
	filename string
	data     []byte
}

// Send performs the post-quantum ML-KEM-1024 handshake, sends encrypted
// metadata and AAD-bound payload, and verifies the authenticated ack.
func Send(ctx context.Context, address string, payload Payload, key *secretbox.Key, timeout time.Duration) error {
	if timeout < 0 {
		return errors.New("mitt: timeout cannot be negative")
	}
	loaded, err := loadPayload(payload)
	if err != nil {
		return err
	}
	defer secretbox.Zero(loaded.data)
	if len(loaded.filename) == 0 || len(loaded.filename) > 65535 {
		return errors.New("Filename too long")
	}

	dialer := net.Dialer{Timeout: timeout}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		if isTimeout(err) {
			return ErrTimeout
		}
		return fmt.Errorf("Connection failed to %s: %w", address, err)
	}
	defer connection.Close()
	if timeout > 0 {
		if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
			return fmt.Errorf("set transfer timeout: %w", err)
		}
	}

	session, err := pqsession.ClientHandshake(connection, key, pqDomain)
	if err != nil {
		if isTimeout(err) {
			return ErrTimeout
		}
		return fmt.Errorf("handshake failed: %w", err)
	}
	defer session.Zero()

	metaPlain := encodeMetadata(loaded.filename, uint64(len(loaded.data)))
	metaBox, err := session.Seal(metaPlain, []byte("mitt-v2-meta"))
	secretbox.Zero(metaPlain)
	if err != nil {
		return fmt.Errorf("encrypt metadata: %w", err)
	}
	defer secretbox.Zero(metaBox.Ciphertext)

	var metaLen [4]byte
	binary.BigEndian.PutUint32(metaLen[:], uint32(len(metaBox.Ciphertext)))

	dataAAD := mittDataAAD(loaded.filename, uint64(len(loaded.data)))
	dataBox, err := session.Seal(loaded.data, dataAAD)
	if err != nil {
		return fmt.Errorf("encrypt payload: %w", err)
	}
	defer secretbox.Zero(dataBox.Ciphertext)

	if err := writeParts(connection,
		metaLen[:], metaBox.Nonce[:], metaBox.Tag[:], metaBox.Ciphertext,
		dataBox.Nonce[:], dataBox.Tag[:], dataBox.Ciphertext,
	); err != nil {
		if isTimeout(err) {
			return ErrTimeout
		}
		return fmt.Errorf("send payload: %w", err)
	}

	var ackBox secretbox.Box
	ackBox.Ciphertext = make([]byte, 1)
	if _, err := io.ReadFull(connection, ackBox.Nonce[:]); err != nil {
		if isTimeout(err) {
			return ErrTimeout
		}
		return errors.New("No acknowledgment from server")
	}
	if _, err := io.ReadFull(connection, ackBox.Tag[:]); err != nil {
		if isTimeout(err) {
			return ErrTimeout
		}
		return errors.New("No acknowledgment from server")
	}
	if _, err := io.ReadFull(connection, ackBox.Ciphertext); err != nil {
		if isTimeout(err) {
			return ErrTimeout
		}
		return errors.New("No acknowledgment from server")
	}
	ack, err := session.Open(ackBox, []byte("mitt-v2-ack"))
	if err != nil || len(ack) != 1 || ack[0] != 0 {
		return errors.New("Server rejected transfer")
	}
	return nil
}

func encodeMetadata(filename string, size uint64) []byte {
	out := make([]byte, 0, 2+len(filename)+8)
	out = binary.BigEndian.AppendUint16(out, uint16(len(filename)))
	out = append(out, filename...)
	out = binary.BigEndian.AppendUint64(out, size)
	return out
}

func mittDataAAD(filename string, size uint64) []byte {
	aad := make([]byte, 0, len("mitt-v2-data:")+2+len(filename)+8)
	aad = append(aad, "mitt-v2-data:"...)
	aad = binary.BigEndian.AppendUint16(aad, uint16(len(filename)))
	aad = append(aad, filename...)
	aad = binary.BigEndian.AppendUint64(aad, size)
	return aad
}

func loadPayload(payload Payload) (payloadData, error) {
	switch payload.kind {
	case payloadFile:
		file, err := os.Open(payload.path)
		if err != nil {
			return payloadData{}, fmt.Errorf("Failed to read file: %w", err)
		}
		defer file.Close()
		data, err := readPayload(file)
		if err != nil {
			return payloadData{}, fmt.Errorf("Failed to read file: %w", err)
		}
		return payloadData{filename: filepath.Base(payload.path), data: data}, nil
	case payloadStdin:
		if payload.reader == nil {
			return payloadData{}, errors.New("Failed to read stdin: nil reader")
		}
		data, err := readPayload(payload.reader)
		if err != nil {
			return payloadData{}, fmt.Errorf("Failed to read stdin: %w", err)
		}
		return payloadData{filename: "stdin", data: data}, nil
	case payloadText:
		if uint64(len(payload.text)) > MaxPayloadBytes {
			return payloadData{}, fmt.Errorf("text exceeds %d bytes", MaxPayloadBytes)
		}
		return payloadData{filename: "text.txt", data: []byte(payload.text)}, nil
	default:
		return payloadData{}, errors.New("mitt: invalid payload kind")
	}
}

func readPayload(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, int64(MaxPayloadBytes)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(data)) > MaxPayloadBytes {
		secretbox.Zero(data)
		return nil, fmt.Errorf("payload exceeds %d bytes", MaxPayloadBytes)
	}
	return data, nil
}

func writeParts(writer io.Writer, parts ...[]byte) error {
	for _, part := range parts {
		if _, err := io.Copy(writer, bytes.NewReader(part)); err != nil {
			return err
		}
	}
	return nil
}

func isTimeout(err error) bool {
	var networkError net.Error
	return errors.As(err, &networkError) && networkError.Timeout()
}
