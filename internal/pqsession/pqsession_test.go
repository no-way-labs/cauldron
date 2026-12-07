package pqsession

import (
	"bytes"
	"net"
	"testing"

	"github.com/no-way-labs/cauldron/internal/secretbox"
)

func TestHandshakeAndBidirectionalRecords(t *testing.T) {
	psk, err := secretbox.Derive([]byte("room-secret"), secretbox.SeanceSalt)
	if err != nil {
		t.Fatal(err)
	}
	defer secretbox.ZeroKey(&psk)

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	type hsResult struct {
		sess *Session
		err  error
	}
	serverDone := make(chan hsResult, 1)
	go func() {
		sess, err := ServerHandshake(sConn, &psk, "seance-v2")
		serverDone <- hsResult{sess, err}
	}()

	clientSess, err := ClientHandshake(cConn, &psk, "seance-v2")
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	defer clientSess.Zero()

	srv := <-serverDone
	if srv.err != nil {
		t.Fatalf("server handshake: %v", srv.err)
	}
	defer srv.sess.Zero()

	// Client -> Server
	box1, err := clientSess.Seal([]byte("hello server"), []byte("aad-1"))
	if err != nil {
		t.Fatal(err)
	}
	plain1, err := srv.sess.Open(box1, []byte("aad-1"))
	if err != nil || !bytes.Equal(plain1, []byte("hello server")) {
		t.Fatalf("c2s open = %q, %v", plain1, err)
	}

	// Replay of box1 must fail sequence check.
	if _, err := srv.sess.Open(box1, []byte("aad-1")); err == nil {
		t.Fatal("replayed frame accepted")
	}

	// Reflection back to client must fail (directional keys).
	if _, err := clientSess.Open(box1, []byte("aad-1")); err == nil {
		t.Fatal("reflected frame accepted")
	}

	// Server -> Client
	box2, err := srv.sess.Seal([]byte("hello client"), []byte("aad-2"))
	if err != nil {
		t.Fatal(err)
	}
	// Tampered AAD must fail without advancing sequence.
	if _, err := clientSess.Open(box2, []byte("wrong-aad")); err == nil {
		t.Fatal("tampered AAD accepted")
	}
	plain2, err := clientSess.Open(box2, []byte("aad-2"))
	if err != nil || !bytes.Equal(plain2, []byte("hello client")) {
		t.Fatalf("s2c open = %q, %v", plain2, err)
	}
}

func TestHandshakeRejectsWrongPSKAndDomain(t *testing.T) {
	pskA, _ := secretbox.Derive([]byte("secret-a"), secretbox.MittSalt)
	pskB, _ := secretbox.Derive([]byte("secret-b"), secretbox.MittSalt)
	defer secretbox.ZeroKey(&pskA)
	defer secretbox.ZeroKey(&pskB)

	for _, tc := range []struct {
		name    string
		cKey    *secretbox.Key
		sKey    *secretbox.Key
		cDomain string
		sDomain string
	}{
		{"wrong_psk", &pskA, &pskB, "mitt-v2", "mitt-v2"},
		{"wrong_domain", &pskA, &pskA, "mitt-v2", "seance-v2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cConn, sConn := net.Pipe()
			defer cConn.Close()
			defer sConn.Close()

			serverErr := make(chan error, 1)
			go func() {
				_, err := ServerHandshake(sConn, tc.sKey, tc.sDomain)
				_ = sConn.Close()
				serverErr <- err
			}()

			_, cErr := ClientHandshake(cConn, tc.cKey, tc.cDomain)
			_ = cConn.Close()
			sErr := <-serverErr
			if sErr == nil || cErr == nil {
				t.Fatalf("expected handshake rejection: client=%v server=%v", cErr, sErr)
			}
		})
	}
}
