package http

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/investigato/ntlmssp"
)

// CHALLENGE from MS-NLMP 4.2.4.3, same fixture as TestClient.
var handshakeChallenge = []byte{
	0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00,
	0x02, 0x00, 0x00, 0x00, 0x2f, 0x82, 0x88, 0xe2,
	0x38, 0x00, 0x00, 0x00, 0x33, 0x82, 0x8a, 0xe2,
	0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x24, 0x00, 0x24, 0x00, 0x44, 0x00, 0x00, 0x00,
	0x06, 0x00, 0x70, 0x17, 0x00, 0x00, 0x00, 0x0f,
	0x53, 0x00, 0x65, 0x00, 0x72, 0x00, 0x76, 0x00,
	0x65, 0x00, 0x72, 0x00, 0x02, 0x00, 0x0c, 0x00,
	0x44, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x61, 0x00,
	0x69, 0x00, 0x6e, 0x00, 0x01, 0x00, 0x0c, 0x00,
	0x53, 0x00, 0x65, 0x00, 0x72, 0x00, 0x76, 0x00,
	0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00,
}

var handshakeSecret = []byte(`<s:Envelope><s:Body>-cert_password hunter2</s:Body></s:Envelope>`)

type leg struct {
	auth        string
	contentType string
	body        []byte
}

// handshakeServer plays the three NTLM legs and records each request.
type handshakeServer struct {
	mu   sync.Mutex
	legs []leg

	answerFirstLeg bool // reply 200 to the unauthenticated leg
	redirect       bool // answer every request to / with a 307 to /wsman
}

func (s *handshakeServer) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	auth := r.Header.Get("Authorization")

	s.mu.Lock()
	s.legs = append(s.legs, leg{auth: auth, contentType: r.Header.Get(contentTypeHeader), body: body})
	s.mu.Unlock()

	if s.redirect && r.URL.Path == "/" {
		http.Redirect(w, r, "/wsman", http.StatusTemporaryRedirect)
		return
	}

	switch {
	case auth == "":
		if s.answerFirstLeg {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("WWW-Authenticate", "Negotiate")
		w.WriteHeader(http.StatusUnauthorized)
	case isNTLMType(auth, 1):
		w.Header().Set("WWW-Authenticate", "Negotiate "+base64.StdEncoding.EncodeToString(handshakeChallenge))
		w.WriteHeader(http.StatusUnauthorized)
	default:
		// AUTHENTICATE: accept with an unsealed reply.
		w.WriteHeader(http.StatusOK)
	}
}

func isNTLMType(auth string, t byte) bool {
	token, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Negotiate "))
	return err == nil && len(token) > 8 && token[8] == t
}

func newHandshakeClient(t *testing.T, srv *handshakeServer, encryption bool) (*Client, string) {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(srv.handler))
	t.Cleanup(ts.Close)

	ntlmClient, err := ntlmssp.NewClient(
		ntlmssp.SetDomain("Domain"),
		ntlmssp.SetUserInfo("User", "Password", nil),
		ntlmssp.SetWorkstation("COMPUTER"),
		ntlmssp.SetVersion(ntlmssp.DefaultVersion()),
	)
	if err != nil {
		t.Fatalf("ntlm client: %v", err)
	}
	c, err := NewClient(ts.Client(), ntlmClient, Encryption(encryption))
	if err != nil {
		t.Fatalf("http client: %v", err)
	}
	return c, ts.URL
}

func postSecret(t *testing.T, c *Client, url string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(handshakeSecret))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set(contentTypeHeader, "application/soap+xml;charset=UTF-8")
	return c.Do(req)
}

// SCM-15623: no body in clear before sealing.
func TestDoWithholdsBodyUntilSealed(t *testing.T) {
	srv := &handshakeServer{}
	c, url := newHandshakeClient(t, srv, true)

	resp, err := postSecret(t, c, url)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()

	if len(srv.legs) != 3 {
		t.Fatalf("legs = %d, want 3", len(srv.legs))
	}
	for i, l := range srv.legs[:2] {
		if len(l.body) != 0 {
			t.Errorf("leg %d sent %d body bytes before the session key existed", i+1, len(l.body))
		}
	}
	last := srv.legs[2]
	if !strings.HasPrefix(last.contentType, "multipart/encrypted") {
		t.Errorf("leg 3 Content-Type = %q, want multipart/encrypted", last.contentType)
	}
	for i, l := range srv.legs {
		if bytes.Contains(l.body, []byte("hunter2")) {
			t.Errorf("leg %d carried the secret in clear", i+1)
		}
	}
}

func TestDoRefusesReplyWithoutChallenge(t *testing.T) {
	srv := &handshakeServer{answerFirstLeg: true}
	c, url := newHandshakeClient(t, srv, true)

	_, err := postSecret(t, c, url)
	if !errors.Is(err, ErrNoAuthChallenge) {
		t.Fatalf("err = %v, want ErrNoAuthChallenge", err)
	}
	if !strings.Contains(err.Error(), strings.TrimPrefix(url, "http://")) {
		t.Errorf("err %q does not name the host", err)
	}
	if len(srv.legs) != 1 || len(srv.legs[0].body) != 0 {
		t.Fatalf("server saw %+v, want one empty leg", srv.legs)
	}
}

// A redirect must resend the empty or sealed bytes, never the caller's body.
func TestDoRedirectDoesNotReplayClearBody(t *testing.T) {
	srv := &handshakeServer{redirect: true}
	c, url := newHandshakeClient(t, srv, true)

	resp, err := postSecret(t, c, url)
	if err == nil {
		resp.Body.Close()
	}
	if len(srv.legs) < 2 {
		t.Fatalf("legs = %d, want the redirects followed", len(srv.legs))
	}
	for i, l := range srv.legs {
		if bytes.Contains(l.body, []byte("hunter2")) {
			t.Errorf("request %d carried the secret in clear", i+1)
		}
	}
}

// Without encryption (HTTPS) the behaviour is unchanged.
func TestDoKeepsBodyWithoutEncryption(t *testing.T) {
	srv := &handshakeServer{}
	c, url := newHandshakeClient(t, srv, false)

	resp, err := postSecret(t, c, url)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()

	for i, l := range srv.legs {
		if !bytes.Equal(l.body, handshakeSecret) {
			t.Errorf("leg %d body = %q, want the request body", i+1, l.body)
		}
	}
}
