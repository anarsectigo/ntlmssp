package http

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/textproto"
	"net/url"
	"strings"

	"github.com/go-logr/logr"
	"github.com/hashicorp/go-cleanhttp"
	"github.com/investigato/ntlmssp"
)

var (
	httpAuthenticateHeader = textproto.CanonicalMIMEHeaderKey("WWW-Authenticate")

	// ErrMalformedEncryptedBody reports a multipart/encrypted body that does not
	// match MS-WSMV 2.2.9.1.1.2: wrong framing, or a length field that does not
	// agree with the bytes present. Returned instead of panicking on a short body.
	ErrMalformedEncryptedBody = errors.New("ntlmssp: malformed encrypted body")

	// ErrResponseUnwrap reports a response that the server accepted and acted on,
	// but which could not be unsealed or verified. The request MUST NOT be resent:
	// the server has already executed it.
	ErrResponseUnwrap = errors.New("ntlmssp: cannot unwrap response")

	// ErrNoAuthChallenge: the server answered an empty handshake leg instead of asking for auth.
	ErrNoAuthChallenge = errors.New("ntlmssp: server answered before authentication completed")
)

type Client struct {
	// gate serializes wrap -> send -> unwrap for the whole client. The NTLM security
	// session carries a sequence number and an RC4 keystream that both sides step in
	// lockstep, so two requests in flight on one client desynchronise it and every
	// later message fails. Do and RoundTrip are safe for concurrent use because of
	// this gate; the exchange itself stays sequential, which is what NTLM requires.
	// This also assumes a single keep-alive connection, which NewClient enforces by
	// refusing a transport with DisableKeepAlives.
	//
	// It is a channel rather than a sync.Mutex so that waiting for it honours the
	// request context. WinRM Receive operations long-poll for up to a minute, so a
	// plain Lock() would make a cancel or a Signal queue behind the poll with no way
	// out, and a call that never returns would strand every later caller on the
	// client. With this, a waiter leaves when its context is done.
	gate       chan struct{}
	http       *http.Client
	ntlm       *ntlmssp.Client
	encryption bool
	sendCBT    bool
	logger     logr.Logger
}

func NewClient(httpClient *http.Client, ntlmClient *ntlmssp.Client, options ...func(*Client) error) (*Client, error) {
	if httpClient == nil {
		httpClient = cleanhttp.DefaultClient()
	}
	if httpClient.Jar == nil {
		httpClient.Jar, _ = cookiejar.New(nil)
	}
	if httpClient.Transport != nil && httpClient.Transport.(*http.Transport).DisableKeepAlives {
		return nil, errors.New("NTLM cannot work without keepalives")
	}

	// FIXME CheckRedirect

	if ntlmClient == nil {
		domain, err := ntlmssp.DefaultDomain()
		if err != nil {
			return nil, err
		}

		workstation, err := ntlmssp.DefaultWorkstation()
		if err != nil {
			return nil, err
		}

		ntlmClient, _ = ntlmssp.NewClient(ntlmssp.SetDomain(domain), ntlmssp.SetWorkstation(workstation), ntlmssp.SetVersion(ntlmssp.DefaultVersion()))
	}

	c := &Client{
		http:   httpClient,
		ntlm:   ntlmClient,
		logger: logr.Discard(),
		gate:   make(chan struct{}, 1),
	}

	if err := c.SetOption(options...); err != nil {
		return nil, err
	}

	return c, nil
}
func (c *Client) RoundTrip(req *http.Request) (*http.Response, error) {
	return c.Do(req)
}
func (c *Client) SetOption(options ...func(*Client) error) error {
	for _, option := range options {
		if err := option(c); err != nil {
			return err
		}
	}
	return nil
}

func SendCBT(value bool) func(*Client) error {
	return func(c *Client) error {
		c.sendCBT = value
		return nil
	}
}

func Encryption(value bool) func(*Client) error {
	return func(c *Client) error {
		c.encryption = value
		return nil
	}
}

func Logger(logger logr.Logger) func(*Client) error {
	return func(c *Client) error {
		c.logger = logger
		return nil
	}
}

func (c *Client) wrap(req *http.Request) error {
	if session := c.ntlm.SecuritySession(); c.ntlm.Complete() && c.encryption && session != nil && req.Body != nil {

		contentType := req.Header.Get(contentTypeHeader)
		if contentType == "" {
			return errors.New("no Content-Type header")
		}

		body, err := io.ReadAll(req.Body)
		if err != nil {
			return err
		}
		bodyLength := len(body)
		sealed, signature, err := session.Wrap(body)
		if err != nil {
			return err
		}

		length := make([]byte, 4)
		binary.LittleEndian.PutUint32(length, uint32(len(signature)))

		// this was originally sending length of the combined payload which led to it being off by 20 bytes (4 bytes for the length field + 16 bytes for the signature)
		body, newContentType, err := Wrap(concat(length, signature, sealed), contentType, bodyLength)
		if err != nil {
			return err
		}

		setBody(req, body)
		req.Header.Set(contentTypeHeader, newContentType)
	}

	return nil
}

func (c *Client) unwrap(resp *http.Response) error {
	if session := c.ntlm.SecuritySession(); c.ntlm.Complete() && c.encryption && session != nil && resp.Body != nil {

		contentType := resp.Header.Get(contentTypeHeader)
		if contentType == "" || !strings.HasPrefix(contentType, "multipart/encrypted") {
			return nil
		}

		defer resp.Body.Close()
		sealed, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}

		data, newContentType, err := Unwrap(sealed, contentType)
		if err != nil {
			return err
		}

		signature, ciphertext, err := splitSealedPayload(data)
		if err != nil {
			return err
		}

		body, err := session.Unwrap(ciphertext, signature)
		if err != nil {
			return err
		}

		resp.Body = io.NopCloser(bytes.NewBuffer(body))
		resp.Header.Set(contentTypeHeader, newContentType)
		resp.Header.Set("Content-Length", fmt.Sprint(len(body)))
	}

	return nil
}

// refactor all the things!
func (c *Client) Do(req *http.Request) (resp *http.Response, err error) {
	if err := c.acquire(req.Context()); err != nil {
		return nil, err
	}
	defer c.release()

	savedBody, err := saveBody(req)
	if err != nil {
		return nil, err
	}
	originalContentType := req.Header.Get(contentTypeHeader)

	if c.ntlm.Complete() {

		if err := c.wrap(req); err != nil {

			return nil, err
		}

		resp, err = c.http.Do(req)
		if err != nil {
			if !isConnectionError(err) {
				return nil, err
			}
			// connection error: fall through to reset + re-auth
		} else if resp.StatusCode == http.StatusUnauthorized ||
			resp.StatusCode == http.StatusBadRequest {
			if err := emptyAndCloseBody(resp.Body); err != nil {
				return nil, err
			}
			// fall through to reset + re-auth
		} else {
			if c.encryption {

				if unwrapErr := c.unwrap(resp); unwrapErr != nil {
					// The server accepted this request and acted on it. Resending it
					// would run the command twice, so the session is reset for the
					// next call and the failure is reported to the caller instead.
					c.ntlm.Reset()
					return nil, fmt.Errorf("%w: %w", ErrResponseUnwrap, unwrapErr)
				}

				return resp, nil
			} else {

				return resp, nil
			}
		}
		c.ntlm.Reset()
		req.Body = io.NopCloser(bytes.NewReader(savedBody))
		req.ContentLength = int64(len(savedBody))
		req.Header.Set(contentTypeHeader, originalContentType)
	}
	withheld := c.setLegBody(req, savedBody)
	resp, err = c.http.Do(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusUnauthorized {
		if withheld {
			_ = emptyAndCloseBody(resp.Body)
			return nil, noAuthChallenge(req)
		}
		// Potentially unseal and check signature
		if err := c.unwrap(resp); err != nil {
			return nil, err
		}

		return resp, nil
	}
	//4. Loop twice:
	for _ = range [2]int{} {
		//- Extract Negotiate token from response header
		ok, input, err := isAuthenticationMethod(resp.Header, "Negotiate")
		if err != nil {
			return nil, err
		}

		if !ok {
			return resp, nil
		}

		var cbt *ntlmssp.ChannelBindings

		if c.sendCBT && resp.TLS != nil {
			cbt = generateChannelBindings(resp.TLS.PeerCertificates[0]) // Presume it's the first one?
		}
		//- Call c.ntlm.Authenticate(input, cbt) to get next token
		b, err := c.ntlm.Authenticate(input, cbt)
		if err != nil {
			return nil, err
		}

		//- Set Authorization: Negotiate <token>
		req.Header.Set("Authorization", "Negotiate "+base64.StdEncoding.EncodeToString(b))

		// Drain and close the previous response body before the next send this is YUUUUUUGE
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			if err = resp.Body.Close(); err != nil {
				return nil, err
			}

			return nil, err
		}
		if err := resp.Body.Close(); err != nil {
			return nil, err
		}

		c.logger.Info("request", req)

		withheld = c.setLegBody(req, savedBody)
		if c.ntlm.Complete() && c.encryption {
			if err := c.wrap(req); err != nil {
				return nil, err
			}
		}

		resp, err = c.http.Do(req)
		if err != nil {
			return nil, err
		}
		//- If not 401: break (AUTHENTICATE got 200)
		if resp.StatusCode != http.StatusUnauthorized {
			break
		}
	}
	if withheld && resp.StatusCode != http.StatusUnauthorized {
		_ = emptyAndCloseBody(resp.Body)
		return nil, noAuthChallenge(req)
	}
	if c.ntlm.Complete() && c.encryption {
		if err := c.unwrap(resp); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

func noAuthChallenge(req *http.Request) error {
	return fmt.Errorf("%w: %s did not ask for NTLM/Negotiate; check the WinRM listener auth settings (Negotiate on)", ErrNoAuthChallenge, req.URL.Host)
}

// setLegBody: with encryption on, legs before the session key go out empty.
func (c *Client) setLegBody(req *http.Request, saved []byte) bool {
	if c.encryption && !c.ntlm.Complete() && len(saved) > 0 {
		setBody(req, nil)
		return true
	}
	setBody(req, saved)
	return false
}

// setBody keeps GetBody in step with Body, so a redirect resends these bytes, not the caller's.
func setBody(req *http.Request, b []byte) {
	req.ContentLength = int64(len(b))
	req.GetBody = func() (io.ReadCloser, error) {
		if len(b) == 0 {
			return http.NoBody, nil
		}
		return io.NopCloser(bytes.NewReader(b)), nil
	}
	req.Body, _ = req.GetBody()
}

// acquire takes the per-client gate, giving up if the context is done first. Callers
// that time out or cancel therefore return promptly instead of waiting behind an
// in-flight long-poll.
func (c *Client) acquire(ctx context.Context) error {
	if c.gate == nil {
		// A Client built without NewClient; nothing to serialize against.
		return nil
	}
	if ctx == nil {
		c.gate <- struct{}{}
		return nil
	}
	select {
	case c.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("ntlmssp: waiting for the session: %w", ctx.Err())
	}
}

func (c *Client) release() {
	if c.gate == nil {
		return
	}
	select {
	case <-c.gate:
	default:
	}
}

// isSessionError reports a failure that means the NTLM session itself is spent, so
// the next sealed operation needs a fresh handshake. It is used only to decide
// whether to Reset, never to decide whether to resend: a 2xx response the server has
// already acted on must not be replayed. io.ErrUnexpectedEOF is deliberately absent
// — it is a framing failure, and matching it here turned one into a silent replay.
func isSessionError(err error) bool {
	return errors.Is(err, ntlmssp.ErrChecksumMismatch) ||
		errors.Is(err, ntlmssp.ErrSeqNumMismatch)
}

// splitSealedPayload splits the MS-WSMV payload "u32 signature length, signature,
// ciphertext" with every length checked, so a short or hostile body is an error
// rather than a panic.
func splitSealedPayload(data []byte) (signature, ciphertext []byte, err error) {
	if len(data) < 4 {
		return nil, nil, fmt.Errorf("%w: payload is %d bytes, need at least 4 for the signature length",
			ErrMalformedEncryptedBody, len(data))
	}
	sigLen := int(binary.LittleEndian.Uint32(data[:4]))
	if sigLen < 0 || sigLen > maxSignatureLen {
		return nil, nil, fmt.Errorf("%w: signature length %d out of range",
			ErrMalformedEncryptedBody, sigLen)
	}
	if 4+sigLen > len(data) {
		return nil, nil, fmt.Errorf("%w: signature length %d exceeds the %d bytes present",
			ErrMalformedEncryptedBody, sigLen, len(data)-4)
	}
	return data[4 : 4+sigLen], data[4+sigLen:], nil
}
func saveBody(req *http.Request) ([]byte, error) {
	if req.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	// need to actually put something there...
	req.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

func emptyAndCloseBody(body io.ReadCloser) error {
	if _, err := io.Copy(io.Discard, body); err != nil {
		if err = body.Close(); err != nil {
			return err
		}
		return err
	}
	return body.Close()
}

func isConnectionError(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(err.Error(), "connection reset")
}

func isAuthenticationMethod(headers http.Header, method string) (ok bool, token []byte, err error) {
	if h, ok := headers[httpAuthenticateHeader]; ok {
		for _, x := range h {
			if x == method {
				return true, nil, nil
			}
			if strings.HasPrefix(x, method+" ") {
				parts := strings.SplitN(x, " ", 2)
				if len(parts) < 2 {
					return true, nil, errors.New("malformed " + method + " header value")
				}
				b, err := base64.StdEncoding.DecodeString(parts[1])
				return true, b, err
			}
		}
	}
	return false, nil, nil
}

func (c *Client) Get(url string) (resp *http.Response, err error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

func (c *Client) Head(url string) (resp *http.Response, err error) {
	req, err := http.NewRequest("HEAD", url, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

func (c *Client) Post(url, contentType string, body io.Reader) (resp *http.Response, err error) {
	req, err := http.NewRequest("POST", url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	return c.Do(req)
}

func (c *Client) PostForm(url string, data url.Values) (resp *http.Response, err error) {
	return c.Post(url, "application/x-www-form-urlencoded", strings.NewReader(data.Encode()))
}
