package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
)

const (
	testToken    = "cpa_test_token"
	testTenant   = "01a2034e-4163-7d1d-a7a6-704b04bac5c7"
	testSentinel = "eyJ.sentinel.jwt"
	platformUser = "platform"
	grantSubject = "abc.backup.events"
)

// connectOpts is what the server saw in an agent's CONNECT.
type connectOpts struct {
	token, user, pass, sig string
	nonce                  []byte
}

// fakeAuth accepts the token, records each agent CONNECT, and grants agents publish on
// grantSubject (and the user info request) only. The platform user gets everything.
type fakeAuth struct {
	mu   sync.Mutex
	seen []connectOpts
}

func (a *fakeAuth) Check(c server.ClientAuthentication) bool {
	o := c.GetOpts()
	if o.Token != testToken {
		return false
	}
	if o.Username == platformUser {
		c.RegisterUser(&server.User{Username: platformUser})
		return true
	}
	a.mu.Lock()
	a.seen = append(a.seen, connectOpts{o.Token, o.Username, o.Password, o.Sig, c.GetNonce()})
	a.mu.Unlock()
	c.RegisterUser(&server.User{
		Username: o.Username,
		Permissions: &server.Permissions{
			Publish:   &server.SubjectPermission{Allow: []string{"$SYS.REQ.USER.INFO", grantSubject}},
			Subscribe: &server.SubjectPermission{Allow: []string{"_INBOX.>"}},
		},
	})
	return true
}

func (a *fakeAuth) last(t *testing.T) connectOpts {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.seen) == 0 {
		t.Fatal("server saw no agent CONNECT")
	}
	return a.seen[len(a.seen)-1]
}

// selfSigned returns a server TLS config for 127.0.0.1 and its CA PEM.
func selfSigned(t *testing.T) (*tls.Config, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-nats"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pair, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}, certPEM
}

type testEnv struct {
	srv   *server.Server
	auth  *fakeAuth
	caPEM []byte
	cfg   Config
}

// newEnv starts an in-process TLS nats-server and writes an agent Secret for it.
func newEnv(t *testing.T) *testEnv {
	t.Helper()
	tlsCfg, caPEM := selfSigned(t)
	auth := &fakeAuth{}
	s, err := server.NewServer(&server.Options{
		Host:                       "127.0.0.1",
		Port:                       server.RANDOM_PORT,
		NoLog:                      true,
		NoSigs:                     true,
		TLS:                        true,
		TLSConfig:                  tlsCfg,
		TLSTimeout:                 2,
		CustomClientAuthentication: auth,
	})
	if err != nil {
		t.Fatal(err)
	}
	go s.Start()
	if !s.ReadyForConnections(5 * time.Second) {
		t.Fatal("nats-server not ready")
	}
	t.Cleanup(s.Shutdown)

	sec := baseSecret()
	sec["NATS_URLS"] = fmt.Sprintf("tls://127.0.0.1:%d", s.Addr().(*net.TCPAddr).Port)
	sec["NATS_TENANT"] = testTenant
	sec["NATS_SENTINEL"] = testSentinel
	sec["NATS_TOKEN"] = testToken + "\n"
	sec["ca.crt"] = string(caPEM)
	cfg, err := LoadConfig(writeSecret(t, sec), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return &testEnv{srv: s, auth: auth, caPEM: caPEM, cfg: cfg}
}

func (e *testEnv) connect(t *testing.T) *Client {
	t.Helper()
	c, err := Connect(e.cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

// respond answers every message on subject with reply, and sends what it got on the channel.
func (e *testEnv) respond(t *testing.T, subject string, reply *nats.Msg) chan *nats.Msg {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(e.caPEM)
	nc, err := nats.Connect(e.srv.ClientURL(), nats.UserInfo(platformUser, ""), nats.Token(testToken),
		nats.Secure(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	got := make(chan *nats.Msg, 4)
	if _, err := nc.Subscribe(subject, func(m *nats.Msg) {
		got <- m
		_ = m.RespondMsg(reply)
	}); err != nil {
		t.Fatal(err)
	}
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestConnectCredentials(t *testing.T) {
	e := newEnv(t)
	e.connect(t)

	got := e.auth.last(t)
	if got.token != testToken {
		t.Errorf("token = %q, want %q (trailing newline must be trimmed)", got.token, testToken)
	}
	if got.user != testTenant {
		t.Errorf("user = %q, want tenant %q", got.user, testTenant)
	}
	// The server discards the JWT outside operator mode, so the sentinel itself is not
	// visible here (e2e covers it through auth callout); the signature it implies is.
	if got.sig == "" {
		t.Error("no signature: the sentinel JWT was not sent with a signing callback")
	}
	if !nkeys.IsValidPublicUserKey(got.pass) {
		t.Fatalf("password %q is not a user public key", got.pass)
	}
	// The signature must be the inbox key's signature over the server nonce.
	kp, err := nkeys.FromPublicKey(got.pass)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := decodeSig(got.sig)
	if err != nil {
		t.Fatalf("decode sig: %v", err)
	}
	if err := kp.Verify(got.nonce, sig); err != nil {
		t.Errorf("signature does not verify with the password key: %v", err)
	}
}

func TestConnectFreshInboxKeyEachTime(t *testing.T) {
	e := newEnv(t)
	e.connect(t)
	first := e.auth.last(t).pass
	e.connect(t)
	if second := e.auth.last(t).pass; second == first {
		t.Fatalf("both connections used inbox key %s", first)
	}
}

func TestConnectRereadsToken(t *testing.T) {
	e := newEnv(t)
	tokenFile := filepath.Join(e.cfg.Dir, "NATS_TOKEN")
	if err := os.WriteFile(tokenFile, []byte("cpa_wrong"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Connect(e.cfg); err == nil || !strings.Contains(strings.ToLower(err.Error()), "authorization violation") {
		t.Fatalf("want authorization violation with the old token, got %v", err)
	}
	if err := os.WriteFile(tokenFile, []byte(testToken), 0o600); err != nil {
		t.Fatal(err)
	}
	e.connect(t) // the rotated token is read without reloading the config
}

func TestConnectUntrustedCA(t *testing.T) {
	e := newEnv(t)
	_, other := selfSigned(t)
	if err := os.WriteFile(e.cfg.CAFile, other, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Connect(e.cfg)
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("want certificate error, got %v", err)
	}
}

func TestConnectNoServer(t *testing.T) {
	e := newEnv(t)
	e.srv.Shutdown()
	e.srv.WaitForShutdown()
	if _, err := Connect(e.cfg); err == nil || !strings.HasPrefix(err.Error(), "connect: ") {
		t.Fatalf("want connect error, got %v", err)
	}
}

func TestUserInfo(t *testing.T) {
	e := newEnv(t)
	c := e.connect(t)
	info, err := c.UserInfo()
	if err != nil {
		t.Fatal(err)
	}
	if info.Code != "abc" {
		t.Errorf("Code = %q, want abc (from grant %v)", info.Code, info.PublishAllow)
	}
	if info.Identity != testTenant {
		t.Errorf("Identity = %q, want %q", info.Identity, testTenant)
	}
}

func TestUserInfoClosed(t *testing.T) {
	e := newEnv(t)
	c := e.connect(t)
	c.Close()
	if _, err := c.UserInfo(); err == nil || !errors.Is(err, nats.ErrConnectionClosed) {
		t.Fatalf("want connection closed, got %v", err)
	}
}

func TestRequest(t *testing.T) {
	e := newEnv(t)
	got := e.respond(t, grantSubject, &nats.Msg{Data: []byte(`{"ok":true}`)})
	c := e.connect(t)

	h := nats.Header{"Nats-Msg-Id": []string{"id-1"}}
	reply, err := c.Request(grantSubject, []byte("payload"), h)
	if err != nil {
		t.Fatal(err)
	}
	if string(reply.Data) != `{"ok":true}` {
		t.Errorf("reply = %q", reply.Data)
	}
	m := <-got
	if string(m.Data) != "payload" || m.Header.Get("Nats-Msg-Id") != "id-1" {
		t.Errorf("platform got data=%q header=%v", m.Data, m.Header)
	}
	if want := "_INBOX." + e.auth.last(t).pass + "."; !strings.HasPrefix(m.Reply, want) {
		t.Errorf("reply subject %q does not start with %q", m.Reply, want)
	}
}

func TestRequestServiceError(t *testing.T) {
	e := newEnv(t)
	e.respond(t, grantSubject, &nats.Msg{Header: nats.Header{
		"Nats-Service-Error-Code": []string{"429"},
		"Nats-Service-Error":      []string{"slow down"},
	}})
	c := e.connect(t)

	reply, err := c.Request(grantSubject, nil, nil)
	var se *ServiceError
	if !errors.As(err, &se) {
		t.Fatalf("want *ServiceError, got %v", err)
	}
	if se.Code != "429" || se.Description != "slow down" {
		t.Errorf("ServiceError = %+v", se)
	}
	if reply == nil {
		t.Error("reply should be returned with the service error")
	}
	if !Retryable(err) {
		t.Error("429 should be retryable")
	}
}

func TestRequestNoResponders(t *testing.T) {
	e := newEnv(t)
	c := e.connect(t)
	_, err := c.Request(grantSubject, nil, nil)
	if !errors.Is(err, nats.ErrNoResponders) || !strings.Contains(err.Error(), grantSubject) {
		t.Fatalf("want no responders naming the subject, got %v", err)
	}
	if !Retryable(err) {
		t.Error("no responders should be retryable")
	}
}

func TestRequestOutsideGrant(t *testing.T) {
	e := newEnv(t)
	e.cfg.Timeout = 500 * time.Millisecond
	c := e.connect(t)
	_, err := c.Request("other.backup.events", nil, nil)
	if !errors.Is(err, nats.ErrPermissionViolation) {
		t.Fatalf("want permissions violation instead of timeout, got %v", err)
	}
	if Retryable(err) {
		t.Error("permissions violation should not be retryable")
	}
}

// decodeSig decodes the CONNECT sig field, which nats.go sends as raw URL base64.
func decodeSig(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
