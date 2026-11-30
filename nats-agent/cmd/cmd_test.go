package cmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"

	"github.com/Superm4n97/artifacts/nats-agent/pkg/agent"
	"github.com/Superm4n97/artifacts/nats-agent/pkg/event"
)

const (
	testToken = "cpa_test_token"
	testUUID  = "01a2034e-79ce-7397-b3d0-ac67b916df3c"
	testCode  = "s5vjhdqq2ke3fuohnhtpolcyjq"
)

var publishArgs = []string{
	"--backupSessionName", "bs-1",
	"--backupSessionNamespace", "demo",
	"--backupConfigurationName", "bc-1",
	"--message", "backup done",
	"--phase", "Succeeded",
}

// tlsCert makes a self-signed CA-capable cert for 127.0.0.1 and returns the server's
// TLS config and the PEM to put in the Secret as ca.crt.
func tlsCert(t *testing.T) (*tls.Config, []byte) {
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
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}, certPEM
}

// startServer runs an in-process TLS nats-server with token auth. It has no auth
// callout, so it ignores the sentinel and user/pass and grants no code: the CLI falls
// back to the code computed from AGENT_UUID.
func startServer(t *testing.T) (*server.Server, []byte) {
	t.Helper()
	tlsCfg, caPEM := tlsCert(t)
	s, err := server.NewServer(&server.Options{
		Host:          "127.0.0.1",
		Port:          server.RANDOM_PORT,
		NoLog:         true,
		NoSigs:        true,
		Authorization: testToken,
		TLS:           true,
		TLSConfig:     tlsCfg,
		TLSTimeout:    2,
	})
	if err != nil {
		t.Fatal(err)
	}
	go s.Start()
	if !s.ReadyForConnections(5 * time.Second) {
		t.Fatal("nats-server not ready")
	}
	t.Cleanup(s.Shutdown)
	return s, caPEM
}

func secretDir(t *testing.T, s *server.Server, caPEM []byte, token string) string {
	t.Helper()
	dir := t.TempDir()
	url := fmt.Sprintf("tls://127.0.0.1:%d", s.Addr().(*net.TCPAddr).Port)
	for k, v := range map[string]string{
		"AGENT_KIND":    "backup",
		"AGENT_UUID":    testUUID,
		"NATS_SENTINEL": "eyJ.sentinel.jwt",
		"NATS_TENANT":   "01a2034e-4163-7d1d-a7a6-704b04bac5c7",
		"NATS_TOKEN":    token + "\n",
		"NATS_URLS":     url,
		"ca.crt":        string(caPEM),
	} {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// platform subscribes as the ingress would and answers each event with header.
func platform(t *testing.T, s *server.Server, caPEM []byte, header nats.Header) chan *nats.Msg {
	t.Helper()
	return platformSeq(t, s, caPEM, header)
}

// platformSeq answers the i-th event with headers[i], and every later one with the last.
func platformSeq(t *testing.T, s *server.Server, caPEM []byte, headers ...nats.Header) chan *nats.Msg {
	t.Helper()
	var n int
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	nc, err := nats.Connect(s.ClientURL(), nats.Token(testToken),
		nats.Secure(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	got := make(chan *nats.Msg, 16)
	_, err = nc.Subscribe(event.Subject(testCode), func(m *nats.Msg) {
		h := headers[min(n, len(headers)-1)]
		n++
		got <- m
		_ = m.RespondMsg(&nats.Msg{Header: h, Data: []byte("{}")})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}
	return got
}

// noSleep replaces sleep and returns the waits the command asked for.
func noSleep(t *testing.T) *[]time.Duration {
	t.Helper()
	var waits []time.Duration
	sleep = func(d time.Duration) { waits = append(waits, d) }
	t.Cleanup(func() { sleep = time.Sleep })
	return &waits
}

// drain returns every message the platform got, waiting briefly for stragglers.
func drain(got chan *nats.Msg) []*nats.Msg {
	var msgs []*nats.Msg
	for {
		select {
		case m := <-got:
			msgs = append(msgs, m)
		case <-time.After(200 * time.Millisecond):
			return msgs
		}
	}
}

func serviceErr(code, desc string) nats.Header {
	return nats.Header{"Nats-Service-Error-Code": []string{code}, "Nats-Service-Error": []string{desc}}
}

func run(args ...string) (string, error) {
	root := NewRootCmd()
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs(args)
	err := root.Execute()
	return out.String() + errOut.String(), err
}

func TestPublish(t *testing.T) {
	fixed := time.Date(2026, 11, 25, 13, 0, 0, 0, time.UTC)
	now = func() time.Time { return fixed }
	t.Cleanup(func() { now = time.Now })

	s, caPEM := startServer(t)
	got := platform(t, s, caPEM, nil)
	dir := secretDir(t, s, caPEM, testToken)

	out, err := run(append([]string{"publish", "--secret-dir", dir, "--timeout", "3s"}, publishArgs...)...)
	if err != nil {
		t.Fatalf("publish: %v\n%s", err, out)
	}

	var m *nats.Msg
	select {
	case m = <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("platform got nothing")
	}
	if m.Subject != testCode+".backup.events" {
		t.Errorf("subject = %q", m.Subject)
	}
	id, err := uuid.Parse(m.Header.Get("Nats-Msg-Id"))
	if err != nil || id.Version() != 7 {
		t.Errorf("Nats-Msg-Id = %q, want a UUIDv7 (%v)", m.Header.Get("Nats-Msg-Id"), err)
	}
	if got := m.Header.Get("schema-name"); got != "backup.session" {
		t.Errorf("schema-name = %q", got)
	}
	if got := m.Header.Get("schema-version"); got != "v1" {
		t.Errorf("schema-version = %q", got)
	}
	var ev event.Backup
	if err := json.Unmarshal(m.Data, &ev); err != nil {
		t.Fatal(err)
	}
	want := event.Backup{
		BackupSessionName: "bs-1", BackupSessionNamespace: "demo", BackupConfigurationName: "bc-1",
		Message: "backup done", Phase: "Succeeded", Kind: "backup", UUID: testUUID, Time: fixed,
	}
	if ev != want {
		t.Errorf("event =\n%+v\nwant\n%+v", ev, want)
	}
	if !strings.Contains(out, `"backupSessionName":"bs-1"`) {
		t.Errorf("stdout lacks the event: %s", out)
	}
}

func TestPublishRefused(t *testing.T) {
	for _, code := range []string{"400", "422", "500"} {
		t.Run(code, func(t *testing.T) {
			waits := noSleep(t)
			s, caPEM := startServer(t)
			got := platform(t, s, caPEM, serviceErr(code, "the message does not match its schema"))
			dir := secretDir(t, s, caPEM, testToken)

			_, err := run(append([]string{"publish", "--secret-dir", dir, "--timeout", "3s"}, publishArgs...)...)
			var se *agent.ServiceError
			if err == nil || !asServiceError(err, &se) || se.Code != code {
				t.Fatalf("want %s ServiceError, got %v", code, err)
			}
			if n := len(drain(got)); n != 1 {
				t.Errorf("platform got %d events, want 1 (no retry)", n)
			}
			if len(*waits) != 0 {
				t.Errorf("waited %v, want no retry", *waits)
			}
		})
	}
}

func TestPublishRetries(t *testing.T) {
	for _, code := range []string{"429", "503"} {
		t.Run(code, func(t *testing.T) {
			waits := noSleep(t)
			s, caPEM := startServer(t)
			got := platformSeq(t, s, caPEM, serviceErr(code, "try later"), serviceErr(code, "try later"), nil)
			dir := secretDir(t, s, caPEM, testToken)

			out, err := run(append([]string{"publish", "--secret-dir", dir, "--timeout", "3s"}, publishArgs...)...)
			if err != nil {
				t.Fatalf("publish: %v\n%s", err, out)
			}
			msgs := drain(got)
			if len(msgs) != 3 {
				t.Fatalf("platform got %d events, want 3", len(msgs))
			}
			for _, m := range msgs[1:] {
				if m.Header.Get("Nats-Msg-Id") != msgs[0].Header.Get("Nats-Msg-Id") {
					t.Errorf("retry Nats-Msg-Id %q != first %q", m.Header.Get("Nats-Msg-Id"), msgs[0].Header.Get("Nats-Msg-Id"))
				}
				if string(m.Data) != string(msgs[0].Data) {
					t.Errorf("retry body changed:\n%s\n%s", m.Data, msgs[0].Data)
				}
			}
			if want := []time.Duration{2 * time.Second, 4 * time.Second}; !slices.Equal(*waits, want) {
				t.Errorf("waits = %v, want %v", *waits, want)
			}
		})
	}
}

func TestPublishGivesUp(t *testing.T) {
	waits := noSleep(t)
	s, caPEM := startServer(t)
	got := platform(t, s, caPEM, serviceErr("503", "unavailable"))
	dir := secretDir(t, s, caPEM, testToken)

	_, err := run(append([]string{"publish", "--secret-dir", dir, "--timeout", "3s",
		"--max-attempts", "7", "--retry-wait", "5s"}, publishArgs...)...)
	var se *agent.ServiceError
	if err == nil || !asServiceError(err, &se) || se.Code != "503" || !strings.Contains(err.Error(), "gave up after 7 attempts") {
		t.Fatalf("want to give up on 503 after 7 attempts, got %v", err)
	}
	if n := len(drain(got)); n != 7 {
		t.Errorf("platform got %d events, want 7", n)
	}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second}
	if !slices.Equal(*waits, want) {
		t.Errorf("waits = %v, want %v", *waits, want)
	}
}

func TestPublishFlagsReachHeaders(t *testing.T) {
	s, caPEM := startServer(t)
	got := platform(t, s, caPEM, nil)
	dir := secretDir(t, s, caPEM, testToken)
	const id = "0196f3a2-7c1e-7000-8000-000000000001"

	out, err := run(append([]string{"publish", "--secret-dir", dir, "--timeout", "3s",
		"--schema-name", "backup.restore", "--msg-id", id}, publishArgs...)...)
	if err != nil {
		t.Fatalf("publish: %v\n%s", err, out)
	}
	m := drain(got)[0]
	if m.Header.Get("schema-name") != "backup.restore" || m.Header.Get("Nats-Msg-Id") != id {
		t.Fatalf("headers = %v", m.Header)
	}
}

func TestPublishNoResponders(t *testing.T) {
	waits := noSleep(t)
	s, caPEM := startServer(t)
	dir := secretDir(t, s, caPEM, testToken)
	_, err := run(append([]string{"publish", "--secret-dir", dir, "--timeout", "2s", "--max-attempts", "3"}, publishArgs...)...)
	if err == nil || !errors.Is(err, nats.ErrNoResponders) || !strings.Contains(err.Error(), "gave up after 3 attempts") {
		t.Fatalf("want no responders after 3 attempts, got %v", err)
	}
	if len(*waits) != 2 {
		t.Errorf("waits = %v, want 2 retries", *waits)
	}
}

func TestPublishBadToken(t *testing.T) {
	s, caPEM := startServer(t)
	dir := secretDir(t, s, caPEM, "cpa_wrong")
	_, err := run(append([]string{"publish", "--secret-dir", dir, "--timeout", "2s"}, publishArgs...)...)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "authorization violation") {
		t.Fatalf("want authorization violation, got %v", err)
	}
}

func TestWhoami(t *testing.T) {
	s, caPEM := startServer(t)
	dir := secretDir(t, s, caPEM, testToken)
	out, err := run("whoami", "--secret-dir", dir, "--timeout", "3s")
	if err != nil {
		t.Fatalf("whoami: %v\n%s", err, out)
	}
	if !strings.Contains(out, "computed "+testCode) {
		t.Fatalf("whoami output: %s", out)
	}
}

func TestPublishFlags(t *testing.T) {
	dir := t.TempDir() // never read: flag errors come first
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"all missing", []string{"publish", "--secret-dir", dir},
			`required flag(s) "backupConfigurationName", "backupSessionName", "backupSessionNamespace", "message", "phase" not set`},
		{"one missing", append([]string{"publish", "--secret-dir", dir}, publishArgs[:8]...),
			`required flag(s) "phase" not set`},
		{"empty value", append(append([]string{"publish", "--secret-dir", dir}, publishArgs[:8]...), "--phase", " "),
			"empty value for: phase"},
		{"subject-suffix removed", append([]string{"publish", "--subject-suffix", "x"}, publishArgs...),
			"unknown flag: --subject-suffix"},
		{"asJSON removed", append([]string{"publish", "--asJSON"}, publishArgs...),
			"unknown flag: --asJSON"},
		{"no positional args", append([]string{"publish", "extra"}, publishArgs...),
			`unknown command "extra"`},
		{"bad schema-name", append([]string{"publish", "--secret-dir", dir, "--schema-name", "backup"}, publishArgs...),
			`schema-name "backup" is not one of: backup.session, backup.restore, backup.snapshot`},
		{"bad msg-id", append([]string{"publish", "--secret-dir", dir, "--msg-id", "not-a-uuid"}, publishArgs...),
			`msg-id "not-a-uuid" is not a UUID`},
		{"zero attempts", append([]string{"publish", "--secret-dir", dir, "--max-attempts", "0"}, publishArgs...),
			"max-attempts must be at least 1"},
		{"negative retry-wait", append([]string{"publish", "--secret-dir", dir, "--retry-wait", "-1s"}, publishArgs...),
			"retry-wait must not be negative"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := run(tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestPublishMissingSecret(t *testing.T) {
	_, err := run(append([]string{"publish", "--secret-dir", t.TempDir()}, publishArgs...)...)
	if err == nil || !strings.Contains(err.Error(), "NATS_") && !strings.Contains(err.Error(), "AGENT_") {
		t.Fatalf("want missing key error, got %v", err)
	}
}

func asServiceError(err error, target **agent.ServiceError) bool {
	return errors.As(err, target)
}
