package model

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"mime"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeSMTPServer struct {
	t        *testing.T
	listener net.Listener
	cert     tls.Certificate
	startTLS bool

	mu       sync.Mutex
	from     string
	rcpts    []string
	authuser string
	authpass string
	authRaw  string
	messages []string
	tlsUsed  bool
}

func newFakeSMTPServer(t *testing.T) *fakeSMTPServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &fakeSMTPServer{t: t, listener: listener}
	t.Cleanup(func() { _ = listener.Close() })
	go s.serve()
	return s
}

func (s *fakeSMTPServer) address() string {
	return s.listener.Addr().String()
}

func (s *fakeSMTPServer) snapshot() (string, []string, string, string, string, []string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.from, append([]string(nil), s.rcpts...), s.authuser, s.authpass, s.authRaw, append([]string(nil), s.messages...), s.tlsUsed
}

func (s *fakeSMTPServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *fakeSMTPServer) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)

	writeLine := func(line string) {
		_, _ = writer.WriteString(line + "\r\n")
		_ = writer.Flush()
	}
	writeLines := func(lines ...string) {
		for _, line := range lines {
			_, _ = writer.WriteString(line + "\r\n")
		}
		_ = writer.Flush()
	}

	writeLine("220 fake ESMTP ready")
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)
		switch {
		case upper == "EHLO" || strings.HasPrefix(upper, "EHLO "):
			lines := []string{"250-fake", "250-AUTH PLAIN LOGIN"}
			if s.startTLS {
				lines = append(lines, "250-STARTTLS")
			}
			lines = append(lines, "250 HELP")
			writeLines(lines...)
		case upper == "HELO" || strings.HasPrefix(upper, "HELO "):
			writeLine("250 fake")
		case upper == "STARTTLS":
			if !s.startTLS {
				writeLine("454 TLS not available")
				continue
			}
			writeLine("220 Ready to start TLS")
			tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{s.cert}})
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			s.mu.Lock()
			s.tlsUsed = true
			s.mu.Unlock()
			conn = tlsConn
			reader = bufio.NewReader(conn)
			writer = bufio.NewWriter(conn)
		case strings.HasPrefix(upper, "AUTH PLAIN "):
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line[len("AUTH PLAIN "):]))
			if err != nil {
				writeLine("535 invalid credentials")
				continue
			}
			s.mu.Lock()
			s.authRaw = string(decoded)
			s.mu.Unlock()
			writeLine("235 authentication successful")
		case upper == "AUTH LOGIN" || strings.HasPrefix(upper, "AUTH LOGIN "):
			writeLine("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
			userLine, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			user, err := base64.StdEncoding.DecodeString(strings.TrimSpace(userLine))
			if err != nil {
				return
			}
			writeLine("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
			passLine, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			pass, err := base64.StdEncoding.DecodeString(strings.TrimSpace(passLine))
			if err != nil {
				return
			}
			s.mu.Lock()
			s.authuser, s.authpass = string(user), string(pass)
			s.mu.Unlock()
			writeLine("235 authentication successful")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			s.mu.Lock()
			s.from = line[len("MAIL FROM:"):]
			s.mu.Unlock()
			writeLine("250 ok")
		case strings.HasPrefix(upper, "RCPT TO:"):
			s.mu.Lock()
			s.rcpts = append(s.rcpts, line[len("RCPT TO:"):])
			s.mu.Unlock()
			writeLine("250 ok")
		case upper == "DATA":
			writeLine("354 end with .")
			var message strings.Builder
			for {
				dataLine, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimRight(dataLine, "\r\n") == "." {
					break
				}
				message.WriteString(dataLine)
			}
			s.mu.Lock()
			s.messages = append(s.messages, message.String())
			s.mu.Unlock()
			writeLine("250 queued")
		case upper == "QUIT":
			writeLine("221 bye")
			return
		default:
			writeLine("500 unknown command")
		}
	}
}

func testSMTPCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func decodeSMTPBody(t *testing.T, raw string) string {
	t.Helper()
	_, body, ok := strings.Cut(raw, "\r\n\r\n")
	if !ok {
		t.Fatalf("missing header/body separator in %q", raw)
	}
	encoded := strings.ReplaceAll(strings.ReplaceAll(body, "\r", ""), "\n", "")
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode body: %v", err)
	}
	return string(decoded)
}

func newSMTPBundle(url, body string) *NotificationServerBundle {
	return &NotificationServerBundle{
		Notification: &Notification{URL: url, RequestBody: body},
		Server:       &Server{Name: "srv-1"},
		Loc:          time.Local,
	}
}

func TestParseSMTPNotificationConfig(t *testing.T) {
	verify := true
	tests := []struct {
		name       string
		n          Notification
		wantPort   string
		wantTLS    string
		wantAuth   string
		wantVerify bool
		wantErr    bool
	}{
		{
			name:     "plain relay",
			n:        Notification{URL: "smtp://mail.example.com/?from=nezha@example.com&to=ops@example.com,admin@example.com"},
			wantPort: "25",
			wantTLS:  "none",
			wantAuth: "none",
		},
		{
			name:     "starttls with auth",
			n:        Notification{URL: "smtp://user:pass@mail.example.com:587/?from=nezha@example.com&to=ops@example.com&tls=starttls&auth=login"},
			wantPort: "587",
			wantTLS:  "starttls",
			wantAuth: "login",
		},
		{
			name:       "implicit TLS verifies certificate",
			n:          Notification{URL: "smtps://user:pass@mail.example.com/?from=nezha@example.com&to=ops@example.com", VerifyTLS: &verify},
			wantPort:   "465",
			wantTLS:    "implicit",
			wantAuth:   "plain",
			wantVerify: true,
		},
		{
			name:    "plaintext credentials need opt-in",
			n:       Notification{URL: "smtp://user:pass@mail.example.com/?from=nezha@example.com&to=ops@example.com"},
			wantErr: true,
		},
		{
			name:    "missing recipient",
			n:       Notification{URL: "smtp://mail.example.com/?from=nezha@example.com"},
			wantErr: true,
		},
		{
			name:    "invalid tls mode",
			n:       Notification{URL: "smtp://mail.example.com/?from=nezha@example.com&to=ops@example.com&tls=implicit"},
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := parseSMTPNotificationConfig(&test.n, "test")
			if test.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("parse config: %v", err)
			}
			if cfg.port != test.wantPort || cfg.tlsMode != test.wantTLS || cfg.authMech != test.wantAuth || cfg.verifyCert != test.wantVerify {
				t.Fatalf("unexpected config: port=%s tls=%s auth=%s verify=%t", cfg.port, cfg.tlsMode, cfg.authMech, cfg.verifyCert)
			}
		})
	}
}

func TestSMTPSendPlaintextWithAuthAndPlaceholders(t *testing.T) {
	server := newFakeSMTPServer(t)
	url := fmt.Sprintf("smtp://user:pass@%s/?from=nezha@example.com&to=ops@example.com&subject=Alert%%20%%23SERVER.NAME%%23&insecure=1", server.address())
	bundle := newSMTPBundle(url, "#SERVER.NAME# says #NEZHA#")

	if err := bundle.Send("disk full"); err != nil {
		t.Fatalf("send: %v", err)
	}

	from, rcpts, _, _, authRaw, messages, usedTLS := server.snapshot()
	if from != "<nezha@example.com>" {
		t.Fatalf("unexpected MAIL FROM: %q", from)
	}
	if len(rcpts) != 1 || rcpts[0] != "<ops@example.com>" {
		t.Fatalf("unexpected RCPT TO: %v", rcpts)
	}
	if authRaw != "\x00user\x00pass" {
		t.Fatalf("unexpected PLAIN auth: %q", authRaw)
	}
	if usedTLS {
		t.Fatal("did not expect STARTTLS")
	}
	if len(messages) != 1 {
		t.Fatalf("expected one message, got %d", len(messages))
	}
	body := decodeSMTPBody(t, messages[0])
	if body != "srv-1 says disk full" {
		t.Fatalf("unexpected body: %q", body)
	}
	decoder := new(mime.WordDecoder)
	subjectLine := ""
	for _, line := range strings.Split(messages[0], "\r\n") {
		if strings.HasPrefix(line, "Subject: ") {
			subjectLine = strings.TrimPrefix(line, "Subject: ")
			break
		}
	}
	subject, err := decoder.DecodeHeader(subjectLine)
	if err != nil {
		t.Fatalf("decode subject: %v", err)
	}
	if subject != "Alert srv-1" {
		t.Fatalf("unexpected subject: %q", subject)
	}
}

func TestSMTPSendWithLoginAndStartTLS(t *testing.T) {
	server := newFakeSMTPServer(t)
	server.cert = testSMTPCertificate(t)
	server.startTLS = true
	url := fmt.Sprintf("smtp://user:pass@%s/?from=nezha@example.com&to=ops@example.com&tls=starttls&auth=login", server.address())
	bundle := newSMTPBundle(url, "#NEZHA#")

	if err := bundle.Send("restarted"); err != nil {
		t.Fatalf("send: %v", err)
	}

	_, _, user, pass, _, messages, usedTLS := server.snapshot()
	if user != "user" || pass != "pass" {
		t.Fatalf("unexpected LOGIN credentials: %q/%q", user, pass)
	}
	if !usedTLS {
		t.Fatal("STARTTLS was not used")
	}
	if len(messages) != 1 || decodeSMTPBody(t, messages[0]) != "restarted" {
		t.Fatalf("unexpected messages: %v", messages)
	}
}

func TestIsSMTPNotificationURL(t *testing.T) {
	for _, test := range []struct {
		url  string
		want bool
	}{
		{"smtp://mail.example.com", true},
		{"SMTPS://mail.example.com", true},
		{"https://example.com", false},
		{"", false},
	} {
		if got := isSMTPNotificationURL(test.url); got != test.want {
			t.Fatalf("isSMTPNotificationURL(%q) = %t, want %t", test.url, got, test.want)
		}
	}
}
