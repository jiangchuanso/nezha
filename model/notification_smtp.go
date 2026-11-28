// SMTP notifications use the existing notification form without a frontend
// change: URL holds an smtp:// or smtps:// endpoint, RequestBody holds the
// message body (both support #NEZHA# and the other notification placeholders).
//
// URL examples:
//
//	smtp://mail.example.com:25/?from=nezha@example.com&to=ops@example.com
//	smtp://user:password@mail.example.com:587/?from=nezha@example.com&to=ops@example.com&tls=starttls
//	smtps://user:password@mail.example.com:465/?from=nezha@example.com&to=ops@example.com&subject=Nezha
//
// Query options: from (required unless the user name is an address), to/cc/bcc
// (comma-separated or repeated), subject, tls=none|starttls (smtp://) or
// implicit (smtps://), auth=none|plain|login, insecure=1 (allows plaintext
// credentials and skips certificate verification). VerifyTLS in the form
// still controls certificate verification when TLS is used.
package model

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	smtpDialTimeout      = 30 * time.Second
	smtpOperationTimeout = 2 * time.Minute
)

type smtpNotificationConfig struct {
	host       string
	port       string
	from       *mail.Address
	to         []*mail.Address
	cc         []*mail.Address
	bcc        []*mail.Address
	subject    string
	body       string
	tlsMode    string // none, starttls, implicit
	authMech   string // none, plain, login
	username   string
	password   string
	verifyCert bool
}

type smtpPlainAuth struct {
	username string
	password string
}

func (a *smtpPlainAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.username + "\x00" + a.password), nil
}

func (a *smtpPlainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected SMTP AUTH challenge")
	}
	return nil, nil
}

type smtpLoginAuth struct {
	username string
	password string
}

func (a *smtpLoginAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "LOGIN", nil, nil
}

func (a *smtpLoginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	challenge := strings.ToLower(string(fromServer))
	switch {
	case strings.Contains(challenge, "username"):
		return []byte(a.username), nil
	case strings.Contains(challenge, "password"):
		return []byte(a.password), nil
	default:
		return nil, fmt.Errorf("unexpected SMTP AUTH challenge: %q", challenge)
	}
}

func isSMTPNotificationURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return scheme == "smtp" || scheme == "smtps"
}

func parseSMTPAddresses(raw, label string) ([]*mail.Address, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	if strings.ContainsAny(raw, "\r\n") {
		return nil, fmt.Errorf("invalid %s address: newline is not allowed", label)
	}
	addresses, err := mail.ParseAddressList(raw)
	if err != nil || len(addresses) == 0 {
		return nil, fmt.Errorf("invalid %s address", label)
	}
	for _, addr := range addresses {
		if addr.Address == "" {
			return nil, fmt.Errorf("invalid %s address", label)
		}
	}
	return addresses, nil
}

func parseSMTPNotificationConfig(n *Notification, message string) (*smtpNotificationConfig, error) {
	u, err := url.Parse(strings.TrimSpace(n.URL))
	if err != nil {
		return nil, errors.New("invalid SMTP notification URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "smtp" && scheme != "smtps" {
		return nil, errors.New("invalid SMTP notification URL")
	}
	if u.Opaque != "" || u.Hostname() == "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("invalid SMTP notification URL")
	}

	port := u.Port()
	if port == "" {
		if scheme == "smtps" {
			port = "465"
		} else {
			port = "25"
		}
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return nil, errors.New("invalid SMTP port")
	}

	query := u.Query()
	username, password := "", ""
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
	}

	cfg := &smtpNotificationConfig{
		host:       u.Hostname(),
		port:       port,
		authMech:   strings.ToLower(query.Get("auth")),
		username:   username,
		password:   password,
		verifyCert: n.VerifyTLS != nil && *n.VerifyTLS,
	}
	if cfg.authMech == "" {
		cfg.authMech = "plain"
	}
	if username == "" {
		cfg.authMech = "none"
	}
	if !slices.Contains([]string{"none", "plain", "login"}, cfg.authMech) {
		return nil, errors.New("invalid SMTP auth mechanism")
	}

	tlsMode := strings.ToLower(query.Get("tls"))
	if scheme == "smtps" {
		if tlsMode == "starttls" || tlsMode == "none" {
			return nil, errors.New("smtps requires implicit TLS")
		}
		tlsMode = "implicit"
	} else {
		if tlsMode == "" {
			tlsMode = "none"
		}
		if tlsMode == "implicit" {
			return nil, errors.New("implicit TLS requires the smtps scheme")
		}
	}
	if !slices.Contains([]string{"none", "starttls", "implicit"}, tlsMode) {
		return nil, errors.New("invalid SMTP TLS mode")
	}
	cfg.tlsMode = tlsMode
	insecure := query.Get("insecure") == "1" || strings.EqualFold(query.Get("insecure"), "true")
	if cfg.authMech != "none" && cfg.tlsMode == "none" && !insecure {
		return nil, errors.New("SMTP authentication over an unencrypted connection requires insecure=1")
	}

	fromRaw := query.Get("from")
	if fromRaw == "" && strings.Contains(username, "@") {
		fromRaw = username
	}
	from, err := parseSMTPAddresses(fromRaw, "from")
	if err != nil || len(from) != 1 {
		return nil, errors.New("a single SMTP from address is required")
	}
	cfg.from = from[0]

	for _, raw := range query["to"] {
		addresses, err := parseSMTPAddresses(raw, "to")
		if err != nil {
			return nil, err
		}
		cfg.to = append(cfg.to, addresses...)
	}
	for _, raw := range query["cc"] {
		addresses, err := parseSMTPAddresses(raw, "cc")
		if err != nil {
			return nil, err
		}
		cfg.cc = append(cfg.cc, addresses...)
	}
	for _, raw := range query["bcc"] {
		addresses, err := parseSMTPAddresses(raw, "bcc")
		if err != nil {
			return nil, err
		}
		cfg.bcc = append(cfg.bcc, addresses...)
	}
	if len(cfg.to)+len(cfg.cc)+len(cfg.bcc) == 0 {
		return nil, errors.New("at least one SMTP recipient is required")
	}

	subject := query.Get("subject")
	if subject == "" {
		subject = message
	}
	subject = strings.ReplaceAll(subject, "\r", " ")
	subject = strings.ReplaceAll(subject, "\n", " ")
	cfg.subject = subject

	body := n.RequestBody
	if body == "" {
		body = "#NEZHA#"
	}
	cfg.body = body
	return cfg, nil
}

func smtpTLSConfig(cfg *smtpNotificationConfig, verify bool) *tls.Config {
	return &tls.Config{
		ServerName:         cfg.host,
		InsecureSkipVerify: !verify, // #nosec G402 -- self-signed intranet relays are allowed by config
		MinVersion:         tls.VersionTLS12,
	}
}

func smtpAuthenticate(client *smtp.Client, cfg *smtpNotificationConfig) error {
	ok, mechanisms := client.Extension("AUTH")
	if !ok {
		return errors.New("SMTP server does not support AUTH")
	}
	mechanisms = strings.ToUpper(mechanisms)
	fields := strings.Fields(mechanisms)
	switch cfg.authMech {
	case "plain":
		if !slices.Contains(fields, "PLAIN") {
			return errors.New("SMTP server does not support PLAIN authentication")
		}
		return client.Auth(&smtpPlainAuth{username: cfg.username, password: cfg.password})
	case "login":
		if !slices.Contains(fields, "LOGIN") {
			return errors.New("SMTP server does not support LOGIN authentication")
		}
		return client.Auth(&smtpLoginAuth{username: cfg.username, password: cfg.password})
	default:
		if slices.Contains(fields, "PLAIN") {
			return client.Auth(&smtpPlainAuth{username: cfg.username, password: cfg.password})
		}
		if slices.Contains(fields, "LOGIN") {
			return client.Auth(&smtpLoginAuth{username: cfg.username, password: cfg.password})
		}
		return errors.New("SMTP server does not support PLAIN or LOGIN authentication")
	}
}

func formatSMTPAddress(addr *mail.Address) string {
	if addr.Name == "" {
		return addr.Address
	}
	return mime.QEncoding.Encode("utf-8", addr.Name) + " <" + addr.Address + ">"
}

func formatSMTPAddresses(addresses []*mail.Address) string {
	formatted := make([]string, 0, len(addresses))
	for _, addr := range addresses {
		formatted = append(formatted, formatSMTPAddress(addr))
	}
	return strings.Join(formatted, ", ")
}

func buildSMTPMessage(cfg *smtpNotificationConfig, ns *NotificationServerBundle, message string) string {
	subject := ns.replaceParamsInString(cfg.subject, message, nil)
	body := ns.replaceParamsInString(cfg.body, message, nil)
	subject = strings.ReplaceAll(subject, "\r", " ")
	subject = strings.ReplaceAll(subject, "\n", " ")

	var out strings.Builder
	out.WriteString("From: ")
	out.WriteString(formatSMTPAddress(cfg.from))
	out.WriteString("\r\nTo: ")
	out.WriteString(formatSMTPAddresses(cfg.to))
	if len(cfg.cc) > 0 {
		out.WriteString("\r\nCc: ")
		out.WriteString(formatSMTPAddresses(cfg.cc))
	}
	out.WriteString("\r\nSubject: ")
	out.WriteString(mime.QEncoding.Encode("utf-8", subject))
	out.WriteString("\r\nDate: ")
	out.WriteString(time.Now().In(ns.Loc).Format(time.RFC1123Z))
	out.WriteString("\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n")

	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	for len(encoded) > 76 {
		out.WriteString(encoded[:76])
		out.WriteString("\r\n")
		encoded = encoded[76:]
	}
	out.WriteString(encoded)
	out.WriteString("\r\n")
	return out.String()
}

func (ns *NotificationServerBundle) sendSMTP(ctx context.Context, message string) error {
	cfg, err := parseSMTPNotificationConfig(ns.Notification, message)
	if err != nil {
		return err
	}

	dialer := &net.Dialer{Timeout: smtpDialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(cfg.host, cfg.port))
	if err != nil {
		return errors.New("SMTP connection failed")
	}
	deadline := time.Now().Add(smtpOperationTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	if cfg.tlsMode == "implicit" {
		tlsConn := tls.Client(conn, smtpTLSConfig(cfg, cfg.verifyCert))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return errors.New("SMTP TLS handshake failed")
		}
		conn = tlsConn
	}

	client, err := smtp.NewClient(conn, cfg.host)
	if err != nil {
		_ = conn.Close()
		return errors.New("SMTP handshake failed")
	}
	defer client.Close()

	if cfg.tlsMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("SMTP server does not support STARTTLS")
		}
		if err := client.StartTLS(smtpTLSConfig(cfg, cfg.verifyCert)); err != nil {
			return errors.New("SMTP STARTTLS failed")
		}
	}
	if cfg.authMech != "none" {
		if err := smtpAuthenticate(client, cfg); err != nil {
			return err
		}
	}

	if err := client.Mail(cfg.from.Address); err != nil {
		return errors.New("SMTP MAIL FROM failed")
	}
	recipients := append(append([]*mail.Address{}, cfg.to...), cfg.cc...)
	recipients = append(recipients, cfg.bcc...)
	for _, addr := range recipients {
		if err := client.Rcpt(addr.Address); err != nil {
			return errors.New("SMTP RCPT TO failed")
		}
	}
	writer, err := client.Data()
	if err != nil {
		return errors.New("SMTP DATA failed")
	}
	if _, err := writer.Write([]byte(buildSMTPMessage(cfg, ns, message))); err != nil {
		_ = writer.Close()
		return errors.New("SMTP message write failed")
	}
	if err := writer.Close(); err != nil {
		return errors.New("SMTP message submit failed")
	}
	_ = client.Quit()
	return nil
}
