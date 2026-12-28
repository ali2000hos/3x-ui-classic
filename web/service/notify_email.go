package service

import (
	"crypto/tls"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/common"
)

const (
	smtpDialTimeout = 10 * time.Second
	smtpDeadline    = 30 * time.Second // bounds the whole session
)

// emailMessage builds the RFC 5322 message. Addresses come from net/mail, so no
// header can be injected through them.
func emailMessage(from *mail.Address, to []*mail.Address, subject, text string) []byte {
	list := make([]string, len(to))
	for i, a := range to {
		list[i] = a.String()
	}
	subject = strings.NewReplacer("\r", " ", "\n", " ").Replace(subject)
	return []byte("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n" +
		"From: " + from.String() + "\r\n" +
		"To: " + strings.Join(list, ", ") + "\r\n" +
		"Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" + strings.ReplaceAll(text, "\n", "\r\n") + "\r\n")
}

// sendEmail delivers through the configured SMTP server. Encryption is "tls"
// (implicit), "starttls" (required) or "none".
func sendEmail(s *SettingService, subject, text string) error {
	get := func(key string) string {
		value, _ := s.getString(key)
		return strings.TrimSpace(value)
	}
	host, port, user, mode := get("smtpHost"), get("smtpPort"), get("smtpUsername"), get("smtpEncryption")
	password, _ := s.getString("smtpPassword")
	sender := get("smtpFrom")
	if sender == "" {
		sender = user
	}
	from, err := mail.ParseAddress(sender)
	if err != nil {
		return common.NewError("invalid SMTP sender address:", err)
	}
	to, err := mail.ParseAddressList(get("smtpTo"))
	if err != nil {
		return common.NewError("invalid SMTP recipients:", err)
	}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), smtpDialTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(smtpDeadline)); err != nil {
		return err
	}
	tlsConfig := &tls.Config{ServerName: host}
	if mode == "tls" {
		conn = tls.Client(conn, tlsConfig)
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer client.Close()
	if mode != "tls" && mode != "none" { // anything unknown is encrypted too
		if err := client.StartTLS(tlsConfig); err != nil {
			return err
		}
	}
	if user != "" && password != "" {
		// PlainAuth itself refuses to send the password unencrypted, except to localhost
		if err := client.Auth(smtp.PlainAuth("", user, password, host)); err != nil {
			return err
		}
	}
	if err := client.Mail(from.Address); err != nil {
		return err
	}
	for _, a := range to {
		if err := client.Rcpt(a.Address); err != nil {
			return err
		}
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(emailMessage(from, to, subject, text)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return client.Quit()
}
