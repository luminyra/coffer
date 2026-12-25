package app

import (
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/luminyra/cask"
)

var passwordField = regexp.MustCompile(`(?i)(password\s*=\s*)('[^']*'|\S+)`)

// redact returns an error that reads "msg: cause", where the cause no
// longer holds the database URL or password, so that an operator can tell
// why startup failed without the log leaking the credentials.
func redact(msg string, err error, db cask.PoolConfig) error {
	cause := err.Error()
	secrets := []string{db.URL, db.Password}
	if u, perr := url.Parse(db.URL); perr == nil && u.User != nil {
		if p, ok := u.User.Password(); ok {
			_, escaped, _ := strings.Cut(u.User.String(), ":")
			secrets = append(secrets, escaped, p)
		}
	}
	for _, s := range secrets {
		if s != "" {
			cause = strings.ReplaceAll(cause, s, "[redacted]")
		}
	}
	cause = passwordField.ReplaceAllString(cause, "${1}[redacted]")
	return errors.New(msg + ": " + cause)
}

// redactNATS returns an error that reads "msg: cause" without the URL of a
// NATS server, which may hold a password.
func redactNATS(msg string, err error, urls string) error {
	cause := err.Error()
	for raw := range strings.SplitSeq(urls, ",") {
		u, perr := url.Parse(strings.TrimSpace(raw))
		if perr != nil || u.User == nil {
			continue
		}
		cause = strings.ReplaceAll(strings.ReplaceAll(cause, raw, "[redacted]"), u.User.String(), "[redacted]")
		if p, ok := u.User.Password(); ok && p != "" {
			cause = strings.ReplaceAll(cause, p, "[redacted]")
		}
	}
	return errors.New(msg + ": " + cause)
}
