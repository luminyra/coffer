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
