package outbound

import (
	"errors"
	"net/url"
	"strings"
)

// redactURL strips userinfo, query string and fragment from rawURL so credentials or tokens
// embedded in webhook URLs never reach stored delivery attempts or logs.
func redactURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		if i := strings.IndexAny(rawURL, "?#"); i >= 0 {
			return rawURL[:i] + "?[REDACTED]"
		}
		return rawURL
	}
	u.User = nil
	if u.RawQuery != "" || u.ForceQuery {
		u.RawQuery = "[REDACTED]"
	}
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

// redactURLInError renders err with every occurrence of the endpoint URL (including inside
// *url.Error) replaced by its redacted form.
func redactURLInError(err error, rawURL string) string {
	if err == nil {
		return ""
	}
	redacted := redactURL(rawURL)
	msg := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) && ue.URL != "" && ue.URL != rawURL {
		msg = strings.ReplaceAll(msg, ue.URL, redactURL(ue.URL))
	}
	if rawURL != "" {
		msg = strings.ReplaceAll(msg, rawURL, redacted)
	}
	return msg
}
