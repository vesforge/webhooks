package outbound

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// redactURL strips userinfo, query string and fragment from rawURL so credentials or tokens
// embedded in webhook URLs never reach stored delivery attempts or logs.
func redactURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return redactUnparseableURL(rawURL)
	}
	u.User = nil
	if u.RawQuery != "" || u.ForceQuery {
		u.RawQuery = "[REDACTED]"
	}
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

func redactUnparseableURL(rawURL string) string {
	s := rawURL
	suffix := ""
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
		suffix = "?[REDACTED]"
	}
	if schemeEnd := strings.Index(s, "://"); schemeEnd >= 0 {
		authorityStart := schemeEnd + 3
		rest := s[authorityStart:]
		authority := rest
		pathPart := ""
		if pathStart := strings.IndexByte(rest, '/'); pathStart >= 0 {
			authority = rest[:pathStart]
			pathPart = rest[pathStart:]
		}
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			s = s[:authorityStart] + authority[at+1:] + pathPart
		}
	}
	return s + suffix
}

// redactURLInError renders err with every occurrence of the endpoint URL (including raw and
// %q-quoted forms inside *url.Error) replaced by its redacted form.
func redactURLInError(err error, rawURL string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) && ue.URL != "" {
		msg = replaceURLVariants(msg, ue.URL, redactURL(ue.URL))
		if rawURL != "" && rawURL != ue.URL {
			msg = replaceURLVariants(msg, rawURL, redactURL(rawURL))
		}
		return msg
	}
	if rawURL != "" {
		msg = replaceURLVariants(msg, rawURL, redactURL(rawURL))
	}
	return msg
}

func replaceURLVariants(msg, rawURL, redacted string) string {
	msg = strings.ReplaceAll(msg, strconv.Quote(rawURL), strconv.Quote(redacted))
	return strings.ReplaceAll(msg, rawURL, redacted)
}
