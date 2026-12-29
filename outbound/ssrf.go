package outbound

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	// ErrSSRFBlocked indicates a target IP address is disallowed by SSRF policy.
	ErrSSRFBlocked = errors.New("outbound: target IP address is blocked by SSRF policy")
	// ErrInvalidTargetURL indicates an outbound webhook URL failed validation.
	ErrInvalidTargetURL = errors.New("outbound: invalid webhook target URL")
	// ErrRedirectBlocked indicates an outbound delivery attempted to follow an HTTP redirect.
	ErrRedirectBlocked = errors.New("outbound: HTTP redirects are disabled for webhook delivery")
)

// Note: IPv4-mapped IPv6 addresses (::ffff:0:0/96) are normalized via netip.Addr.Unmap()
// before checking this table, so IPv4 rules below cover them directly.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // Unspecified / "this" network
	netip.MustParsePrefix("10.0.0.0/8"),         // RFC1918 private
	netip.MustParsePrefix("100.64.0.0/10"),      // CGNAT (RFC6598)
	netip.MustParsePrefix("127.0.0.0/8"),        // IPv4 loopback
	netip.MustParsePrefix("169.254.0.0/16"),     // Link-local & cloud IMDS (169.254.169.254)
	netip.MustParsePrefix("172.16.0.0/12"),      // RFC1918 private
	netip.MustParsePrefix("192.0.0.0/24"),       // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),       // TEST-NET-1 documentation
	netip.MustParsePrefix("192.88.99.0/24"),     // 6to4 relay anycast (deprecated)
	netip.MustParsePrefix("192.168.0.0/16"),     // RFC1918 private
	netip.MustParsePrefix("198.18.0.0/15"),      // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),    // TEST-NET-2 documentation
	netip.MustParsePrefix("203.0.113.0/24"),     // TEST-NET-3 documentation
	netip.MustParsePrefix("224.0.0.0/4"),        // IPv4 multicast
	netip.MustParsePrefix("240.0.0.0/4"),        // Reserved / future use
	netip.MustParsePrefix("255.255.255.255/32"), // Limited broadcast
	netip.MustParsePrefix("::/96"),              // Deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("::1/128"),            // IPv6 loopback
	netip.MustParsePrefix("::ffff:0:0:0/96"),    // RFC 2765 IPv4-translated IPv6 (::ffff:0:w.x.y.z)
	netip.MustParsePrefix("64:ff9b::/96"),       // NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),     // NAT64 local-use prefix
	netip.MustParsePrefix("100::/64"),           // Discard-only prefix
	netip.MustParsePrefix("2001::/23"),          // IETF protocol assignments (incl. Teredo, PCP anycast, benchmarking, ORCHID)
	netip.MustParsePrefix("2001::/32"),          // Teredo
	netip.MustParsePrefix("2001:2::/48"),        // Benchmarking
	netip.MustParsePrefix("2001:10::/28"),       // ORCHID (deprecated, RFC 4843)
	netip.MustParsePrefix("2001:20::/28"),       // ORCHIDv2 (RFC 7343)
	netip.MustParsePrefix("2001:db8::/32"),      // Documentation
	netip.MustParsePrefix("2002::/16"),          // 6to4
	netip.MustParsePrefix("2620:4f:8000::/48"),  // AS112 direct delegation (RFC 7534)
	netip.MustParsePrefix("3fff::/20"),          // Documentation (RFC 9637)
	netip.MustParsePrefix("5f00::/16"),          // SRv6 SIDs (RFC 9602)
	netip.MustParsePrefix("fc00::/7"),           // Unique Local Addresses (incl. fd00:ec2::254)
	netip.MustParsePrefix("fe80::/10"),          // IPv6 link-local unicast
	netip.MustParsePrefix("fec0::/10"),          // Deprecated site-local
	netip.MustParsePrefix("ff00::/8"),           // IPv6 multicast
}

type ssrfPolicy struct {
	allowHTTP     bool
	allowLoopback bool
	extraBlocked  []netip.Prefix
}

// SSRFOption configures SSRF policy rules across ValidateTargetURL, SafeTransport,
// SafeClient, and Dispatcher.
type SSRFOption interface {
	ClientOption
	DispatcherOption
	applySSRFPolicy(*ssrfPolicy)
}

// TimeoutOption configures request timeouts across SafeClient and Dispatcher.
type TimeoutOption interface {
	ClientOption
	DispatcherOption
}

type clientConfig struct {
	allowHTTP           bool
	allowLoopback       bool
	extraBlocked        []netip.Prefix
	requestTimeout      time.Duration
	dialTimeout         time.Duration
	tlsHandshakeTimeout time.Duration
}

// ClientOption configures SafeTransport and SafeClient.
type ClientOption interface {
	applyClient(*clientConfig)
}

type clientOptionFunc func(*clientConfig)

func (f clientOptionFunc) applyClient(c *clientConfig) {
	f(c)
}

type allowHTTPOption struct {
	allow bool
}

func (o allowHTTPOption) applySSRFPolicy(p *ssrfPolicy) {
	p.allowHTTP = o.allow
}

func (o allowHTTPOption) applyClient(c *clientConfig) {
	c.allowHTTP = o.allow
}

func (o allowHTTPOption) applyDispatcher(d *dispatcherConfig) {
	d.allowHTTP = o.allow
}

// WithAllowHTTP permits plain http:// target URLs in addition to https://.
// Production deployments should leave this disabled.
func WithAllowHTTP(allow bool) SSRFOption {
	return allowHTTPOption{allow: allow}
}

type allowLoopbackOption struct {
	allow bool
}

func (o allowLoopbackOption) applySSRFPolicy(p *ssrfPolicy) {
	p.allowLoopback = o.allow
}

func (o allowLoopbackOption) applyClient(c *clientConfig) {
	c.allowLoopback = o.allow
}

func (o allowLoopbackOption) applyDispatcher(d *dispatcherConfig) {
	d.allowLoopback = o.allow
}

// WithAllowLoopbackForTesting permits connections to loopback addresses (127.0.0.0/8, ::1).
// All other private, link-local, metadata, CGNAT, multicast, and reserved ranges remain blocked.
func WithAllowLoopbackForTesting(allow bool) SSRFOption {
	return allowLoopbackOption{allow: allow}
}

type blockedCIDRsOption struct {
	prefixes []netip.Prefix
}

func (o blockedCIDRsOption) applySSRFPolicy(p *ssrfPolicy) {
	p.extraBlocked = append(p.extraBlocked, o.prefixes...)
}

func (o blockedCIDRsOption) applyClient(c *clientConfig) {
	c.extraBlocked = append(c.extraBlocked, o.prefixes...)
}

func (o blockedCIDRsOption) applyDispatcher(d *dispatcherConfig) {
	d.extraBlocked = append(d.extraBlocked, o.prefixes...)
}

// WithBlockedCIDRs appends additional CIDR prefixes to block during URL validation and dialing.
func WithBlockedCIDRs(prefixes ...netip.Prefix) SSRFOption {
	copied := make([]netip.Prefix, len(prefixes))
	copy(copied, prefixes)
	return blockedCIDRsOption{prefixes: copied}
}

type requestTimeoutOption struct {
	d time.Duration
}

func (o requestTimeoutOption) applyClient(c *clientConfig) {
	if o.d > 0 {
		c.requestTimeout = o.d
	}
}

func (o requestTimeoutOption) applyDispatcher(d *dispatcherConfig) {
	if o.d > 0 {
		d.requestTimeout = o.d
	}
}

// WithRequestTimeout sets the overall HTTP request timeout.
func WithRequestTimeout(d time.Duration) TimeoutOption {
	return requestTimeoutOption{d: d}
}

// WithDialTimeout sets the TCP dial timeout on SafeTransport.
func WithDialTimeout(d time.Duration) ClientOption {
	return clientOptionFunc(func(c *clientConfig) {
		if d > 0 {
			c.dialTimeout = d
		}
	})
}

// WithTLSHandshakeTimeout sets the TLS handshake timeout on SafeTransport.
func WithTLSHandshakeTimeout(d time.Duration) ClientOption {
	return clientOptionFunc(func(c *clientConfig) {
		if d > 0 {
			c.tlsHandshakeTimeout = d
		}
	})
}

func defaultClientConfig() clientConfig {
	return clientConfig{
		requestTimeout:      10 * time.Second,
		dialTimeout:         5 * time.Second,
		tlsHandshakeTimeout: 5 * time.Second,
	}
}

// ValidateTargetURL validates that rawURL is a well-formed HTTP(S) webhook destination
// without embedded userinfo, empty hosts, invalid ports, or disallowed schemes/addresses.
func ValidateTargetURL(rawURL string, opts ...SSRFOption) error {
	var policy ssrfPolicy
	for _, opt := range opts {
		if opt != nil {
			opt.applySSRFPolicy(&policy)
		}
	}

	trimmed := rawURL
	if trimmed == "" {
		return fmt.Errorf("%w: empty url", ErrInvalidTargetURL)
	}
	if strings.TrimSpace(trimmed) != trimmed {
		return fmt.Errorf("%w: url must not contain leading or trailing whitespace", ErrInvalidTargetURL)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return fmt.Errorf("%w: url contains control character", ErrInvalidTargetURL)
		}
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidTargetURL, err)
	}

	if u.User != nil {
		return fmt.Errorf("%w: userinfo is not allowed", ErrInvalidTargetURL)
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !policy.allowHTTP {
			return fmt.Errorf("%w: https scheme is required", ErrInvalidTargetURL)
		}
	default:
		return fmt.Errorf("%w: unsupported scheme %q", ErrInvalidTargetURL, u.Scheme)
	}

	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("%w: host is required", ErrInvalidTargetURL)
	}

	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("%w: invalid port %q", ErrInvalidTargetURL, portStr)
		}
	}

	rawHost := strings.ToLower(u.Hostname())
	if strings.HasSuffix(rawHost, "..") {
		return fmt.Errorf("%w: invalid host %q", ErrInvalidTargetURL, rawHost)
	}
	host := strings.TrimSuffix(rawHost, ".")
	if host == "" {
		return fmt.Errorf("%w: host is required", ErrInvalidTargetURL)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if err := validateIP(ip, policy.allowLoopback, policy.extraBlocked); err != nil {
			return err
		}
	} else if isNonCanonicalIPv4(host) {
		return fmt.Errorf("%w: non-canonical IPv4 host %q", ErrInvalidTargetURL, host)
	} else if !policy.allowLoopback && (host == "localhost" || strings.HasSuffix(host, ".localhost")) {
		return fmt.Errorf("%w: blocked host %q", ErrSSRFBlocked, host)
	} else if host == "metadata.google.internal" || host == "metadata.goog" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("%w: blocked host %q", ErrSSRFBlocked, host)
	}

	return nil
}

func isNonCanonicalIPv4(host string) bool {
	if host == "" || strings.Contains(host, ":") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) == 0 || len(labels) > 4 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
		if strings.HasPrefix(label, "0x") {
			if len(label) == 2 {
				return false
			}
			for i := 2; i < len(label); i++ {
				c := label[i]
				if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
					return false
				}
			}
			continue
		}
		for i := 0; i < len(label); i++ {
			if label[i] < '0' || label[i] > '9' {
				return false
			}
		}
	}
	return true
}

// ValidateIP checks whether ip is permitted by the outbound SSRF policy.
// It unmaps IPv4-mapped IPv6 addresses first and only permits loopback addresses
// when allowLoopback is true.
func ValidateIP(ip netip.Addr, allowLoopback bool) error {
	return validateIP(ip, allowLoopback, nil)
}

func validateIP(ip netip.Addr, allowLoopback bool, extraBlocked []netip.Prefix) error {
	if !ip.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrSSRFBlocked)
	}
	if ip.Zone() != "" {
		return fmt.Errorf("%w: zoned address %s", ErrSSRFBlocked, ip)
	}

	ip = ip.Unmap()

	for _, prefix := range extraBlocked {
		if !prefix.IsValid() {
			continue
		}
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		if prefix.Contains(ip) {
			return fmt.Errorf("%w: %s matches custom blocked prefix %s", ErrSSRFBlocked, ip, prefix)
		}
	}

	if ip.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("%w: loopback address %s", ErrSSRFBlocked, ip)
	}

	if ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%w: non-public address %s", ErrSSRFBlocked, ip)
	}

	for _, prefix := range blockedPrefixes {
		if prefix.Contains(ip) {
			return fmt.Errorf("%w: %s in blocked range %s", ErrSSRFBlocked, ip, prefix)
		}
	}

	if !ip.IsGlobalUnicast() {
		return fmt.Errorf("%w: non-global address %s", ErrSSRFBlocked, ip)
	}

	return nil
}

// SafeDialerControl returns a net.Dialer.Control hook that validates the resolved
// remote IP address before any socket connection is established.
func SafeDialerControl(allowLoopback bool) func(network, address string, c syscall.RawConn) error {
	return safeDialerControl(allowLoopback, nil)
}

func safeDialerControl(allowLoopback bool, extraBlocked []netip.Prefix) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("%w: invalid dial address %q: %v", ErrSSRFBlocked, address, err)
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%w: invalid IP %q: %v", ErrSSRFBlocked, host, err)
		}
		return validateIP(ip, allowLoopback, extraBlocked)
	}
}

// SafeTransport constructs an *http.Transport with SSRF dial-time IP validation,
// disabled proxy resolution, TLS 1.2 minimum, and bounded dial/TLS/header timeouts.
// Note: URL scheme and host checks (such as WithAllowHTTP) are enforced by
// SafeClient's RoundTripper wrapper, not by *http.Transport directly.
func SafeTransport(opts ...ClientOption) *http.Transport {
	cfg := defaultClientConfig()
	for _, opt := range opts {
		if opt != nil {
			opt.applyClient(&cfg)
		}
	}

	dialer := &net.Dialer{
		Timeout:   cfg.dialTimeout,
		KeepAlive: 30 * time.Second,
		Control:   safeDialerControl(cfg.allowLoopback, cfg.extraBlocked),
	}

	return &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   cfg.tlsHandshakeTimeout,
		ResponseHeaderTimeout: cfg.requestTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

type safeRoundTripper struct {
	base   *http.Transport
	policy ssrfPolicy
}

func (rt *safeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		if req != nil && req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, fmt.Errorf("%w: empty url", ErrInvalidTargetURL)
	}
	var opts []SSRFOption
	if rt.policy.allowHTTP {
		opts = append(opts, WithAllowHTTP(true))
	}
	if rt.policy.allowLoopback {
		opts = append(opts, WithAllowLoopbackForTesting(true))
	}
	if len(rt.policy.extraBlocked) > 0 {
		opts = append(opts, WithBlockedCIDRs(rt.policy.extraBlocked...))
	}
	if err := ValidateTargetURL(req.URL.String(), opts...); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	return rt.base.RoundTrip(req)
}

func (rt *safeRoundTripper) CloseIdleConnections() {
	rt.base.CloseIdleConnections()
}

// SafeClient constructs an *http.Client using SafeTransport, target URL SSRF
// validation (including WithAllowHTTP enforcement), and disabled redirect following.
func SafeClient(opts ...ClientOption) *http.Client {
	cfg := defaultClientConfig()
	for _, opt := range opts {
		if opt != nil {
			opt.applyClient(&cfg)
		}
	}

	return &http.Client{
		Transport: &safeRoundTripper{
			base: SafeTransport(opts...),
			policy: ssrfPolicy{
				allowHTTP:     cfg.allowHTTP,
				allowLoopback: cfg.allowLoopback,
				extraBlocked:  slices.Clone(cfg.extraBlocked),
			},
		},
		Timeout: cfg.requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
