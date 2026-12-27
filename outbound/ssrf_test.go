package outbound

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateIP(t *testing.T) {
	tests := []struct {
		name          string
		ip            string
		allowLoopback bool
		wantErr       bool
	}{
		{name: "public ipv4", ip: "93.184.216.34", allowLoopback: false, wantErr: false},
		{name: "public ipv6", ip: "2606:4700:4700::1111", allowLoopback: false, wantErr: false},
		{name: "ipv4-mapped public ipv4", ip: "::ffff:93.184.216.34", allowLoopback: false, wantErr: false},

		// Loopback
		{name: "loopback v4 blocked", ip: "127.0.0.1", allowLoopback: false, wantErr: true},
		{name: "loopback v4 range blocked", ip: "127.10.20.30", allowLoopback: false, wantErr: true},
		{name: "loopback v6 blocked", ip: "::1", allowLoopback: false, wantErr: true},
		{name: "ipv4-mapped loopback blocked", ip: "::ffff:127.0.0.1", allowLoopback: false, wantErr: true},
		{name: "loopback v4 allowed for testing", ip: "127.0.0.1", allowLoopback: true, wantErr: false},
		{name: "loopback v6 allowed for testing", ip: "::1", allowLoopback: true, wantErr: false},
		{name: "ipv4-mapped loopback allowed for testing", ip: "::ffff:127.0.0.1", allowLoopback: true, wantErr: false},

		// RFC1918
		{name: "rfc1918 10/8", ip: "10.0.0.1", allowLoopback: true, wantErr: true},
		{name: "rfc1918 172.16/12", ip: "172.16.0.1", allowLoopback: true, wantErr: true},
		{name: "rfc1918 172.31", ip: "172.31.255.254", allowLoopback: true, wantErr: true},
		{name: "rfc1918 192.168/16", ip: "192.168.1.1", allowLoopback: true, wantErr: true},
		{name: "ipv4-mapped rfc1918", ip: "::ffff:10.0.0.1", allowLoopback: true, wantErr: true},

		// Link-local & cloud metadata
		{name: "aws imds v4", ip: "169.254.169.254", allowLoopback: true, wantErr: true},
		{name: "ipv4-mapped imds", ip: "::ffff:169.254.169.254", allowLoopback: true, wantErr: true},
		{name: "link-local v6", ip: "fe80::1", allowLoopback: true, wantErr: true},
		{name: "zoned link-local v6", ip: "fe80::1%eth0", allowLoopback: true, wantErr: true},

		// ULA & IPv6 IMDS
		{name: "ula fc00", ip: "fc00::1", allowLoopback: true, wantErr: true},
		{name: "aws imds v6", ip: "fd00:ec2::254", allowLoopback: true, wantErr: true},

		// CGNAT
		{name: "cgnat start", ip: "100.64.0.1", allowLoopback: true, wantErr: true},
		{name: "cgnat end", ip: "100.127.255.254", allowLoopback: true, wantErr: true},

		// Multicast & unspecified
		{name: "multicast v4", ip: "224.0.0.1", allowLoopback: true, wantErr: true},
		{name: "multicast v6", ip: "ff02::1", allowLoopback: true, wantErr: true},
		{name: "unspecified v4", ip: "0.0.0.0", allowLoopback: true, wantErr: true},
		{name: "this network v4", ip: "0.10.0.1", allowLoopback: true, wantErr: true},
		{name: "unspecified v6", ip: "::", allowLoopback: true, wantErr: true},

		// IPv6 transition & site-local
		{name: "ipv4-compatible v6", ip: "::2", allowLoopback: true, wantErr: true},
		{name: "ipv4-translated v6", ip: "::ffff:0:127.0.0.1", allowLoopback: true, wantErr: true},
		{name: "nat64 well-known", ip: "64:ff9b::1.2.3.4", allowLoopback: true, wantErr: true},
		{name: "nat64 local", ip: "64:ff9b:1::1", allowLoopback: true, wantErr: true},
		{name: "6to4", ip: "2002:c000:0204::1", allowLoopback: true, wantErr: true},
		{name: "6to4 relay", ip: "192.88.99.1", allowLoopback: true, wantErr: true},
		{name: "teredo", ip: "2001:0::1", allowLoopback: true, wantErr: true},
		{name: "site-local", ip: "fec0::1", allowLoopback: true, wantErr: true},

		// Documentation / benchmark / reserved / broadcast
		{name: "ietf protocol", ip: "192.0.0.1", allowLoopback: true, wantErr: true},
		{name: "test-net-1", ip: "192.0.2.1", allowLoopback: true, wantErr: true},
		{name: "test-net-2", ip: "198.51.100.1", allowLoopback: true, wantErr: true},
		{name: "test-net-3", ip: "203.0.113.1", allowLoopback: true, wantErr: true},
		{name: "benchmark v4", ip: "198.18.0.1", allowLoopback: true, wantErr: true},
		{name: "reserved v4", ip: "240.0.0.1", allowLoopback: true, wantErr: true},
		{name: "broadcast v4", ip: "255.255.255.255", allowLoopback: true, wantErr: true},
		{name: "discard v6", ip: "100::1", allowLoopback: true, wantErr: true},
		{name: "benchmark v6", ip: "2001:2::1", allowLoopback: true, wantErr: true},
		{name: "doc v6", ip: "2001:db8::1", allowLoopback: true, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.ip)
			err := ValidateIP(addr, tc.allowLoopback)
			if tc.wantErr {
				if !errors.Is(err, ErrSSRFBlocked) {
					t.Fatalf("ValidateIP(%s, %v) err = %v, want ErrSSRFBlocked", tc.ip, tc.allowLoopback, err)
				}
			} else if err != nil {
				t.Fatalf("ValidateIP(%s, %v) unexpected err = %v", tc.ip, tc.allowLoopback, err)
			}
		})
	}

	if err := ValidateIP(netip.Addr{}, true); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("ValidateIP(invalid) = %v, want ErrSSRFBlocked", err)
	}
}

func TestValidateTargetURL(t *testing.T) {
	tests := []struct {
		name    string
		rawURL  string
		opts    []SSRFPolicyOption
		wantErr error
	}{
		{name: "https valid", rawURL: "https://hooks.example.com/events"},
		{name: "https with port", rawURL: "https://hooks.example.com:8443/events?a=1"},
		{name: "http rejected by default", rawURL: "http://hooks.example.com/events", wantErr: ErrInvalidTargetURL},
		{name: "http allowed with option", rawURL: "http://hooks.example.com/events", opts: []SSRFPolicyOption{WithAllowHTTP(true)}},
		{name: "empty url", rawURL: "", wantErr: ErrInvalidTargetURL},
		{name: "whitespace url", rawURL: "   ", wantErr: ErrInvalidTargetURL},
		{name: "missing host", rawURL: "https:///events", wantErr: ErrInvalidTargetURL},
		{name: "userinfo rejected", rawURL: "https://user:pass@hooks.example.com/events", wantErr: ErrInvalidTargetURL},
		{name: "user only rejected", rawURL: "https://user@hooks.example.com/events", wantErr: ErrInvalidTargetURL},
		{name: "ftp scheme rejected", rawURL: "ftp://hooks.example.com/events", opts: []SSRFPolicyOption{WithAllowHTTP(true)}, wantErr: ErrInvalidTargetURL},
		{name: "file scheme rejected", rawURL: "file:///etc/passwd", opts: []SSRFPolicyOption{WithAllowHTTP(true)}, wantErr: ErrInvalidTargetURL},
		{name: "port zero rejected", rawURL: "https://hooks.example.com:0/events", wantErr: ErrInvalidTargetURL},
		{name: "port > 65535 rejected", rawURL: "https://hooks.example.com:70000/events", wantErr: ErrInvalidTargetURL},
		{name: "non-numeric port rejected", rawURL: "https://hooks.example.com:abc/events", wantErr: ErrInvalidTargetURL},
		{name: "aws imds ip literal blocked", rawURL: "https://169.254.169.254/latest/meta-data", opts: []SSRFPolicyOption{WithSSRFAllowLoopback(true)}, wantErr: ErrBlockedAddress},
		{name: "localhost blocked by default", rawURL: "https://localhost/hook", wantErr: ErrBlockedAddress},
		{name: "sub localhost blocked by default", rawURL: "https://api.localhost/hook", wantErr: ErrBlockedAddress},
		{name: "localhost allowed with ssrf loopback", rawURL: "https://localhost/hook", opts: []SSRFPolicyOption{WithSSRFAllowLoopback(true)}},
		{name: "gcp metadata blocked", rawURL: "https://metadata.google.internal/computeMetadata/v1/", opts: []SSRFPolicyOption{WithSSRFAllowLoopback(true)}, wantErr: ErrBlockedAddress},
		{name: "dot local blocked", rawURL: "https://printer.local/hook", opts: []SSRFPolicyOption{WithSSRFAllowLoopback(true)}, wantErr: ErrBlockedAddress},
		{name: "dot internal blocked", rawURL: "https://service.internal/hook", opts: []SSRFPolicyOption{WithSSRFAllowLoopback(true)}, wantErr: ErrBlockedAddress},
		{name: "ipv4-mapped loopback url blocked", rawURL: "https://[::ffff:127.0.0.1]/admin", wantErr: ErrBlockedAddress},
		{name: "ipv4-translated loopback url blocked", rawURL: "https://[::ffff:0:127.0.0.1]/admin", opts: []SSRFPolicyOption{WithSSRFAllowLoopback(true)}, wantErr: ErrBlockedAddress},
		{name: "loopback ip url blocked by default", rawURL: "https://127.0.0.1/hook", wantErr: ErrBlockedAddress},
		{name: "loopback ip url allowed with ssrf loopback", rawURL: "https://127.0.0.1/hook", opts: []SSRFPolicyOption{WithSSRFAllowLoopback(true)}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateTargetURL(tc.rawURL, tc.opts...)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ValidateTargetURL(%q) = %v, want %v", tc.rawURL, err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("ValidateTargetURL(%q) unexpected err = %v", tc.rawURL, err)
			}
		})
	}
}

func TestSafeDialerControl(t *testing.T) {
	denyControl := SafeDialerControl(false)
	for _, addr := range []string{"127.0.0.1:443", "[::1]:443", "169.254.169.254:80", "[::ffff:127.0.0.1]:443", "not-an-address"} {
		if err := denyControl("tcp", addr, nil); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("SafeDialerControl(false)(%q) = %v, want ErrSSRFBlocked", addr, err)
		}
	}

	allowLoopbackControl := SafeDialerControl(true)
	if err := allowLoopbackControl("tcp", "127.0.0.1:8080", nil); err != nil {
		t.Fatalf("SafeDialerControl(true) on loopback failed: %v", err)
	}
	if err := allowLoopbackControl("tcp", "[::1]:8080", nil); err != nil {
		t.Fatalf("SafeDialerControl(true) on ::1 failed: %v", err)
	}
	if err := allowLoopbackControl("tcp", "169.254.169.254:80", nil); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("SafeDialerControl(true) on IMDS = %v, want ErrSSRFBlocked", err)
	}
}

func TestNewSafeHTTPClient_BlocksLoopbackRedirectsAndTimeouts(t *testing.T) {
	var targetHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/target":
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		case "/slow":
			time.Sleep(150 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	// Default client blocks loopback.
	defaultClient := NewSafeHTTPClient(WithAllowHTTP(true))
	_, err := defaultClient.Get(srv.URL + "/ok")
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("default safe client allowed loopback, err = %v, want ErrSSRFBlocked", err)
	}

	// Custom blocked CIDR overrides loopback allowance.
	blockedClient := NewSafeHTTPClient(
		WithAllowHTTP(true),
		WithAllowLoopbackForTesting(true),
		WithBlockedCIDRs(netip.MustParsePrefix("127.0.0.0/8")),
	)
	_, err = blockedClient.Get(srv.URL + "/ok")
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("custom blocked CIDR client err = %v, want ErrSSRFBlocked", err)
	}

	// Loopback-enabled client works on /ok, blocks 3xx redirects, and enforces timeouts.
	testClient := NewSafeHTTPClient(
		WithAllowHTTP(true),
		WithAllowLoopbackForTesting(true),
		WithDialTimeout(2*time.Second),
		WithTLSHandshakeTimeout(2*time.Second),
		WithRequestTimeout(60*time.Millisecond),
	)

	resp, err := testClient.Get(srv.URL + "/ok")
	if err != nil {
		t.Fatalf("loopback test client /ok err = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	redirResp, err := testClient.Get(srv.URL + "/redirect")
	if !errors.Is(err, ErrRedirectBlocked) || !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("redirect err = %v, want ErrRedirectBlocked + http.ErrUseLastResponse", err)
	}
	if redirResp == nil || redirResp.StatusCode != http.StatusFound {
		t.Fatalf("redirect resp = %#v, want 302", redirResp)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was hit %d times, want 0", targetHits.Load())
	}

	_, err = testClient.Get(srv.URL + "/slow")
	if err == nil {
		t.Fatalf("expected timeout error on /slow, got nil")
	}
}
