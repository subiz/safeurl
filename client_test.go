package safeurl

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestBlockedIP(t *testing.T) {
	cfg := GetConfigBuilder().
		EnableIPv6(true).
		Build()

	client := Client(cfg)

	ips := []string{"127.0.0.1", "[::1]", "192.168.0.1",
		// decimal
		"2130706433", "3232235777",
		// octal
		"017700000001:80/",
		// hexadecimal
		"0x7f000001", "0xc0a80014", "0x0000007f.0x00000000.0x00000000.0x00000001", "0x7f.0x0.0x00000000.0x01",
		// malformed - uncommon format
		"[::]:80", "0/", "127.1", "0177.0x0.0x0.0x1", "0.0.0.0", "127.127.127.127",
		// ipv4-mapped IPv6
		"[::ffff:192.0.2.1]",
		// ipv6
		"[::]:80", "[0000::1]:80", "[::1]/server-status",
	}

	for _, ip := range ips {
		_, err := client.Get(fmt.Sprintf("http://%v", ip))
		if err == nil {
			t.Errorf("ip: %v not blocked. client did not return error", ip)
		}
		err = unwrap(err)
		_, ok := err.(*AllowedIPError)
		if !ok {
			t.Errorf("client returned incorrect error: %v", err)
		}
	}
}

func TestTLSConfig(t *testing.T) {
	tls_config := &tls.Config{
		InsecureSkipVerify: true,
	}
	cfg := GetConfigBuilder().SetTlsConfig(tls_config).Build()
	client := Client(cfg)

	_, err := client.Get("https://expired.badssl.com/")
	if err != nil {
		t.Errorf("Failed to make insecure connection %v", err)
	}

}

func TestBlockCIDRRange(t *testing.T) {
	cfg := GetConfigBuilder().Build()
	client := Client(cfg)

	ips := GetIPsInCIRDRange("192.168.0.0/28")

	for _, ip := range ips {
		_, err := client.Get(fmt.Sprintf("http://%v", ip))
		if err == nil {
			t.Errorf("ip: %v not blocked. client did not return error", ip)
		}
		err = unwrap(err)
		_, ok := err.(*AllowedIPError)
		if !ok {
			t.Errorf("client return incorrect error: %v", err)
		}
	}
}

func TestUserSuppliedIPBlock(t *testing.T) {
	ips := []string{}

	cfg := GetConfigBuilder().
		SetBlockedIPs("127.0.0.1").
		Build()

	client := Client(cfg)

	for _, ip := range ips {
		_, err := client.Get(fmt.Sprintf("http://%v", ip))
		if err == nil {
			t.Errorf("ip: %v not blocked. request did not return error", ip)
		}
		err = unwrap(err)
		_, ok := err.(*AllowedIPError)
		if !ok {
			t.Errorf("client return incorrect error: %v", err)
		}
	}
}

func TestBlockedPort(t *testing.T) {
	port := 8080

	cfg := GetConfigBuilder().
		SetBlockedIPs().
		SetAllowedPorts(port).
		Build()

	client := Client(cfg)

	_, err := client.Get(fmt.Sprintf("http://%v:%v", "127.0.0.1", port+1))
	if err == nil {
		t.Errorf("port: %v not blocked. request did not return error", port)
	}
	err = unwrap(err)
	_, ok := err.(*AllowedPortError)
	if !ok {
		t.Errorf("client returned incorrect error: %v", err)
	}
}

func TestAllowedPort(t *testing.T) {
	port := 8080

	cfg := GetConfigBuilder().
		SetAllowedIPs("127.0.0.1").
		SetAllowedPorts(port).
		Build()

	client := Client(cfg)

	_, err := client.Get(fmt.Sprintf("http://%v:%v", "127.0.0.1", port))
	if err != nil {
		t.Errorf("port: %v blocked. client returned error: %v", port, err)
	}
}

func TestAllowedHost(t *testing.T) {
	host := "service.test"

	cfg := GetConfigBuilder().
		SetAllowedIPs("127.0.0.1").
		SetAllowedPorts(8080).
		SetAllowedHosts(host).
		EnableTestMode(true).
		Build()

	client := Client(cfg)

	_, err := client.Get(fmt.Sprintf("http://%v:8080", host))
	if err != nil {
		t.Errorf("host: %v blocked. client returned error: %v", host, err)
	}
}

func TestBlockedHost(t *testing.T) {
	host := "service.test"

	cfg := GetConfigBuilder().
		SetAllowedHosts("x" + host).
		Build()

	client := Client(cfg)

	_, err := client.Get(fmt.Sprintf("http://%v", host))
	if err == nil {
		t.Errorf("host: %v not blocked. client did not return an error", host)
	}
	err = unwrap(err)
	_, ok := err.(*AllowedHostError)
	if !ok {
		t.Errorf("client return incorrect error: %v", err)
	}
}

func TestAllowedScheme(t *testing.T) {
	scheme := "http"
	host := "service.test"

	cfg := GetConfigBuilder().
		SetAllowedPorts(8080).
		SetAllowedSchemes(scheme).
		SetAllowedHosts(host).
		SetAllowedIPs("127.0.0.1").
		EnableTestMode(true).
		Build()

	client := Client(cfg)

	_, err := client.Get(fmt.Sprintf("%v://%v:8080", scheme, host))
	if err != nil {
		t.Errorf("scheme: %v blocked. client returned error: %v", scheme, err)
	}
}

func TestBlockedScheme(t *testing.T) {
	scheme := "http"
	host := "service.test"

	cfg := GetConfigBuilder().
		SetAllowedSchemes("ftp").
		SetAllowedHosts(host).
		Build()

	client := Client(cfg)

	_, err := client.Get(fmt.Sprintf("%v://%v", scheme, host))
	if err == nil {
		t.Errorf("scheme: %v not blocked. client did not return an error", host)
	}
	err = unwrap(err)
	_, ok := err.(*AllowedSchemeError)
	if !ok {
		t.Errorf("client returned incorrect error: %v", err)
	}
}

func TestDNSRebinding(t *testing.T) {
	cfg := GetConfigBuilder().
		SetAllowedSchemes("http").
		SetAllowedHosts("service-rbnd.test").
		SetAllowedPorts(8080).
		EnableTestMode(true).
		Build()

	client := Client(cfg)

	_, err := client.Get("http://service-rbnd.test:8080")
	if err == nil {
		t.Errorf("client did not return error: %v", err)
	}
	err = unwrap(err)
	_, ok := err.(*AllowedIPError)
	if !ok {
		t.Errorf("client returned incorrect error: %v", err)
	}
}

func TestDisabledIPv6(t *testing.T) {
	cfg := GetConfigBuilder().
		SetAllowedSchemes("http").
		SetAllowedHosts("service6.test").
		SetAllowedIPs("::1").
		SetAllowedPorts(8080).
		EnableIPv6(false).
		EnableTestMode(true).
		Build()

	client := Client(cfg)

	_, err := client.Get("http://service6.test:8080")
	if err == nil {
		t.Errorf("ipv6 not blocked. client did not return error")
	}
	err = unwrap(err)
	_, ok := err.(*IPv6BlockedError)
	if !ok {
		t.Errorf("client returned incorrect error: %v", err)
	}
}

func TestBlockedSendingCredentials(t *testing.T) {
	cfg := GetConfigBuilder().
		SetAllowedSchemes("http").
		SetAllowedHosts("service.test").
		SetAllowedIPs("127.0.0.1").
		SetAllowedPorts(8080).
		EnableTestMode(true).
		AllowSendingCredentials(false).
		Build()

	client := Client(cfg)

	creds := []string{"user:pass", "u:pass", "user:p"}

	for _, c := range creds {
		_, err := client.Get(fmt.Sprintf("http://%v@service.test:8080", c))
		if err == nil {
			t.Errorf("sending credentials not blocked. client did not return error")
		}
		err = unwrap(err)
		_, ok := err.(*SendingCredentialsBlockedError)
		if !ok {
			t.Errorf("client returned incorrect error: %v", err)
		}
	}
}

func TestIPsInBlockedCIDRAreBlocked(t *testing.T) {
	cfg := GetConfigBuilder().
		SetBlockedIPsCIDR("34.210.62.0/25", "216.239.34.0/25").
		Build()

	client := Client(cfg)

	twoIpInBlockedCIDR := []string{"34.210.62.107", "216.239.34.21"}

	for _, ipInBlockedCIDR := range twoIpInBlockedCIDR {
		_, err := client.Get(fmt.Sprintf("http://%v", ipInBlockedCIDR))
		if err == nil {
			t.Errorf("IP in custom CIDR blocklist not blocked. client did not return error")
		}
		err = unwrap(err)
		_, ok := err.(*AllowedIPError)
		if !ok {
			t.Errorf("client returned incorrect error: %v", err)
		}
	}
}

func TestIPsOutsideBlockedCIDRAreNotBlocked(t *testing.T) {
	cfg := GetConfigBuilder().
		SetBlockedIPsCIDR("34.210.62.0/25", "216.239.34.0/25").
		Build()

	client := Client(cfg)

	twoIpInBlockedCIDR := []string{"172.217.14.195"} // generic external IP - this may not resolve in the future

	for _, ipInBlockedCIDR := range twoIpInBlockedCIDR {
		_, err := client.Get(fmt.Sprintf("http://%v", ipInBlockedCIDR))

		if err != nil {
			t.Errorf("IP outside CIDR blocklist is blocked.")

			err = unwrap(err)
			_, ok := err.(*AllowedIPError)
			if !ok {
				t.Errorf("client returned incorrect error: %v", err)
			}
		}
	}
}
func TestMultipleIPsInBlockedCIDRAreBlocked(t *testing.T) {
	cfg := GetConfigBuilder().
		EnableTestMode(true).
		SetBlockedIPsCIDR("34.210.62.0/25").
		Build()

	client := Client(cfg)

	ipsInBlockedCIDR := GetIPsInCIRDRange("34.210.62.0/25")

	for _, singleInCIDR := range ipsInBlockedCIDR {

		_, err := client.Get(fmt.Sprintf("http://%v", singleInCIDR))
		if err == nil {
			t.Errorf("IP in custom CIDR blocklist not blocked. client did not return error")
		}
		err = unwrap(err)
		_, ok := err.(*AllowedIPError)
		if !ok {
			t.Errorf("client returned incorrect error: %v", err)
		}
	}
}

func TestIPInAllowedCIDRIsAllowed(t *testing.T) {
	cfg := GetConfigBuilder().
		// EnableTestMode(true).
		SetAllowedIPsCIDR("34.210.62.0/25").
		Build()

	client := Client(cfg)

	ipInAllowedCIDR := "34.210.62.107"

	_, err := client.Get(fmt.Sprintf("http://%v", ipInAllowedCIDR))
	if err != nil {
		t.Errorf("IP in CIDR allowlist was blocked.")
		err = unwrap(err)
		_, ok := err.(*AllowedIPError)
		if !ok {
			t.Errorf("client returned incorrect error: %v", err)
		}
	}

}

func TestIPOutsideAllowedCIDRisBlocked(t *testing.T) {
	cfg := GetConfigBuilder().
		SetAllowedIPsCIDR("34.210.62.0/25").
		Build()

	client := Client(cfg)

	ipOutsideAllowedCIDR := "172.217.14.195"

	_, err := client.Get(fmt.Sprintf("http://%v", ipOutsideAllowedCIDR))
	if err == nil {
		t.Errorf("IP outside custom CIDR allowlist not blocked. client did not return error")
	}
	err = unwrap(err)
	_, ok := err.(*AllowedIPError)
	if !ok {
		t.Errorf("client returned incorrect error: %v", err)
	}

}

func TestAllowedIPInBlockedCIDRIsAllowed(t *testing.T) {
	cfg := GetConfigBuilder().
		SetBlockedIPsCIDR("34.210.62.0/25").
		SetAllowedIPs("34.210.62.107").
		Build()

	client := Client(cfg)

	allowdIpInsideBlockedCIDR := "34.210.62.107"

	_, err := client.Get(fmt.Sprintf("http://%v", allowdIpInsideBlockedCIDR))
	if err != nil {
		t.Errorf("Allowlisted IP in a blockedCIDR was blocked. client did not return error")
		t.Errorf("client returned incorrect error: %v", err)
	}

}

func TestInternalIPAreAlwaysBlocked(t *testing.T) {
	cfg := GetConfigBuilder().
		SetBlockedIPsCIDR("34.210.62.0/25").
		SetAllowedIPs("34.210.62.107").
		SetAllowedPorts(8080).
		Build()

	client := Client(cfg)

	internalIPShouldBeBlocked := "127.0.0.1:8080"

	_, err := client.Get(fmt.Sprintf("http://%v", internalIPShouldBeBlocked))
	if err == nil {
		t.Errorf("Internal IP was not blocked. client did not return error")
	}

	err = unwrap(err)
	_, ok := err.(*AllowedIPError)
	if !ok {
		t.Errorf("client returned incorrect error: %v", err)
	}

}

func TestInvalidHostValidation(t *testing.T) {
	cfg := GetConfigBuilder().Build()
	client := Client(cfg)

	urls := []string{"http://[]", "http://[]:123", "http://:123"}

	for _, url := range urls {
		_, err := client.Get(url)
		if err == nil {
			t.Errorf("invalid host from url => %v was accepted. client didn't not return an error", err)
		}

		err = unwrap(err)
		_, ok := err.(*InvalidHostError)
		if !ok {
			t.Errorf("client returned incorrect error: %v", err)
		}
	}

}

type hrefTestCase struct {
	currentUrl string
	href       string
	safe       bool
	resolved   string
}

func TestIsSafeHref(t *testing.T) {
	testcases := []hrefTestCase{
		{currentUrl: "https://google.com", href: "javascript:;", safe: false},
		{currentUrl: "https://google.com", href: "https://127.0.0.1", safe: false},
		{currentUrl: "https://google.com", href: "mailto:abc@gmail.com", safe: false},
		{currentUrl: "http://127.0.0.1", href: "../d", safe: false},
		{currentUrl: "https://google.com", href: "//127.0.0.1", safe: false},
		{currentUrl: "https://google.com", href: "//127.0.0.1", safe: false},
		{currentUrl: "https://google.com", href: "//localhost:80", safe: false},
		{currentUrl: "https://google.com", href: "http://localhost.localdomain", safe: false},
		{currentUrl: "https://google.com", href: "http://2130706433", safe: false},
		{currentUrl: "https://google.com", href: "file:///etc/passwd", safe: false},

		{currentUrl: "https://google.com", href: "#", safe: true, resolved: "https://google.com"},
		{currentUrl: "https://google.com", href: "/a", safe: true, resolved: "https://google.com/a"},
		{currentUrl: "https://google.com", href: "", safe: true, resolved: "https://google.com"},
		{currentUrl: "https://google.com", href: ".", safe: true, resolved: "https://google.com/"},
		{currentUrl: "https://google.com", href: "..", safe: true, resolved: "https://google.com/"},
		{currentUrl: "https://google.com/a/b/c", href: "../d", safe: true, resolved: "https://google.com/a/d"},
		{currentUrl: "https://google.com/a/b/c", href: "./d", safe: true, resolved: "https://google.com/a/b/d"},
		{currentUrl: "https://google.com/a/b/c.html", href: "./d", safe: true, resolved: "https://google.com/a/b/d"},
		{currentUrl: "https://google.com/a/b/c", href: "d", safe: true, resolved: "https://google.com/a/b/d"},
		{currentUrl: "https://google.com/a/b/c", href: "/d", safe: true, resolved: "https://google.com/d"},
		{currentUrl: "file:///Users/thanh/Developer/didong24/index.html", href: "a", safe: false, resolved: "file:///Users/thanh/Developer/didong24/a"},
	}

	for _, tc := range testcases {
		fullurl, safe := ResolveHref(tc.currentUrl, tc.href)
		if safe && !tc.safe {
			t.Errorf("not safe href %s %s was accepted", tc.currentUrl, tc.href)
			continue
		}

		if !safe && tc.safe {
			t.Errorf("safe href %s %s was rejected", tc.currentUrl, tc.href)
			continue
		}

		if safe && fullurl != tc.resolved {
			t.Errorf("href %s %s was resolved to %s, want %s", tc.currentUrl, tc.href, fullurl, tc.resolved)
			continue
		}
	}
}

func TestIsSafe(t *testing.T) {
	testcases := map[string]bool{
		"":                   false,
		"\\":                 false,
		"localhost":          false,
		"example.com":        true,
		"https://google.com": true,
		"google.com":         true,
		"//google.com":       true,
		"abc@gmail.com":      false,
	}

	for url, want := range testcases {
		safe := IsSafe(url)
		if safe != want {
			t.Errorf("expect %s to be %v but got %v", url, want, safe)
			continue
		}
	}
}

func TestIsSafeDomain(t *testing.T) {
	testcases := map[string]bool{
		"": false,
		"https://hdsd.minvoice.com.vn/minvoice2/huong-dan/chinh-sua-mau-hoa-don/": true,
	}

	for url, want := range testcases {
		_, safe := IsSafeDomain(url)
		if safe != want {
			t.Errorf("expect %s to be %v but got %v", url, want, safe)
			continue
		}
	}
}

func TestIsSafeDomainSafe(t *testing.T) {
	testcases := map[string]bool{
		"":                    false,
		"\\":                  false,
		"localhost":           false,
		"example.com":         true,
		"tranducck.github.io": true,
		"127.0.0.1":           false,
		"https://google.com":  true,
		"google.com":          true,
		"//google.com":        true,
		"abc@gmail.com":       false,
	}

	for url, want := range testcases {
		_, safe := IsSafeDomain(url)
		if safe != want {
			t.Errorf("expect %s to be %v but got %v", url, want, safe)
			continue
		}
	}
}

func TestIsSafeDomainOut(t *testing.T) {
	testcases := map[string]string{
		"":                    "",
		"\\":                  "",
		"localhost":           "localhost",
		"example.com":         "example.com",
		"tranducck.github.io": "tranducck.github.io",
		"127.0.0.1":           "127.0.0.1",
		"https://google.com":  "google.com",
		"google.com":          "google.com",
		"//google.com":        "google.com",
		"//google.com:8080":   "google.com",
	}

	for url, want := range testcases {
		domain, _ := IsSafeDomain(url)
		if domain != want {
			t.Errorf("expect %s to be %s but got %s", url, want, domain)
			continue
		}
	}
}

// The URL helpers must refuse every range the HTTP client refuses to dial.
func TestIsSafeBlockedIPs(t *testing.T) {
	testcases := map[string]bool{
		"http://169.254.169.254/computeMetadata/v1/": false, // cloud metadata
		"http://[::ffff:169.254.169.254]/":           false,
		"http://0.0.0.0/":                            false,
		"http://100.64.0.1/":                         false,
		"http://224.0.0.1/":                          false,
		"http://127.0.0.1/":                          false,
		"http://10.0.0.1/":                           false,
		"http://8.8.8.8/":                            true,
	}
	for url, want := range testcases {
		if _, safe := ResolveHref(url, ""); safe != want {
			t.Errorf("ResolveHref: expect %s to be %v but got %v", url, want, safe)
		}
		if safe := IsSafe(url); safe != want {
			t.Errorf("IsSafe: expect %s to be %v but got %v", url, want, safe)
		}
		if strings.Contains(url, "[") {
			continue // IsSafeDomain rejects all IPv6 literals
		}
		if _, safe := IsSafeDomain(url); safe != want {
			t.Errorf("IsSafeDomain: expect %s to be %v but got %v", url, want, safe)
		}
	}
}

// A public name is unsafe when any of its addresses is blocked.
func TestIsSafeDomainResolvingToBlockedIP(t *testing.T) {
	public, metadata := net.ParseIP("8.8.8.8"), net.ParseIP("169.254.169.254")
	testcases := map[string]struct {
		ips  []net.IP
		safe bool
	}{
		"metadata.safeurl.test": {[]net.IP{metadata}, false},
		"mixed.safeurl.test":    {[]net.IP{public, metadata}, false},
		"public.safeurl.test":   {[]net.IP{public}, true},
	}
	for host, tc := range testcases {
		ipLookupCacheMutex.Lock()
		ipLookupCache[host] = &cachedLookup{ips: tc.ips, expiration: time.Now().Add(time.Minute)}
		ipLookupCacheMutex.Unlock()
		if _, safe := IsSafeDomain("https://" + host + "/product"); safe != tc.safe {
			t.Errorf("expect %s to be %v but got %v", host, tc.safe, safe)
		}
	}
}

func TestIsSafeInvalidURL(t *testing.T) {
	if IsSafe("http://a b.com/%zz") {
		t.Error("invalid url was accepted")
	}
}

func TestDefaultClient(t *testing.T) {
	urls := []string{"http://10.124.10.10", "http://192.168.0.1"}
	for _, u := range urls {
		_, err := DefaultClient.Get(u)
		if err == nil {
			t.Errorf("IP in custom CIDR blocklist not blocked. client did not return error")
		}
	}

	urls = []string{"https://google.com", "https://subiz.com.vn"}
	for _, u := range urls {
		_, err := DefaultClient.Get(u)
		if err != nil {
			t.Errorf("IP in custom CIDR blocklist not blocked. client did not return error")
		}
	}
}
