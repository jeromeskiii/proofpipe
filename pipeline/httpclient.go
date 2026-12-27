package pipeline

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
)

// NewHTTPClient builds the replay client with optional TLS verification
// bypass (self-signed targets) and an explicit HTTP proxy (e.g. Burp/ARTEXX).
func NewHTTPClient(insecure bool, proxy string) (*http.Client, error) {
	tr, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		tr = &http.Transport{}
	} else {
		tr = tr.Clone()
	}
	if insecure {
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.InsecureSkipVerify = true
	}
	if proxy != "" {
		u, err := url.Parse(proxy)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("invalid proxy URL %q", proxy)
		}
		tr.Proxy = http.ProxyURL(u)
	}
	return &http.Client{Transport: tr}, nil
}
