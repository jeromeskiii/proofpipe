package pipeline

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Caido GraphQL is used to fetch the exact HTTP exchanges referenced by Strix
// findings (http_exchange_ids). Raw requests are base64 encoded in the Caido
// schema and decoded back into proofpipe Requests.
const caidoLoginMutation = `mutation ProofpipeLogin { loginAsGuest { token { accessToken } } }`

const caidoRequestQuery = `query ProofpipeRequest($id: ID!) {
  request(id: $id) {
    id
    host
    port
    method
    path
    query
    isTls
    raw
  }
}`

type caidoClient struct {
	baseURL string
	token   string
	http    *http.Client
}

type caidoGraphQLError struct {
	Message string `json:"message"`
}

type caidoRequestFields struct {
	ID     string `json:"id"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Query  string `json:"query"`
	IsTLS  bool   `json:"isTls"`
	Raw    string `json:"raw"`
}

// FetchCaidoExchanges resolves Caido request IDs into replayable Requests via
// Caido's GraphQL API. It logs in as a guest when token is empty. Individual
// lookup failures are returned as warnings so import can fall back to HAR, PoC
// or endpoint fidelity.
func FetchCaidoExchanges(ctx context.Context, baseURL, token string, ids []string) (map[string]Request, []string, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return nil, nil, fmt.Errorf("caido URL is empty")
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, nil, fmt.Errorf("invalid Caido URL %q", baseURL)
	}
	client := &caidoClient{
		baseURL: base,
		token:   strings.TrimSpace(token),
		http:    &http.Client{Timeout: 20 * time.Second},
	}
	if client.token == "" {
		tok, err := client.loginAsGuest(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("caido login: %w", err)
		}
		client.token = tok
	}
	out := map[string]Request{}
	var warnings []string
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		req, err := client.requestByID(ctx, id)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("caido exchange %s: %v", id, err))
			continue
		}
		out[id] = req
	}
	return out, warnings, nil
}

func (c *caidoClient) graphQL(ctx context.Context, query string, variables map[string]any, out any) error {
	body, err := json.Marshal(map[string]any{"query": query, "variables": variables})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/graphql", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var envelope struct {
		Data   json.RawMessage     `json:"data"`
		Errors []caidoGraphQLError `json:"errors"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return fmt.Errorf("parse GraphQL response: %w", err)
	}
	if len(envelope.Errors) > 0 {
		msgs := make([]string, 0, len(envelope.Errors))
		for _, e := range envelope.Errors {
			msgs = append(msgs, strings.TrimSpace(e.Message))
		}
		return fmt.Errorf("GraphQL: %s", strings.Join(msgs, "; "))
	}
	if out != nil {
		if err := json.Unmarshal(envelope.Data, out); err != nil {
			return fmt.Errorf("parse GraphQL data: %w", err)
		}
	}
	return nil
}

func (c *caidoClient) loginAsGuest(ctx context.Context) (string, error) {
	var data struct {
		LoginAsGuest struct {
			Token struct {
				AccessToken string `json:"accessToken"`
			} `json:"token"`
		} `json:"loginAsGuest"`
	}
	if err := c.graphQL(ctx, caidoLoginMutation, nil, &data); err != nil {
		return "", err
	}
	token := strings.TrimSpace(data.LoginAsGuest.Token.AccessToken)
	if token == "" {
		return "", fmt.Errorf("loginAsGuest returned no access token")
	}
	return token, nil
}

func (c *caidoClient) requestByID(ctx context.Context, id string) (Request, error) {
	var data struct {
		Request *caidoRequestFields `json:"request"`
	}
	if err := c.graphQL(ctx, caidoRequestQuery, map[string]any{"id": id}, &data); err != nil {
		return Request{}, err
	}
	if data.Request == nil {
		return Request{}, fmt.Errorf("request not found")
	}
	return caidoFieldsToRequest(*data.Request)
}

func caidoFieldsToRequest(f caidoRequestFields) (Request, error) {
	scheme := "http"
	if f.IsTLS {
		scheme = "https"
	}
	host := strings.TrimSpace(f.Host)
	if host == "" {
		return Request{}, fmt.Errorf("exchange has no host")
	}
	defaultPort := 80
	if f.IsTLS {
		defaultPort = 443
	}
	hostPort := host
	if _, _, err := net.SplitHostPort(host); err != nil && f.Port > 0 && f.Port != defaultPort {
		hostPort = net.JoinHostPort(host, strconv.Itoa(f.Port))
	}
	baseURL := scheme + "://" + hostPort

	if strings.TrimSpace(f.Raw) != "" {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(f.Raw))
		if err != nil {
			return Request{}, fmt.Errorf("decode raw request: %w", err)
		}
		text := strings.ReplaceAll(string(decoded), "\r\n", "\n")
		req, err := parseRawRequest(text, baseURL)
		if err != nil {
			return Request{}, fmt.Errorf("parse raw request: %w", err)
		}
		if strings.TrimSpace(req.Method) == "" {
			req.Method = strings.ToUpper(strings.TrimSpace(f.Method))
		}
		if strings.TrimSpace(req.URL) == "" {
			req.URL = caidoMetaURL(baseURL, f)
		}
		return req, nil
	}

	method := strings.ToUpper(strings.TrimSpace(f.Method))
	if method == "" {
		method = "GET"
	}
	return Request{Method: method, URL: caidoMetaURL(baseURL, f)}, nil
}

func caidoMetaURL(baseURL string, f caidoRequestFields) string {
	path := strings.TrimSpace(f.Path)
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if q := strings.TrimPrefix(strings.TrimSpace(f.Query), "?"); q != "" {
		path += "?" + q
	}
	return strings.TrimRight(baseURL, "/") + path
}
