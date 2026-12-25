package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/cedar2025/xboard-node/internal/identityrelay"
	"io"
	"net/http"
	"net/url"
)

// IssueRelayCertificate uses each machine's existing HTTPS credentials. A
// redirect is not another enrollment authority; never resend credentials there.
func (c *Client) IssueRelayCertificate(ctx context.Context, csr string) (string, error) {
	base, err := url.Parse(c.baseURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil ||
		base.RawQuery != "" || base.Fragment != "" || c.machineID <= 0 || c.nodeID <= 0 {
		return "", errors.New("relay enrollment requires the machine's HTTPS panel")
	}
	payload := map[string]interface{}{"csr": csr}
	c.injectAuth(payload)
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v2/server/relay-certificate", bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("relay signer responded with HTTP %d", resp.StatusCode)
	}
	var result struct {
		Certificate string `json:"certificate"`
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 16<<10))
	if err = dec.Decode(&result); err != nil || result.Certificate == "" {
		return "", errors.New("invalid relay enrollment response")
	}
	var trailing any
	if err = dec.Decode(&trailing); err != io.EOF {
		return "", errors.New("unexpected data in relay enrollment response")
	}
	return result.Certificate, nil
}

// RelayProfile and enrollment use the same authenticated, redirect-free HTTPS channel.
func (c *Client) RelayProfile(ctx context.Context) (*identityrelay.Profile, error) {
	return retryRelaySync(ctx, c.relayProfileOnce)
}

func (c *Client) relayProfileOnce(ctx context.Context) (*identityrelay.Profile, error) {
	base, err := url.Parse(c.baseURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil ||
		base.RawQuery != "" || base.Fragment != "" || c.machineID <= 0 || c.nodeID <= 0 {
		return nil, errors.New("relay profile requires the machine's HTTPS panel")
	}
	payload := make(map[string]interface{})
	c.injectAuth(payload)
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v2/server/relay-profile", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &relaySyncHTTPError{operation: "relay profile", status: resp.StatusCode}
	}
	var result struct {
		Profile json.RawMessage `json:"profile"`
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	if err := dec.Decode(&result); err != nil || len(result.Profile) == 0 {
		return nil, errors.New("invalid relay profile response")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("unexpected data in relay profile response")
	}
	var profile *identityrelay.Profile
	err = json.Unmarshal(result.Profile, &profile)
	return profile, err
}
