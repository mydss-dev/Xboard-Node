package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

type MachineUpgrade struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

const machineStatusPath = "/api/v2/server/machine/status"
const machineUpgradePath = "/api/v2/server/machine/upgrade"

// CanReceiveUpgrade verifies that the authenticated machine has direct TLS
// configured. Merely reporting its version does not grant an upgrade.
func (c *Client) CanReceiveUpgrade() bool {
	u, err := url.Parse(c.baseURL)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" &&
		c.machineID > 0 && c.nodeID == 0 && c.token != ""
}
func (c *Client) machineUpgradeRequest(ctx context.Context, path string, payload map[string]interface{}, secure bool, out any) error {
	c.injectAuth(payload)
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := *c.httpClient
	if secure {
		if !c.CanReceiveUpgrade() {
			return fmt.Errorf("machine upgrades require a direct HTTPS panel connection")
		}
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	resp, err := client.Do(req)
	if err != nil {
		c.apiFailure.Add(1)
		return err
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		c.apiFailure.Add(1)
		return fmt.Errorf("machine request returned HTTP %d", resp.StatusCode)
	}
	c.apiSuccess.Add(1)
	if out == nil {
		return nil
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 8193))
	if err = dec.Decode(out); err != nil {
		return fmt.Errorf("decode machine response: %w", err)
	}
	if err = dec.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("unexpected data after machine response")
	}
	return nil
}
func (c *Client) ClaimMachineUpgrade(ctx context.Context, id string) (bool, error) {
	var result struct {
		Data struct {
			Claimed bool `json:"claimed"`
		} `json:"data"`
		Claimed bool `json:"claimed"`
	}
	err := c.machineUpgradeRequest(ctx, machineUpgradePath+"/claim", map[string]interface{}{"upgrade_id": id}, true, &result)
	return err == nil && (result.Data.Claimed || result.Claimed), err
}
func (c *Client) ReportMachineUpgradeFailure(ctx context.Context, id string) error {
	return c.machineUpgradeRequest(ctx, machineUpgradePath+"/failed", map[string]interface{}{"upgrade_id": id}, true, nil)
}
