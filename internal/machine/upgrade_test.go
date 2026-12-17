package machine

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/cedar2025/xboard-node/internal/panel"
)

type testTaskClient struct {
	claimResult bool
	claims      []string
	failures    []string
}

func (f *testTaskClient) ClaimMachineUpgrade(_ context.Context, id string) (bool, error) {
	f.claims = append(f.claims, id)
	return f.claimResult, nil
}
func (f *testTaskClient) ReportMachineUpgradeFailure(_ context.Context, id string) error {
	f.failures = append(f.failures, id)
	return nil
}
func TestMachineUpgradeRequiresValidNewerReleaseAndClaim(t *testing.T) {
	cases := []struct {
		name, current, version, id string
		claim, fail, dispatched    bool
		wantClaims                 int
	}{
		{"legitimate", "v1.13.2", "v1.13.10", "job-38", true, false, true, 1},
		{"local failure reported", "v1.13.2", "v1.14.0", "job-38", true, true, true, 1},
		{"already claimed", "v1.13.2", "v1.14.0", "job-38", false, false, false, 1},
		{"equal", "v1.13.2", "v1.13.2", "job-38", true, false, false, 0},
		{"older", "v1.13.10", "v1.13.2", "job-38", true, false, false, 0},
		{"prerelease", "v1.13.2", "v1.14.0-rc.1", "job-38", true, false, false, 0},
		{"unofficial current", "dev", "v1.14.0", "job-38", true, false, false, 0},
		{"remote URL", "v1.13.2", "https://example.invalid", "job-38", true, false, false, 0},
		{"bad argument", "v1.13.2", "v1.14.0 --help", "job-38", true, false, false, 0},
		{"bad ID", "v1.13.2", "v1.14.0", "--no-block", true, false, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := &testTaskClient{claimResult: tc.claim}
			var calls int
			ran, err := dispatchUpgrade(context.Background(), cl, func(ctx context.Context, name string, args ...string) error {
				calls++
				want := []string{"--unit=xboard-node-release-upgrade", "--property=Type=exec", "--property=RuntimeMaxSec=12min", "--collect", "--",
					"/usr/local/bin/xbctl", "upgrade", "--version", tc.version}
				if name != "/usr/bin/systemd-run" || !reflect.DeepEqual(args, want) || len(cl.claims) != 1 {
					t.Fatalf("unexpected command or sequence: %s %q", name, args)
				}
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("unbounded local command")
				}
				if tc.fail {
					return errors.New("systemd unavailable")
				}
				return nil
			}, tc.current, &panel.MachineUpgrade{ID: tc.id, Version: tc.version})
			if len(cl.claims) != tc.wantClaims || ran != tc.dispatched || (calls == 1) != tc.dispatched || (err != nil) != tc.fail {
				t.Fatalf("claims=%v ran=%v calls=%v err=%v", cl.claims, ran, calls, err)
			}
			if (len(cl.failures) == 1) != tc.fail {
				t.Fatalf("failure reports=%v", cl.failures)
			}
		})
	}
}
