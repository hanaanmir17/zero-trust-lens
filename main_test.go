package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func loadSample(t *testing.T) Policy {
	t.Helper()
	data, err := os.ReadFile("sample_policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var policy Policy
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestFindingsDeviceTrustOnRestrictedServices(t *testing.T) {
	services := []Service{
		{Name: "payroll-db", Tier: "restricted"},
		{Name: "wiki", Tier: "internal"},
	}
	tests := []struct {
		name string
		rule Rule
		want int
	}{
		{"restricted service without device trust", Rule{Effect: "allow", Services: []string{"payroll-db"}}, 1},
		{"wildcard covers restricted service", Rule{Effect: "allow", Services: []string{"*"}}, 1},
		{"device trust required", Rule{Effect: "allow", Services: []string{"payroll-db"}, RequireTrusted: true}, 0},
		{"internal service", Rule{Effect: "allow", Services: []string{"wiki"}}, 0},
		{"deny rule", Rule{Effect: "deny", Services: []string{"payroll-db"}}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.rule.Name = "test-rule"
			tt.rule.Roles = []string{"employee"}
			got := findings(Policy{Services: services, Rules: []Rule{tt.rule}})
			if len(got) != tt.want {
				t.Fatalf("got %d findings %q, want %d", len(got), got, tt.want)
			}
			if tt.want == 1 && !strings.Contains(got[0], "payroll-db") {
				t.Errorf("finding %q does not name the service", got[0])
			}
		})
	}
}

func TestSamplePolicyHasNoFindings(t *testing.T) {
	if got := findings(loadSample(t)); len(got) != 0 {
		t.Errorf("unexpected findings: %q", got)
	}
}

func TestEvaluateSamplePolicy(t *testing.T) {
	policy := loadSample(t)
	identities := map[string]Identity{}
	for _, identity := range policy.Identities {
		identities[identity.Name] = identity
	}
	tests := []struct {
		identity, service string
		allowed           bool
		rule              string
	}{
		{"Nina", "finance-api", true, "finance-team-api"},
		{"Rohan", "finance-api", false, "block-contractors-finance"},
		{"Maya", "finance-api", false, "default-deny"},
		{"Rohan", "support-portal", true, "support-access"},
	}
	for _, tt := range tests {
		t.Run(tt.identity+" to "+tt.service, func(t *testing.T) {
			got := evaluate(policy, identities[tt.identity], Service{Name: tt.service})
			if got.Allowed != tt.allowed || got.Rule != tt.rule {
				t.Errorf("got allowed=%v rule=%q, want allowed=%v rule=%q", got.Allowed, got.Rule, tt.allowed, tt.rule)
			}
		})
	}
}

func TestDenyOverridesEarlierAllow(t *testing.T) {
	policy := Policy{Rules: []Rule{
		{Name: "allow-all", Effect: "allow", Roles: []string{"*"}, Services: []string{"*"}},
		{Name: "deny-guests", Effect: "deny", Roles: []string{"guest"}, Services: []string{"*"}},
	}}
	got := evaluate(policy, Identity{Role: "guest"}, Service{Name: "wiki"})
	if got.Allowed || got.Rule != "deny-guests" {
		t.Errorf("got %+v, want deny by deny-guests", got)
	}
}
