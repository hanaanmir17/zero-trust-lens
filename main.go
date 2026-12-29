package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
)

type Identity struct {
	Name         string `json:"name"`
	Role         string `json:"role"`
	DeviceTrusted bool   `json:"device_trusted"`
	Zone         string `json:"zone"`
}

type Service struct {
	Name string `json:"name"`
	Tier string `json:"tier"`
}

type Rule struct {
	Name          string   `json:"name"`
	Effect        string   `json:"effect"`
	Roles         []string `json:"roles"`
	Services      []string `json:"services"`
	Zones         []string `json:"zones"`
	RequireTrusted bool    `json:"require_trusted_device"`
}

type Policy struct {
	Identities []Identity `json:"identities"`
	Services   []Service  `json:"services"`
	Rules      []Rule     `json:"rules"`
}

type Decision struct {
	Identity string `json:"identity"`
	Service  string `json:"service"`
	Allowed  bool   `json:"allowed"`
	Rule     string `json:"rule"`
	Reason   string `json:"reason"`
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == "*" || strings.EqualFold(value, target) {
			return true
		}
	}
	return false
}

func matches(rule Rule, identity Identity, service Service) bool {
	if !contains(rule.Roles, identity.Role) || !contains(rule.Services, service.Name) {
		return false
	}
	if len(rule.Zones) > 0 && !contains(rule.Zones, identity.Zone) {
		return false
	}
	if rule.RequireTrusted && !identity.DeviceTrusted {
		return false
	}
	return true
}

func evaluate(policy Policy, identity Identity, service Service) Decision {
	decision := Decision{Identity: identity.Name, Service: service.Name, Allowed: false, Rule: "default-deny", Reason: "no matching allow rule"}

	for _, rule := range policy.Rules {
		if !matches(rule, identity, service) {
			continue
		}
		if strings.EqualFold(rule.Effect, "deny") {
			return Decision{identity.Name, service.Name, false, rule.Name, "explicit deny"}
		}
		if strings.EqualFold(rule.Effect, "allow") {
			decision = Decision{identity.Name, service.Name, true, rule.Name, "matched allow rule"}
		}
	}
	return decision
}

func findings(policy Policy) []string {
	var out []string
	for _, rule := range policy.Rules {
		if contains(rule.Roles, "*") && contains(rule.Services, "*") && strings.EqualFold(rule.Effect, "allow") {
			out = append(out, fmt.Sprintf("rule %q allows every role to every service", rule.Name))
		}
		if strings.EqualFold(rule.Effect, "allow") && !rule.RequireTrusted {
			for _, service := range policy.Services {
				if strings.EqualFold(service.Tier, "restricted") && contains(rule.Services, service.Name) {
					out = append(out, fmt.Sprintf("rule %q allows %s access without requiring a trusted device", rule.Name, service.Name))
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func main() {
	path := flag.String("policy", "sample_policy.json", "path to policy JSON")
	flag.Parse()

	data, err := os.ReadFile(*path)
	if err != nil {
		panic(err)
	}

	var policy Policy
	if err := json.Unmarshal(data, &policy); err != nil {
		panic(err)
	}

	var decisions []Decision
	for _, identity := range policy.Identities {
		for _, service := range policy.Services {
			decisions = append(decisions, evaluate(policy, identity, service))
		}
	}

	report := map[string]any{
		"decisions": decisions,
		"findings":  findings(policy),
	}
	encoded, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(encoded))
}
