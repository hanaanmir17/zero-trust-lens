# Zero Trust Lens

Zero Trust Lens is a defensive policy-analysis tool that answers a deceptively simple question: **who can reach what, and why?**

It reads a small JSON model of identities, services and access rules, then highlights broad permissions, denied paths and policy relationships in a form that is easier to review than a wall of firewall rules.

## What it does

- Evaluates identity-to-service reachability
- Supports role, device-trust and network-zone conditions
- Flags wildcard rules and broad access
- Flags rules that open a `restricted` tier service to untrusted devices
- Explains which rule allowed or denied a path
- Produces a matrix that can be exported as JSON
- Written in Go with no third-party dependencies

## Run

```bash
go run . -policy sample_policy.json
```

## Test

```bash
go test ./...
```

## Example question

Can a contractor on an unmanaged device reach the finance API? If the answer is yes, Zero Trust Lens shows the exact rule responsible so it can be reviewed.

## Design

```mermaid
graph LR
  Policy[Policy JSON] --> Parser
  Parser --> Evaluator
  Evaluator --> Matrix[Reachability Matrix]
  Evaluator --> Findings[Risk Findings]
  Matrix --> Report
  Findings --> Report
```

## Scope

This is a configuration-review and training project. It does not bypass authentication or attack any live system.

## Author

Hanaan Mir — `hanaanmir17`
