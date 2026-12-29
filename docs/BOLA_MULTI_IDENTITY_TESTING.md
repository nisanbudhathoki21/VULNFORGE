# Multi-identity BOLA testing without OpenAPI

VulnForge's authorization verifier accepts researcher-supplied endpoint and ownership fixtures. An OpenAPI document is not required. Runtime route discovery can suggest candidate paths, but it never invents object identifiers or identity relationships.

## Synthetic lab configuration

Add to the scan authorization/config JSON. Replace only with synthetic test identities and objects that you control.

```json
{
  "identities": {
    "owner": {"headers": {"X-Lab-User": "alice"}},
    "viewer": {"headers": {"X-Lab-User": "bob"}},
    "auditor": {"headers": {"X-Lab-User": "carol"}}
  },
  "authorization_tests": [
    {
      "url": "/api/orders/order-owned-by-alice",
      "owner_identity": "owner",
      "other_identities": ["viewer", "auditor"],
      "owner_field": "owner_id",
      "owner_value": "alice",
      "sensitive_fields": ["email", "shipping_address"],
      "identity_assertion": {
        "header": "X-Lab-User",
        "owner_value": "alice",
        "other_values": {"viewer": "bob", "auditor": "carol"}
      }
    }
  ]
}
```

## Verification contract

For each configured non-owner identity, the verifier performs:
1. one owner baseline GET;
2. one non-owner GET;
3. a repeated non-owner GET.

It confirms BOLA only when the owner and non-owner identity response headers match the declared identities, the owner-bound field matches the researcher-declared owner, all configured protected fields are present, and the protected values match the owner baseline on repeated non-owner reads. Otherwise it remains a candidate or incomplete result.

All requests use the central Requester and its scope, method, rate, budget, expiry and emergency-stop gates. Only GET is used. The test does not substitute arbitrary IDs, mutate data, or attempt to infer ownership from route names.

## Privacy

The three BOLA exchange modules force request and response bodies to be omitted from both live and final Store persistence. Evidence retains exchange IDs, status, hashes and the verification decision; raw bodies are used only in memory for the comparison. Check the persisted SQLite database and exported report during qualification.

## Limits

- Supply only synthetic accounts and objects for which you have explicit permission.
- owner_field and sensitive_fields are application-specific; incorrect assertions can invalidate the result.
- A configured URL is required. A discovered route is not enough to establish object ownership.
- The verifier covers this configured read path only; it does not prove all authorization behavior is correct.
