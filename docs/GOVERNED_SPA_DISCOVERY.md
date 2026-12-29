# Governed live SPA discovery

This increment adds an opt-in Playwright discovery stage to the main assessment pipeline.

## Enablement
Add to the existing auth/config JSON:
```json
{
  "browser_discovery": {
    "enabled": true,
    "max_requests": 30,
    "max_pages": 2,
    "settle_ms": 700,
    "paths": ["/dashboard", "/settings"],
    "storage_state": "/absolute/path/to/owner-only-state.json"
  }
}
```
Then explicitly request active assessment and use an active-capable profile. Browser storage state must be owner-only on POSIX systems.

## Safety properties
- Playwright is optional; missing dependencies produce a clear non-execution status.
- Every browser HTTP request is intercepted and re-issued through the central Requester, which rechecks scope, authorization window, method policy, request budget, rate limit, TLS and emergency stop.
- Only same-origin GET/HEAD/OPTIONS are sent. Cross-origin requests, state-changing methods, downloads, binary assets and WebSockets are blocked.
- Request/response bodies are not persisted for the `browser-workflow` module by the Store policy; credentials in request headers are redacted.
- Runtime API routes are inventoried with method, normalized path, query parameter names and evidence IDs. Query values and response bodies are not copied into discovery metadata.
- Route candidates are observations, never findings. They do not automatically trigger BOLA or other active tests.

## Limitations
The browser visits only the configured paths; it does not click forms or auto-submit actions. It does not yet explore arbitrary client-side router state, service-worker behavior, GraphQL subscriptions, WebSockets, cross-origin API gateways or authenticated multi-tenant workflows. Chromium behavior is not a substitute for browser compatibility testing.

## Release gate
Run the real browser integration tests against the local SPA fixture, including positive and negative routes and a patched control. Then run the full test suite and an authorized staging pilot. No external target is authorized by this feature.

## Optional local source analysis
A local source tree can be supplied separately in the same auth/config JSON:
```json
{
  "source_analysis": {
    "enabled": true,
    "root": "/absolute/path/to/authorized/source",
    "max_files": 1000,
    "max_file_bytes": 1000000,
    "max_total_bytes": 50000000
  }
}
```
Only explicitly configured roots are read. The collector skips hidden, generated, vendor and dependency directories; it does not follow symlinks; it enforces file-count and byte limits. It records relative file paths, line numbers and route hints, not source contents. Static routes are inventory candidates, not proof of deployed endpoints or vulnerabilities.
