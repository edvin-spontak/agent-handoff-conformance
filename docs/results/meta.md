# Meta-test

Deliberate defects caught by the suite: **16 of 16**.
Alternative readings that pass every MUST test: **6 of 6**.

## Deliberate defects

| Defect | What it breaks | Expected FAIL | Caught | Tests that failed |
| --- | --- | --- | --- | --- |
| `ignore-idempotency` | processes every request as new, even with a known idempotency key | R-IDEM-01, R-IDEM-02, R-IDEM-03 | yes | 12 |
| `no-conflict-check` | returns the stored result for a reused key even when the request differs (no 409) | R-IDEM-04, R-IDEM-05, R-IDEM-06 | yes | 3 |
| `unscoped-keys` | does not scope idempotency keys by user and credential | R-ISO-02, R-ISO-03 | yes | 2 |
| `shared-threads` | looks threads up without the user, so equal thread IDs of different users merge | R-ISO-01 | yes | 3 |
| `client-id-only-binding` | compares only Handoff-Client-Id with the credential, not the origin | R-ID-04, R-ID-07 | yes | 2 |
| `http-redirect-url` | returns an http:// redirect URL | R-MIN-01 | yes | 32 |
| `partial-resources` | drops a remote resource that cannot be fetched and stores the rest | R-REM-10 | yes | 7 |
| `unchecked-redirects` | follows resource redirects without re-checking origin and address | R-REM-04, R-REM-05 | yes | 2 |
| `lenient-base64` | accepts inline base64 that breaks RFC 4648 section 4 | R-RES-03 | yes | 9 |
| `accept-unsupported-blocks` | answers 200 for MCP blocks it does not support | R-MCP-01 | yes | 4 |
| `forward-sender-token` | forwards the sender's bearer token to the resource host | R-REM-01 | yes | 1 |
| `no-size-limit` | reads remote resources without a size limit | R-REM-08 | yes | 1 |
| `leaky-errors` | repeats transferred content in error responses | R-ERR-01 | yes | 1 |
| `sender-new-key-on-retry` | uses a new idempotency key for each retry | S-RETRY-01 | yes | 2 |
| `sender-trusts-any-redirect` | accepts a redirect URL on any HTTPS origin | S-RED-01 | yes | 1 |
| `sender-accepts-foreign-endpoint` | uses a discovered endpoint on any origin | S-DISC-01 | yes | 1 |

## Alternative readings

| Setting | Default | Alternative | Every MUST test passes | Behaviour (default, then alternative) |
| --- | --- | --- | --- | --- |
| `fingerprint_mode` | semantic | canonical-json | yes | R-IDEM-07[key-order-and-whitespace]: treated as the same request: original result returned<br>R-IDEM-07[content-single-instead-of-array]: treated as the same request: original result returned<br>R-IDEM-07[added-unknown-member]: treated as the same request: original result returned<br>R-IDEM-07[resources-reordered]: treated as the same request: original result returned<br>R-IDEM-07[null-member-omitted]: treated as the same request: original result returned<br>**alternative:**<br>R-IDEM-07[key-order-and-whitespace]: treated as the same request: original result returned<br>R-IDEM-07[content-single-instead-of-array]: treated as a different request: 409<br>R-IDEM-07[added-unknown-member]: treated as a different request: 409<br>R-IDEM-07[resources-reordered]: treated as a different request: 409<br>R-IDEM-07[null-member-omitted]: treated as a different request: 409 |
| `key_case` | normalize | strict | yes | R-IDEM-08: uppercase UUID treated as the same key: original result returned<br>**alternative:**<br>R-IDEM-08: uppercase UUID rejected as not canonical: 400 |
| `origin_spelling` | normalize | strict | yes | R-ID-10[default-port]: 'default-port' spelling normalized and accepted (200)<br>R-ID-10[uppercase-host]: 'uppercase-host' spelling normalized and accepted (200)<br>**alternative:**<br>R-ID-10[default-port]: 'default-port' spelling rejected as not an RFC 6454 serialization (400)<br>R-ID-10[uppercase-host]: 'uppercase-host' spelling rejected as not an RFC 6454 serialization (400) |
| `representation_failure` | reject | keep-valid | yes | R-REM-12: the whole transfer was rejected (502)<br>**alternative:**<br>R-REM-12: the failed blob was dropped and the text representation kept (200) |
| `whitespace_names` | reject | accept | yes | R-RES-09: a whitespace-only name was rejected as empty (422)<br>**alternative:**<br>R-RES-09: a whitespace-only name was accepted (it is a non-empty string) |
| `foreign_thread` | separate | conflict | yes | R-ISO-04: the thread ID already used by another deployment got a separate task (200)<br>**alternative:**<br>R-ISO-04: the thread ID already used by another deployment was refused with 409 |
