# Testing your own receiver

The receiver suite talks to a receiver only over HTTPS. It needs a TOML file that describes the
receiver and the identities the suite may use. Start from `examples/target.example.toml`.

```
ahp-conformance run --config target.toml --out my-report
```

Use a test deployment. The suite creates continuations, and some checks compare global counters
before and after a request, so other traffic during the run can cause false results.

## What the receiver needs before the run

| For | Configure at the receiver |
| --- | --- |
| every test | One credential for a test user A that may assert the client ID and client origin from `[client]`. |
| isolation between users (R-ISO-01 to 03) | A second credential for the same client and another user: `[user_b]`. |
| confused-deputy and deployment tests (R-ID-06, R-ID-07, R-ISO-04, R-ISO-05) | A credential for user A that belongs to another client ID and origin: `[second_client]`. |
| the expired-credential row of the test matrix | A token that has expired: `[expired_credential]`. Without it the suite uses a random invalid token. |
| the limits for size and time (R-BODY-07, R-REM-07, R-REM-08) | Nothing. Declare the receiver's documented limits under `[limits]`, see below. |
| remote resources (R-REM-01 to 14) | See below. |

Tests whose section is missing in the file are reported as SKIP with the reason.

## How results are judged

| Result | Meaning |
| --- | --- |
| PASS | The requirement held. |
| FAIL | A MUST was violated. Only tests at MUST level can fail. |
| WARN | A SHOULD or RECOMMENDED was not met. |
| SKIP | The file does not declare what the test needs. |
| NOT-OBSERVABLE | Cannot be checked from outside. The reason is recorded. |
| AMBIGUOUS | The specification allows more than one result. The report records what the receiver did. |
| ERROR | The test could not run, for example because the receiver was unreachable. Not a verdict. |

Two rules matter when you read a report:

* **A request that should not succeed.** If the specification says the receiver MUST reject it
  (missing or wrong credentials, a client ID or origin that is not the configured one, a reused
  key with another request, an unsupported content block, unsafe remote content), accepting it is
  FAIL. If the request only breaks a rule for a value (a thread ID that is too long, a missing
  member, base64 without padding), accepting it is WARN, because section 2 lets a receiver accept
  more than the specification requires. See finding F7 in `FINDINGS.md`.
* **Status codes.** The table in section 12 is RECOMMENDED. Another 4xx code than the recommended
  one is WARN. Three codes are MUST: 200 on success (9), 409 for a reused key with a different
  request (11.3) and 422 for a content block the receiver cannot process (8.5).

## The optional inspection endpoint

HTTP responses do not show how many continuations exist or whether a rejected request left
something behind. If the receiver offers a test-only endpoint, name it as `inspection_url`. Without
it those checks are judged from responses only, and the report says so.

Request: `GET <inspection_url>` with the same bearer token as the handoff, and optionally
`?thread_id=<Handoff-Thread-Id>`.

Response, `application/json`:

```json
{
  "totals": {"threads": 3, "handoffs": 4, "resources": 2, "idempotency_records": 4},
  "thread": {
    "continuation_id": "opaque",
    "handoffs": [
      {
        "objective_sha256": "<hex>",
        "messages": [{"role": "user", "text_sha256": "<hex>"}],
        "resources": [
          {"name": "notes.txt", "blob_mime": null, "blob_sha256": null,
           "text_mime": "text/plain; charset=utf-8", "text_sha256": "<hex>"}
        ]
      }
    ]
  }
}
```

* `totals` counts everything the receiver has stored, for all users. The suite only compares it
  before and after a request. Any keys work as long as a stored thread, transfer, resource or
  successful idempotency result changes at least one of them.
* `thread` describes the caller's own thread with that thread ID, or is `null` if there is none.
  The caller is the user, client ID and client origin behind the token.
* `handoffs` lists the received transfers of the thread in order.
* `text_sha256` of a message is the SHA-256 of the UTF-8 text of its text blocks, joined with a
  line feed. `blob_sha256` is over the decoded bytes, `text_sha256` of a resource over its text.
* A resource that came with a blob and a text may report only one of them, because 8.6 lets a
  receiver use one or both. A representation the receiver did not keep is `null`.
* After a transfer got `200`, `thread` must show it. A successful transfer that is not visible
  there is reported as FAIL (section 10: success must not race ahead of durable state).

The endpoint exists for tests. Do not enable it in production. The reference receiver only offers
it when `inspection_endpoint = true`.

## Remote resources

The tests for section 8.6 need servers that the receiver fetches from, and servers that it must
never contact. The kit starts four of them on `127.0.0.1` for the duration of the run. This works
when the receiver runs on the same machine. For a receiver elsewhere, leave `remote_resources`
off; those tests are then skipped.

1. Create the kit's test CA once: `ahp dev-ca kit-tls`.
2. Configure the receiver:
   * allow `https://127.0.0.1:<resource_port>` as a resource origin for the test client, with an
     explicit exception for loopback addresses (8.6 allows that only when it is "explicitly
     required and allowlisted");
   * give it a credential for that origin and put the same value into the environment variable
     named by `token_env`;
   * make it trust `kit-tls/ca.pem` for fetching;
   * do not allow the foreign, internal and plain origins.
3. Optional, for R-REM-05 (second variant) and R-REM-06: also allow
   `https://localhost:<resource_port>`, this time without the loopback exception, and set
   `alias_host = "localhost"`. A correct receiver then refuses that origin because it resolves to
   an internal address.
4. Fill in `[resources]` and set `remote_resources = true`.

`tests/integration/test_separate_process.py` does exactly this with the reference receiver as a
separate process and is a complete working example.

### A receiver that keeps a reference instead of downloading

Section 8.6 gives a receiver two ways to handle remote content before it answers: "materialize the
remote representation or create a durable, authorized reference". Materialization is RECOMMENDED.
The suite tells the two apart from the log of its resource server:

* A receiver that downloads first shows by a rejection that it refuses a bad resource (wrong
  origin, redirect to an internal address, timeout, too large, missing). If it requested the
  content and then accepted the transfer, the result is FAIL.
* A receiver that answers `200` without a download gets NOT-OBSERVABLE for those checks. What it
  does with the URL later is outside a test run. R-REM-01 reports WARN, because the recommended
  materialization did not happen.
* A request to one of the three trap servers is FAIL in both cases.

## Limits the suite needs to know

Section 8.7 requires a receiver to document its operational limits. Three checks compare the
receiver with its own numbers. Without a number the suite cannot tell "above the limit" from
"allowed", and it does not guess.

| Key under `[limits]` | Check | Without the key |
| --- | --- | --- |
| `max_decoded_bytes_per_resource` | R-BODY-07 sends an inline blob one byte above it. Accepting it is FAIL. | SKIP |
| `max_remote_bytes_per_resource` | R-REM-08 serves a response of `large_mib` MiB. Accepting it is FAIL when the limit is lower. Set `large_mib` to at least twice the limit. | accepting is NOT-OBSERVABLE |
| `remote_fetch_timeout_seconds` | R-REM-07 serves a response that never ends, one byte every quarter second. The suite waits this long plus 10 seconds, and at least `timeout_seconds`. No answer by then is FAIL. | no answer is NOT-OBSERVABLE |

A rejection is PASS with or without the keys.

## Testing a sender

The sender suite needs code that makes your sender hand off one task. Implement the three members
of `SenderAdapter` in `src/ahp_kit/conformance/sender_adapter.py`:

* `send(discovery_origin, token)` hands a synthetic task to the receiver at that origin and
  returns whether the sender considered it successful and which URL it would present;
* `crash_after_first_attempt_then_resume(...)` simulates a restart during an unknown outcome
  (optional, set `supports_restart = False` to skip it);
* `name` appears in the report.

`ReferenceSenderAdapter` is the example. The suite starts a receiver that misbehaves on purpose
and passes its origin to the adapter. Running the sender suite against your adapter currently
needs a few lines of Python (`run_suite(None, sender=SenderContext(adapter, fault, token))`);
there is no command line option for it yet.
