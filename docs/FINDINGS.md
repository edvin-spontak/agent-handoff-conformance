# Findings

Places in the pinned AHP v1 specification (commit `9c53aa5`) where two careful implementations
can disagree. They came up while building the reference receiver and sender. I am an implementer
with questions and suggestions, not a reviewer of the design, and I may be missing context from
the DeepJudge product the specification was extracted from.

## How each finding was checked

The reference receiver can be switched between two readings of each rule (`receiver/faults.py`,
`VARIANTS`). For every finding, `ahp-conformance meta` ran the complete receiver suite against
both readings and checked three things:

* neither reading produces a FAIL or an ERROR, so both pass every MUST test;
* the test named in the finding shows a different result for the two readings;
* the result is recorded in `docs/results/meta.md`, which is generated.

So each finding rests on a running implementation of both behaviours, not only on reading.

Each finding is compared with the three open issues of the specification repository (#1 signed
URL retry, #2 permission changes after transfer, #3 sender should keep the request body).

---

## F1. Retries that are "semantically unchanged" but not byte-identical

**Sections 11.1 and 11.3.** 11.1 asks the sender to keep the
"JSON body semantically unchanged across those retries". 11.3 says the fingerprint MUST cover
"the complete handoff JSON body" and adds: "An implementation may hash canonical JSON or compare a
validated semantic representation."

**Smallest request.** Send a transfer whose message `content` is an array. Retry with the same
`Idempotency-Key`, and change only one thing: write the `content` of the first message as a single
block object instead of an array of one block.

**Two readings, both passing every MUST test** (test R-IDEM-07, setting `fingerprint_mode`):

| Retry differs only by | Semantic comparison (default) | Canonical JSON hash |
| --- | --- | --- |
| key order and whitespace | same request, stored result | same request, stored result |
| `content` single block instead of array | same request, stored result | `409 Conflict` |
| an extra unknown member | same request, stored result | `409 Conflict` |
| resources in another order | same request, stored result | `409 Conflict` |
| an optional `null` member left out | same request, stored result | `409 Conflict` |

Each of these differences is allowed elsewhere in the specification. 8.5 says a receiver MUST
accept both `content` forms, 5.2 says unknown members MUST be ignored, and 8.6 says resource order
has no protocol meaning. A conforming sender that rebuilds its request, for example after a
restart, can therefore produce such a retry, and a conforming receiver may answer it with 409.

**Relation to the open issues.** Issue #1 already describes that the two fingerprint strategies
named in 11.3 give opposite answers, in the case of a re-signed URL. F1 shows the same split
without any signed URL, from rules in 5.2, 8.5 and 8.6. It extends #1 and is not a new question.
Issue #3 (keep the request body) would avoid most of it: a sender that resends the stored bytes
never produces these variants.

**Suggested wording, one of:**

* 11.1: "keep the endpoint, handoff headers, target authorization identity, and JSON body
  byte-for-byte unchanged across those retries", together with the change proposed in #3; or
* 11.3: "The fingerprint MUST be computed over the validated package, after normalizing `content`
  to an array, removing unrecognized members and treating absent optional members as `null`.
  Resource order MUST NOT affect the fingerprint."

---

## F2. "Canonical textual UUID" is not defined

**Section 8.2.** "The value MUST be a canonical textual UUID, for example a randomly generated
UUID v4." RFC 9562 does not define a canonical text form. Its section 4 allows the hexadecimal
digits to be "all uppercase, all lowercase, or mixed case".

**Smallest request.** Send a transfer with the key `2e6e1ec5-...` and retry it with the same key
in uppercase.

**Two readings, both passing every MUST test** (test R-IDEM-08, setting `key_case`):

* lowercase and uppercase are the same UUID, so the retry gets the stored result (default);
* only lowercase is canonical, so the retry is rejected with `400`.

A third behaviour is possible but not implemented as a setting here: accept any case but compare
the strings exactly, so that the retry becomes a second transfer. Because RFC 9562 allows either
case, a sender that sends uppercase keys is not doing anything wrong.

**Relation to the open issues.** None.

**Suggested wording.** "The value MUST be a UUID in the lowercase hexadecimal form of RFC 9562
Section 4. Receivers MUST compare keys case-insensitively." Alternatively, state that senders
MUST send lowercase and receivers MUST reject other forms with 400.

---

## F3. Client origin: exact serialization or normalization?

**Section 8.2.** "The value MUST be an RFC 6454 ASCII-serialized HTTPS origin." In the same
paragraph: "The receiver MUST normalize and compare origins structurally rather than using an
unsafe prefix match." An RFC 6454 serialization has a lowercase host and omits the default port.

**Smallest request.** A client configured as `https://alpha.example` sends
`Handoff-Client-Origin: https://alpha.example:443`, or `https://ALPHA.example`.

**Two readings, both passing every MUST test** (test R-ID-10, setting `origin_spelling`):

* normalize to `https://alpha.example`, compare structurally, accept (default);
* the value is not an ASCII serialization, so reject it with `400`.

The part of the sentence about prefix matches is not in doubt, and it is tested at MUST level:
an origin that only starts with the configured one, such as `https://alpha.example.attacker.example`
or `https://alpha.example@attacker.example`, has to be rejected (test R-ID-11).

**Relation to the open issues.** None.

**Suggested wording.** "A receiver MUST reject a value that is not in RFC 6454 ASCII
serialization with 400" or "A receiver MUST normalize the value (lowercase scheme and host,
default port removed) before comparing it with configured origins."

---

## F4. When is a remote representation "required"?

**Section 8.6.** "The receiver MUST fail the whole handoff if a required remote representation
cannot be fetched or validated." The same section says a receiver "MAY use one or both
representations according to its needs, but MUST keep them associated as one resource." It does
not say which representations are required.

**Smallest request.** One resource with an inline `text` representation and a `remote` `blob`
whose URL answers 404.

**Two readings, both passing every MUST test** (test R-REM-12, setting `representation_failure`):

* every representation in the request is required, so the whole transfer fails with `502`
  (default);
* the resource is still usable through its text, so the failed blob is dropped and the
  transfer succeeds with `200`.

**Relation to the open issues.** It touches #1, where a signed blob URL can expire before a retry.
Under the second reading a transfer could survive a failed blob when text is also present. The
question here is more general: which fetch failures are fatal at all.

**Suggested wording.** "Every representation present in a resource is required" or "A resource
is usable when at least one of its representations was materialized; the receiver MUST NOT
present a failed representation as available."

---

## F5. Equal thread ID from another deployment: new task or 409?

**Sections 14 and 12.** 14: "Equal thread strings from different users or deployments MUST NOT
merge conversations." The status table in 12 (RECOMMENDED) lists `409 Conflict` for
"Same idempotency key with a different request, wrong return deployment, or incompatible thread
ownership." The specification does not define "wrong return deployment" or "incompatible thread
ownership" anywhere else.

**Smallest request.** Client deployment X sends thread `T` for user A. Then client deployment Y,
also configured for user A, sends thread `T` with a new key.

**Two readings, both passing every MUST test** (test R-ISO-04, setting `foreign_thread`):

* thread IDs are scoped per integration, so Y gets a separate task (`200`) (default);
* `T` already belongs to another integration, so Y gets `409`.

Both keep the conversations apart, as 14 requires. A sender cannot tell in advance which answer
it will get, and the answer uses the same status as the idempotency conflict of 11.3.

**Relation to the open issues.** None.

**Suggested wording.** Define the two conditions in section 14, for example: "When a transfer
carries a thread ID that this receiver previously sent to a different deployment, the receiver
MUST answer 409 with the problem type ..." or remove them from the table if equal thread IDs from
other integrations always start separate tasks.

---

## F6. A resource name made only of spaces

**Sections 8.6 and 8.4.** 8.6: "`name` is REQUIRED and MUST be a non-empty display name." For the
objective, 8.4 is more precise: "It MUST be a non-empty JSON string after trimming surrounding
whitespace."

**Smallest request.** One inline resource with `"name": "   "`.

**Two readings, both passing every MUST test** (test R-RES-09, setting `whitespace_names`):

* treat it like the objective and reject it with `422` (default);
* accept it, because `"   "` is a non-empty string.

This is minor. A strict receiver will reject transfers from a lenient sender, for example when a
file name is blank in the source product.

**Relation to the open issues.** None.

**Suggested wording.** Add "after trimming surrounding whitespace" to the `name` rule, or say
explicitly that whitespace-only names are valid.

---

## F7. Does a receiver have to reject a request that breaks a rule for a value?

**Sections 2, 8 and 12.** Section 8 says what a valid request looks like, for example in 8.2:
"The value MUST be 1 to 255 visible ASCII characters and MUST NOT contain whitespace or control
characters." In a few places the specification also says what the receiver must do with an
invalid request: it MUST reject an unknown `type` (5.2), a content block it cannot process (8.5)
and a confused-deputy attempt (13.2), and it MUST answer 409 to a reused key with a different
request (11.3). For all other rules it says nothing about the receiver. Section 2 states the
general case: "A receiver MAY accept input beyond the requirements in this specification, but a
sender cannot rely on such extensions without bilateral agreement." The status codes for invalid
requests in 12 are introduced with "The following mapping is RECOMMENDED". The examples document
is explanatory, and it expects a strict receiver: its test matrix says "Whole transfer rejected."
for "Inline blob with invalid base64".

**Smallest request.** A valid transfer whose `Handoff-Thread-Id` has 256 characters, one more
than 8.2 allows. Or: an `inline_blob` whose base64 data lacks its `=` padding.

**Two readings, both passing every MUST test** (tests R-HDR-01 and R-RES-10, setting
`input_leniency`):

* strict: reject both, with the codes the table in 12 recommends (default);
* lenient: accept both as an extension under section 2, and decode the base64 correctly.

A sender that was only tested against a lenient receiver can send requests that a strict receiver
rejects. For an implementer the open question is which checks are mandatory.

**What this kit does.** It reports the acceptance of such a request as WARN, never as FAIL. It
uses FAIL only where rejection is required by the specification or by an RFC it references:

* base64 with characters outside the alphabet (test R-RES-03), because RFC 4648 section 3.3 says
  "Implementations MUST reject the encoded data if it contains characters outside the base
  alphabet when interpreting base-encoded data, unless the specification referring to this
  document explicitly states otherwise", and 8.6 does not state otherwise;
* a request without `Idempotency-Key` (test R-HDR-04), because 5.2 says "Extensions MUST NOT
  weaken authentication, authorization, user consent, idempotency, origin validation, or
  resource-fetching requirements";
* a client ID or origin that is not the configured one, however it is written (tests R-ID-09 and
  R-ID-11), because of the binding rules in 6 and 13.2.

F2, F3 and F6 are places where the rule for the value is itself unclear. F7 is about what follows
when the rule is clear and the request breaks it.

**Relation to the open issues.** None.

**Suggested wording, one of:**

* "A receiver MUST reject a request that violates a requirement of sections 8.2 to 8.7, unless
  both parties have agreed on that extension."; or
* keep the freedom of section 2 and say next to the test matrix that it describes the
  RECOMMENDED strict behaviour.

---

## How AMBIGUOUS results relate to the findings

A run against the reference reports 13 results as AMBIGUOUS. Eleven of them are the tests of F1
to F6. Two record a freedom the specification gives on purpose, or a case that only arises with a
faulty sender:

| Test | Results | Why |
| --- | ---: | --- |
| R-IDEM-07 | 5 | F1 |
| R-IDEM-08 | 1 | F2 |
| R-ID-10 | 2 | F3 |
| R-REM-12 | 1 | F4 |
| R-ISO-04 | 1 | F5 |
| R-RES-09 | 1 | F6 |
| R-REM-03 | 1 | Not a finding. 8.6 allows a receiver to follow a redirect after re-checking it; refusing every redirect is stricter and also fine. |
| R-IDEM-09 | 1 | Not a finding. See "Same key after a failed attempt" below. |

The tests of F7 report PASS for a strict receiver and WARN for a lenient one.

## Checked and not reported

These questions came up while building the kit. On a closer look they did not hold up as
findings, or they are already covered elsewhere.

* **"the same effective redirect URL" (9).** The reference returns byte-identical URLs. The word
  "effective" seems deliberate, and no interoperability problem followed from it.
* **Status code for remote content from a disallowed origin.** The table in 12 is only
  RECOMMENDED, and `422` ("has a resource that cannot be processed") fits. A different 4xx is
  reported as WARN, not as a finding.
* **"Rejected before resource fetching" (examples, test matrix).** This is observable from outside
  with a logging resource server (R-REM-11), so it is not a gap in the specification.
* **Same key after a failed attempt.** An unchanged retry after a transient failure is processed
  again, which fits 10 ("A failed handoff MUST NOT leave a successful idempotency result") and
  11.5. A changed body under the same key is a sender error under 11.5, and what a receiver then
  does only matters for faulty senders. The comment on issue #1 shows this case (R-IDEM-09 records
  the behaviour).
* **A receiver that keeps a reference to remote content (8.6).** "Before returning success, the
  receiver MUST validate and either materialize the remote representation or create a durable,
  authorized reference". What "validate" covers for a receiver that does not download (only the
  URL and its origin, or also the content) is not spelled out. The reference receiver always
  downloads, so there are no two running readings to compare, and this stays a note. The suite
  reports NOT-OBSERVABLE where a check would need a download (see `TESTING_A_RECEIVER.md`).
* **Request body persistence (15).** This is issue #3. The reference sender keeps the exact body
  and resends it after a restart (S-OUTBOX-01).
* **Obligations that cannot be checked from outside.** For example: durability before `200`,
  24-hour retention, logs, prompt construction and open redirects. They are listed with reasons as
  N-01 to N-10 in every report and as "not observable" in `docs/COVERAGE.md`.
