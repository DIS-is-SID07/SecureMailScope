# SecureMailScope technical accuracy audit — first revision

This is an educational domain-configuration posture checker. Its score is a project-defined posture index, not a probability of compromise or a guarantee that email is safe.

## Corrections made in this revision

1. **DMARC `pct` removed from scoring.** The current DMARC specification is RFC 9989 (May 2026). IANA now lists `pct` as historic, referencing the older RFC 7489. A modern scoring rubric should not award or subtract points based on this legacy sampling tag.
2. **Unsuccessful DKIM selector guesses now produce `unknown`.** DKIM selectors are chosen by the domain's signing service. Failing to find a key at a small guessed list of selectors does not prove that the domain does not use DKIM. The project no longer awards partial DKIM points for that inconclusive result.
3. **Evidence coverage terminology.** The previous `confidence` number is the fraction of configured check weight that could be evaluated. It is not statistical confidence. The report now also exposes `evidence_coverage` and the dashboard labels it accordingly; the old `confidence` key remains for compatibility.
4. **Training-data generator updated.** Synthetic examples now represent missed DKIM selector discovery as an unknown value rather than a special DKIM failure/partial-success category.
5. **ML no longer overwrites the official score.** The transparent rule score remains authoritative. The Random Forest output is displayed separately as an experimental estimate because its labels are derived from the same rules and are not independent real-world security labels.

## Important issues still to fix

- **SPF:** The current parser is a simplified record inspection, not a complete SPF evaluator. It does not fully validate syntax, multiple SPF records, recursive DNS mechanisms, macro expansion, void lookups, or message-specific evaluation. A domain-level scan cannot claim SPF pass/fail for an email without the connecting IP and relevant envelope identity.
- **DMARC:** The parser currently selects the first matching TXT record and does not comprehensively validate duplicate records, tag syntax, organizational-domain discovery, or all current RFC 9989 semantics. The `pct` field may remain in raw DNS evidence but is not scored.
- **DKIM:** The email analyzer now independently verifies each top-level DKIM signature using `dkimpy` and the public key at `s._domainkey.d`. DNS/key lookup errors are represented as unknown, not failed. The domain-posture scan still cannot infer all selectors from DNS alone, and the verifier does not independently validate SPF or DMARC. The receiver's Authentication-Results remains a separate receiver-reported signal.
- **MTA-STS:** The checker fetches the HTTPS policy but does not yet fully validate the `_mta-sts` TXT record, policy ID/version relationship, syntax, max-age, and MX patterns. Network errors should be distinguished from confirmed absence.
- **MX TLS:** Only the first two MX hosts are currently scanned. All MX hosts should be checked, and the report should distinguish unreachable from confirmed TLS failure.
- **DNSSEC:** Presence of DNSKEY records is only a signal. It is not proof that the DNSSEC chain validates.
- **DANE:** Presence of a TLSA record is not proof that DNSSEC validates the record or that the TLSA association matches the SMTP server certificate.
- **Weights and categories:** The weights and low/medium/high thresholds are project design choices, not values prescribed by the IETF. They need documented rationale and sensitivity testing. Do not present the score as a calibrated real-world risk probability.
- **ML:** Current synthetic labels are generated from the rule scorer. The model learns to approximate the rubric; it is not independently trained to predict breaches. The dashboard now keeps the rule engine authoritative and shows ML separately.

## Validation after this revision

- `pytest -q`: 33 tests passed.

## Standards references

- RFC 9989 — DMARC (May 2026): https://www.rfc-editor.org/rfc/rfc9989.html
- IANA DMARC tag registry — shows `pct` as historic: https://www.iana.org/assignments/dmarc-parameters
- RFC 7208 — SPF: https://www.rfc-editor.org/rfc/rfc7208.html
- RFC 6376 — DKIM: https://www.rfc-editor.org/rfc/rfc6376.html
- RFC 8461 — MTA-STS: https://www.rfc-editor.org/rfc/rfc8461.html
- RFC 8460 — SMTP TLS Reporting: https://www.rfc-editor.org/rfc/rfc8460.html
- RFC 7672 — DANE for SMTP: https://www.rfc-editor.org/rfc/rfc7672.html

## SPF revision 1 (RFC 7208-oriented static analysis)

The SPF posture check now:
- Detects multiple SPF TXT records and common syntax errors in mechanisms.
- Follows literal `include:` and `redirect=` targets recursively, with recursion-loop/depth protection.
- Uses the effective terminal `all` qualifier behind a redirect when no `all` mechanism exists in the parent record.
- Ignores `redirect` when an `all` mechanism is present, as required by RFC 7208.
- Estimates DNS-querying terms (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) and accounts for MX RR expansion; it marks the estimate incomplete when DNS fails or macro expansion prevents static resolution.
- Keeps DNS timeouts as unknown/incomplete evidence rather than treating them as a policy failure.

**Important limitation:** This is a domain-posture/static analyzer, not a full SPF `check_host()` implementation. A true SPF pass/fail decision for a message requires the connecting IP address and the relevant MAIL FROM/HELO identity, plus complete macro expansion and ordered mechanism evaluation. The lookup count is a conservative static estimate, not a simulation for a particular sending IP. The parser validates common syntax forms but is not a complete implementation of every RFC 7208 macro and ABNF edge case. SPF `ptr` is detected but not evaluated; RFC 7208 discourages publishing it. Void-lookup limits are not yet implemented.

SPF scoring now distinguishes an invalid record from a missing or permissive record. Since the SPF state vocabulary changed, any previously trained ML artifacts must be regenerated before relying on ML output.


## Reliability revision 2 (December 2026)

This revision focuses on avoiding false conclusions and improving evidence coverage:

- **MX coverage:** every published MX host is now checked for SMTP TLS and TLSA publication, instead of sampling only the first two.
- **MX discovery:** implements the implicit-MX fallback when no MX record exists but the domain has A/AAAA addresses, and recognizes an explicit null MX.
- **Partial MX reachability:** if one or more MX hosts time out and the known hosts look healthy, the aggregate TLS/certificate state remains unknown. A confirmed failure on any host remains reportable.
- **MTA-STS:** checks the `_mta-sts` discovery TXT record before fetching the HTTPS policy. DNS/HTTPS timeouts are unknown, missing discovery is missing, and a published but malformed policy is invalid. HTTP redirects are not followed. The parser follows RFC 8461's first-value rule for repeated non-`mx` policy fields.
- **DNSSEC wording:** the scan reports DNSKEY publication as a signal only; it does not claim to validate the DNSSEC chain.
- **DANE wording:** TLSA publication is not scored as successful DANE unless DNSSEC authentication and certificate association validation are available. This revision does not implement those validations, so published-but-unvalidated TLSA data remains unknown.
- **Assessment status:** any report with unverified checks is marked `incomplete`; the risk category is displayed as provisional. The score remains based only on checks that returned evidence.
- **Dashboard explanations:** DKIM selector discovery and outbound SMTP port 25 timeouts have separate explanations instead of attributing all unknowns to port 25.

### Remaining limitations

- DKIM is still selector-based DNS key discovery, not cryptographic verification of a message's DKIM signature. A real message header supplies the selector, but signature/body-hash verification is still future work.
- SPF is static policy analysis, not message-specific `check_host()` evaluation. A sending IP and MAIL FROM/HELO identity are required for an SPF pass/fail result.
- DNSSEC chain validation and DANE TLSA-to-certificate validation are not implemented.
- MTA-STS policy syntax is checked, but full sender-side policy caching, MX pattern matching against all live MX hosts, and enforcement behaviour are not simulated.
- TLS-RPT checks record publication, not successful report delivery.
- SMTP port 25 reachability depends on the scanning network. A timeout is unverified, not a failure.
- Weights and risk thresholds remain project-defined and are not calibrated probabilities of compromise.

### Tests

- `pytest -q`: 57 tests passed.
- `python -m py_compile *.py`: passed.

### Additional standards references

- RFC 8461 — MTA-STS: https://www.rfc-editor.org/rfc/rfc8461.html
- RFC 5321 — SMTP and implicit MX fallback: https://www.rfc-editor.org/rfc/rfc5321.html
- RFC 7505 — Null MX: https://www.rfc-editor.org/rfc/rfc7505.html
- RFC 7672 — DANE for SMTP: https://www.rfc-editor.org/rfc/rfc7672.html


## Independent DKIM verification update

- `email_analyzer.py` extracts `d=` and `s=` from each DKIM-Signature and resolves the corresponding TXT public key.
- `dkimpy` verifies the original raw message, including the signed headers and canonicalized body hash.
- Results distinguish pass, fail, unknown, malformed, not signed, and unavailable. DNS lookup failures are not treated as cryptographic failures.
- `Authentication-Results` is displayed separately; it is not accepted as the independent verification result.
- Automated tests use injected DNS/verifier functions to cover pass, fail, DNS-timeout/unknown, and unsigned cases without relying on internet access.

Remaining scope: verify a real signed `.eml` on a machine with `dkimpy` installed and DNS access; expand test coverage with a known-good signed fixture and a tampered-body fixture; consider strict DMARC alignment using the public suffix list rather than the project's approximate organizational-domain helper.

- `pytest -q`: 62 tests passed after the independent DKIM-verification update.
- `python -m py_compile *.py`: passed after the independent DKIM-verification update.


## Scoring revision 5 (2026-12-12)

The official rule-based posture index has been recalibrated to 100 points: SPF 20, SPF lookup reliability 5, DKIM 20, DMARC main-domain policy 21, DMARC subdomain policy 9, MTA-STS 20, and TLS-RPT 5. DMARC policy credit is 25% for `none`, 75% for `quarantine`, and 100% for `reject`; `sp=` inherits `p=` when absent. These weights are project-defined and are not an IETF-mandated security scale.

DNSKEY/TLSA publication signals are now zero-weight advanced diagnostics; MX TLS and certificate checks remain zero-weight diagnostics. Unknown scored checks remain excluded from the denominator and reduce evidence coverage. A perfect score with incomplete evidence must be presented as preliminary. The rule score remains authoritative; the ML models must be retrained after regenerating synthetic training data because the feature set and target rubric changed.


## Revision 5.2 (review fixes)

Found by an independent review of Revision 5.1 and fixed here, each with a regression test in `test_fixes.py`
(10 of the 17 tests fail on the unpatched 5.1 code):

1. **DKIM body tampering was reported as "unknown".** dkimpy raises an exception for a body-hash mismatch, and every
   exception was treated as inconclusive. A body-hash mismatch after a successful key lookup is now a **fail**
   ("altered after signing"). DNS errors, malformed tags and other exceptions remain **unknown**. Verified with a
   real signed message: genuine passes, body/header tampering and a wrong key fail, DNS timeout stays unknown,
   LF-only line endings still verify.
2. **Subdomains got a false "No DMARC record".** `check_dmarc` only looked at `_dmarc.<domain>`. It now falls back to
   the parent domains (down to two labels, never a bare TLD, at most 8 names). For an inherited record the effective
   policy is the parent's `sp=` (else `p=`). A DNS failure before a record is found returns *unknown*, never a guess.
   This is a simplified policy discovery, not a full RFC 9989 tree walk (`psd=` handling is not implemented).
   Also parses the new `np=` and `t=` tags into the raw evidence (not scored).
3. **A nonexistent domain scored 0/100 "high risk".** `assess_domain` now first checks whether the name exists. An
   NXDOMAIN produces `domain_exists: False`, no score, and a clear explanation (the resolver could also be filtering
   the name; this cannot be told apart from a genuine NXDOMAIN).
4. **Concurrent scans shared one DNS-diagnostics list.** Each assessment now has its own collector (a
   `contextvars` variable copied into worker threads), so parallel scans (several dashboard sessions, batch or
   calibration scans) cannot clear or pollute each other's diagnostics. The module-level list remains only as a
   fallback for direct calls outside `assess_domain`.
5. **SPF lookup limit with an unresolved include.** Unresolved includes can only add lookups, so a partial count above
   10 is already "exceeded" (`lookup_lower_bound`). A partial count at or below 10 stays unknown.

Also added: `calibrate.py` (scan real domains, review weights, "better than X%" reference), `samples/`,
`SETUP_GUIDE.md`. Calibration only analyses domains with explicit MX records (implicit-MX web-only domains are
excluded) and treats DKIM as measurement-limited.

### Still open
- Weights (notably MTA-STS 20 and DKIM 20) are untested against real domains; run `calibrate.py` and review.
- DMARC: duplicate records and full RFC 9989 tree-walk/psd semantics are not handled.
- Public DNS fallback is on by default (queried names go to 1.1.1.1 / 8.8.8.8). Set `SECUREMAILSCOPE_DNS_FALLBACKS=""` to disable.
- Domain-only scans cannot discover DKIM selectors, so they are always provisional unless headers from a real message are supplied.
