# TRACE threat assessment: NodeGoat

## Summary

- Languages: js | files 20 | functions 83 | API entrypoints 20 | security signals 12
- LLM context: ~13,273 tokens of source reduced to ~1,188 (91.0% reduction)
- Timing: extraction 2.95s, threat analysis + validation 0.9s
- Evidence validation: 20 validated, 0 unverified, 0 rejected

| Severity | STRIDE | LINDDUN |
|---|---|---|
| Critical | 2 | 0 |
| High | 6 | 1 |
| Medium | 6 | 2 |
| Low | 1 | 2 |

## Architecture

```mermaid
flowchart LR
  NET(("Internet"))
  C1["C1 appdataallocations-dao<br/>data-access"]
  C2["C2 appdatabenefits-dao<br/>data-access"]
  C3["C3 appdatacontributions-dao<br/>data-access"]
  C4["C4 appdatamemos-dao<br/>data-access"]
  C5["C5 appdataprofile-dao<br/>module"]
  C6["C6 appdatauser-dao<br/>data-access"]
  C7["C7 approutesallocations<br/>handler"]
  C8["C8 approutesbenefits<br/>handler"]
  C9["C9 approutescontributions<br/>handler"]
  C10["C10 approutesindex<br/>handler"]
  C11["C11 approutesmemos<br/>handler"]
  C12["C12 approutesprofile<br/>handler"]
  C13["C13 approutesresearch<br/>handler"]
  C14["C14 approutessession<br/>handler"]
  C15["C15 approutestutorial<br/>handler"]
  C16["C16 artifactsdb-reset<br/>script"]
  C17["C17 server<br/>script"]
  D1[("D1 mongodb")]
  X1{{"X1 ext dynamic"}}
  NET -->|public| C14
  NET -->|public| C15
  NET -.->|login| C14
  NET -.->|login| C12
  NET -.->|login| C9
  NET -.->|login| C8
  NET -.->|login| C7
  NET -.->|login| C11
  NET -.->|login| C10
  NET -.->|login| C13
  C14 --> C6
  C6 --> C4
  C14 --> C1
  C1 --> C6
  C12 --> C5
  C9 --> C3
  C3 --> C6
  C8 --> C2
  C7 --> C1
  C11 --> C4
  C1 --> D1
  C2 --> D1
  C3 --> D1
  C4 --> D1
  C6 --> D1
  C13 --> X1
  C16 --> D1
```

## Attack paths

| Path | Severity | Requires | Goal | Findings |
|---|---|---|---|---|
| AP1: E11 → C9 → S1 | Critical | a logged-in user | remote code execution | T1 |
| AP2: E14 → C7 → C1 → S7 → D1 | Critical | a logged-in user | read or modify the datastore | T2 |
| AP3: E9 → C12 | High | a logged-in user | make victims' browsers perform actions | T4 |
| AP4: E18 → C13 → S11 | High | a logged-in user | reach internal services / metadata endpoints | T3 |
| AP5: E3 → C14 | High | no authentication | guess or stuff credentials | T8, T12 |
| AP6: E17 → C10 → S8 | High | a logged-in user | phish users via a trusted domain | T7 |
| AP7: E14 → C7 → C1 → D1 | High | a logged-in user | read other users' records | T9 |
| AP8: E3 → C14 → S12 | Medium | no authentication | confirm which people have accounts | T10 |
| AP9: E2 → C14 | Medium | no authentication | exhaust resources | T13 |
| AP10: E9 → C12 → S9 | Medium | a logged-in user | exhaust CPU with one request | T11 |
| AP11: E14 → C7 | Medium | a logged-in user | identify/track individuals | T17 |
| AP12: E5 → C14 | Low | no authentication | users unaware of processing | T19 |

## Findings

### T1 [Critical] Dynamic code evaluation (eval/Function/exec) (3 locations)

STRIDE / Elevation of Privilege | OWASP A03:2021-Injection | risk 20 (impact 5 x likelihood 4) | status **validated** | source rule

- Attack path: E11 → C9 → S1 (remote code execution)
- Why: Input reaches an evaluator that runs it as code in the application process.
- Fix: Replace eval with a safe parser (e.g. Number(), JSON.parse); never evaluate user input.
- Note: authenticated route, but open self-registration exists
- Evidence:
  - `app\routes\contributions.js:32` S1: `eval(req.body.preTax)`
  - `app\routes\contributions.js:33` S2: `eval(req.body.afterTax)`
  - `app\routes\contributions.js:34` S3: `eval(req.body.roth)`

### T2 [Critical] NoSQL injection via server-side JS ($where)

STRIDE / Tampering | OWASP A03:2021-Injection | risk 20 (impact 5 x likelihood 4) | status **validated** | source rule

- Attack path: E14 → C7 → C1 → S7 → D1 (read or modify the datastore)
- Why: A $where clause is built from interpolated values and is evaluated as JavaScript by the database.
- Fix: Remove $where; use structured query operators and validate/cast inputs.
- Note: authenticated route, but open self-registration exists
- Evidence:
  - `app\data\allocations-dao.js:78` S7: `$where: 'this.userId == ${parsedUserId} && this.stocks > '${threshold}''`

### T3 [High] Server-side request forgery (user-controlled URL)

STRIDE / Information Disclosure | OWASP A10:2021-Server-Side Request Forgery | risk 16 (impact 4 x likelihood 4) | status **validated** | source rule

- Attack path: E18 → C13 → S11 (reach internal services / metadata endpoints)
- Why: The server fetches a URL built from user input, so it can be pointed at internal services.
- Fix: Allow-list destination hosts, block private IP ranges, and do not follow redirects blindly.
- Note: authenticated route, but open self-registration exists
- Evidence:
  - `app\routes\research.js:16` S11: `needle.get(url, (error, newResponse, body) => { if (!error && newResponse.status`

### T4 [High] No CSRF protection on cookie-authenticated state-changing routes

STRIDE / Tampering | OWASP A01:2021-Broken Access Control | risk 16 (impact 4 x likelihood 4) | status **validated** | source rule

- Attack path: E9 → C12 (make victims' browsers perform actions)
- Why: Session cookies authenticate these routes and no CSRF token middleware is present.
- Fix: Add CSRF tokens (csurf/Flask-WTF) and SameSite cookies.
- Evidence:
  - `app\routes\index.js:48` E9: `app.post("/profile", isLoggedIn, profileHandler.handleProfileUpdate)`
  - no 'csrf' control found in code (absence)

### T5 [High] Application serves sensitive data over plain HTTP

STRIDE / Information Disclosure | OWASP A02:2021-Cryptographic Failures | risk 15 (impact 5 x likelihood 3) | status **validated** | source rule

- Attack path: B1 → E2 (sniff credentials and personal data)
- Why: No TLS configuration was found while routes handle credentials/personal data. (TLS may be terminated upstream - verify.)
- Fix: Serve over HTTPS / enforce HSTS or document TLS termination.
- Note: TLS termination at a proxy would lower this
- Evidence:
  - no 'tls' control found in code (absence)
  - `app\routes\index.js:33` E2: `app.get("/login", sessionHandler.displayLoginPage)`

### T6 [High] Personal data and credentials exposed in transit (no TLS in code)

LINDDUN / Data Disclosure | OWASP A02:2021-Cryptographic Failures | risk 15 (impact 5 x likelihood 3) | status **validated** | source rule

- Attack path: B1 → E2 (intercept personal data)
- Why: Personal data flows to clients without transport encryption configured in the application.
- Fix: Enforce TLS for all personal-data routes.
- Evidence:
  - no 'tls' control found in code (absence)
  - `app\routes\index.js:33` E2: `app.get("/login", sessionHandler.displayLoginPage)`

### T7 [High] Open redirect

STRIDE / Spoofing | OWASP A01:2021-Broken Access Control | risk 12 (impact 3 x likelihood 4) | status **validated** | source rule

- Attack path: E17 → C10 → S8 (phish users via a trusted domain)
- Why: The redirect target comes straight from a request parameter, enabling phishing via trusted links.
- Fix: Redirect only to allow-listed or relative paths.
- Note: authenticated route, but open self-registration exists
- Evidence:
  - `app\routes\index.js:72` S8: `res.redirect(req.query.url)`

### T8 [High] Login endpoint without brute-force protection

STRIDE / Spoofing | OWASP A07:2021-Identification and Authentication Failures | risk 12 (impact 3 x likelihood 4) | status **validated** | source rule

- Attack path: E3 → C14 (guess or stuff credentials)
- Why: Credential-guessing is possible because no rate limiting / lockout control exists in the code.
- Fix: Add rate limiting, account lockout/back-off and MFA.
- Evidence:
  - `app\routes\index.js:34` E3: `app.post("/login", sessionHandler.handleLoginRequest)`
  - no 'rate_limit' control found in code (absence)

### T9 [High] Possible insecure direct object reference (candidate)

STRIDE / Elevation of Privilege | OWASP A01:2021-Broken Access Control | risk 12 (impact 4 x likelihood 3) | status **validated** | source rule

- Attack path: E14 → C7 → C1 → D1 (read other users' records)
- Why: An object id from the URL reaches a datastore query and no ownership/role comparison was detected.
- Fix: Verify the caller owns the requested object on every access.
- Note: heuristic: confirm no check exists upstream
- Evidence:
  - `app\routes\index.js:63` E14: `app.get("/allocations/:userId", isLoggedIn, allocationsHandler.display`
  - `app\data\allocations-dao.js:86` S14: `allocationsCol.find(searchCriteria())`

### T10 [Medium] User enumeration via distinct login error messages

LINDDUN / Detecting | OWASP A07:2021-Identification and Authentication Failures | risk 10 (impact 2 x likelihood 5) | status **validated** | source rule

- Attack path: E3 → C14 → S12 (confirm which people have accounts)
- Why: Login returns different messages for unknown user vs wrong password, revealing which accounts exist.
- Fix: Return one generic message and constant-time behaviour for both cases.
- Evidence:
  - `app\routes\session.js:60` S12: `const invalidUserNameErrorMessage = "Invalid username";`

### T11 [Medium] Regular expression prone to catastrophic backtracking

STRIDE / Denial of Service | OWASP CWE-1333 | risk 9 (impact 3 x likelihood 3) | status **validated** | source rule

- Attack path: E9 → C12 → S9 (exhaust CPU with one request)
- Why: A nested quantifier can take exponential time on crafted input, blocking the event loop/worker.
- Fix: Rewrite the regex without nested quantifiers or add input length limits.
- Note: authenticated route, but open self-registration exists
- Evidence:
  - `app\routes\profile.js:59` S9: `/([0-9]+)+\#/`

### T12 [Medium] No audit logging for authentication and state changes

STRIDE / Repudiation | OWASP A09:2021-Security Logging and Monitoring Failures | risk 9 (impact 3 x likelihood 3) | status **validated** | source rule

- Attack path: E3 → C14 (act without leaving a trace)
- Why: No logging framework is used, so security-relevant actions cannot be attributed or investigated.
- Fix: Add structured audit logs for logins, privilege changes and data modifications.
- Evidence:
  - `app\routes\index.js:34` E3: `app.post("/login", sessionHandler.handleLoginRequest)`
  - no 'logging' control found in code (absence)

### T13 [Medium] No rate limiting on public endpoints

STRIDE / Denial of Service | OWASP A04:2021-Insecure Design | risk 9 (impact 3 x likelihood 3) | status **validated** | source rule

- Attack path: E2 → C14 (exhaust resources)
- Why: Unauthenticated callers can issue unlimited requests.
- Fix: Add global and per-route rate limits.
- Evidence:
  - no 'rate_limit' control found in code (absence)
  - `app\routes\index.js:33` E2: `app.get("/login", sessionHandler.displayLoginPage)`

### T14 [Medium] Dependencies with known vulnerabilities (6)

STRIDE / Elevation of Privilege | OWASP A06:2021-Vulnerable and Outdated Components | risk 9 (impact 3 x likelihood 3) | status **validated** | source rule

- Why: OSV.dev reports advisories for: body-parser (GHSA-27r3-jxmh-p828), express (GHSA-qw6h-vgh9-j6wx), marked (GHSA-5v2h-r2cx-5xgj), mongodb (GHSA-mh5c-679w-hh4r), swig (GHSA-2rq5-699j-x7p6)
- Fix: Upgrade to patched versions; add dependency scanning to CI.
- Evidence:
  - body-parser (pkg)
  - express (pkg)
  - marked (pkg)
  - mongodb (pkg)
  - swig (pkg)

### T15 [Medium] Hard-coded secret or credential in source (3 locations)

STRIDE / Spoofing | OWASP A02:2021-Cryptographic Failures | risk 8 (impact 4 x likelihood 2) | status **validated** | source rule

- Attack path: S4 (impersonate users or services)
- Why: A secret value is committed to source, so anyone with the code can forge sessions/tokens or log in.
- Fix: Load secrets from environment/secret manager; rotate the exposed values.
- Evidence:
  - `artifacts\db-reset.js:18` S4: `"password" = "***"`
  - `artifacts\db-reset.js:27` S5: `"password" = "***"`
  - `artifacts\db-reset.js:35` S6: `"password" = "***"`

### T16 [Medium] Insecure session cookie configuration

STRIDE / Spoofing | OWASP A05:2021-Security Misconfiguration | risk 6 (impact 3 x likelihood 2) | status **validated** | source rule

- Attack path: S10 (hijack sessions)
- Why: Session cookies lack Secure/HttpOnly protections, easing theft or interception.
- Fix: Set secure, httpOnly and sameSite on session cookies.
- Evidence:
  - `server.js:78` S10: `session({ secret: cookieSecret, saveUninitialized: true, resave: true })`

### T17 [Medium] Person identifiers carried in URLs

LINDDUN / Identifying | OWASP A01:2021-Broken Access Control | risk 6 (impact 2 x likelihood 3) | status **validated** | source rule

- Attack path: E14 → C7 (identify/track individuals)
- Why: User identifiers in URL paths leak via logs, browser history and Referer headers and make profiles linkable.
- Fix: Derive the subject from the session; avoid identifiers in URLs.
- Evidence:
  - `app\routes\index.js:63` E14: `app.get("/allocations/:userId", isLoggedIn, allocationsHandler.display`

### T18 [Low] No security headers middleware

STRIDE / Information Disclosure | OWASP A05:2021-Security Misconfiguration | risk 4 (impact 2 x likelihood 2) | status **validated** | source rule

- Attack path: E1 (clickjacking / content sniffing)
- Why: No helmet/CSP/HSTS configuration found, leaving browser protections at defaults.
- Fix: Add helmet (or equivalent) with CSP, HSTS and frame protections.
- Evidence:
  - no 'sec_headers' control found in code (absence)

### T19 [Low] Personal data collected without any privacy notice or consent mechanism

LINDDUN / Unawareness | OWASP A04:2021-Insecure Design | risk 4 (impact 2 x likelihood 2) | status **validated** | source rule

- Attack path: E5 → C14 (users unaware of processing)
- Why: Routes collect personal data but neither code nor templates mention privacy/consent.
- Fix: Provide a privacy notice and record consent where required.
- Evidence:
  - `app\routes\index.js:38` E5: `app.post("/signup", sessionHandler.handleSignup)`
  - no 'privacy_notice' control found in repo (absence)

### T20 [Low] No data-erasure / account-deletion capability found

LINDDUN / Non-compliance | OWASP A04:2021-Insecure Design | risk 4 (impact 2 x likelihood 2) | status **validated** | source rule

- Why: Personal data is stored but no route or code supports deletion requests.
- Fix: Add account deletion / data erasure and retention limits.
- Evidence:
  - no 'erasure' control found in repo (absence)

## Limitations

- Static, heuristic analysis of JavaScript/Node and Python (Flask/FastAPI-style) code; route prefixes added via `app.use('/x', router)` are not composed.
- Templates (XSS in views), business-logic flaws and runtime configuration are not analysed. 'Absence' findings (no CSRF/TLS/rate limit) only consider code in this repo; infrastructure (reverse proxy, WAF) may provide the control.
- Taint tracking is intra-/inter-procedural by name resolution, not full data-flow analysis; 'unverified' and 'candidate' findings need human review.
