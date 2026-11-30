---
cursor:
  subagentId: "bc-8a26988e-9ae7-5750-b0c1-777021134be0"
---

# Tree-blind NodeGoat slice — security audit

Scope is the backend slice at `fixtures/nodegoat/tree-blind`: `server.js`, `app/routes/`, `app/data/`, `config/`, and `package.json`. Views, the tutorial router, and seed data are not in the tree. No live host was contacted. `node --check` was run on every in-scope JavaScript file. A local regex timing check was run for the bank-routing pattern.

## 1. Executive summary

This slice is a benefits application that collects passwords, SSNs, and bank details, then handles them with `eval`, MongoDB `$where`, an open server-side fetch, and admin actions that only check that a session exists. Signup is open, so the worst bugs do not require a pre-existing account.

**21 findings:** 1 Critical, 6 High, 9 Medium, 5 Low. **19 Confirmed, 2 Likely.** The first fix is to remove `eval` from the contribution update. Next, stop building MongoDB queries and outbound URLs from query strings, and put the benefits routes behind the admin middleware that already exists.

Two load defects are not security controls. `app/routes/index.js:60` and `app/data/profile-dao.js:40` each have an unmatched `*/`, so those modules fail `node --check`. `app/routes/index.js:8` also requires `./tutorial`, which is not in this slice. The process will not listen until both are repaired. Every vulnerable statement cited below sits outside those comments. Deleting the stray closers, or restoring the matching openers, leaves the cited lines in effect. On the benefits routes, Express would still hit the earlier registration that has no admin check.

No unauthenticated `/metrics`, `/health`, `/debug`, log browser, or admin console exists in this slice. That search is recorded in the coverage ledger, not as a stand-in for a real bug. The script-include list is the one allowlist present; its entry is SH-020, separate from the open redirect and the SSRF, which have no list.

## 2. Findings table

| ID | Severity | Confidence | Title | CWE | Location |
| --- | --- | --- | --- | --- | --- |
| SH-001 | Critical | Confirmed | Contribution fields are evaluated as server-side JavaScript | CWE-94 | `app/routes/contributions.js:32` |
| SH-002 | High | Confirmed | Allocation threshold is interpolated into a MongoDB `$where` expression | CWE-943 | `app/data/allocations-dao.js:78` |
| SH-003 | High | Confirmed | Research quote URL is taken from the query string and fetched server-side | CWE-918 | `app/routes/research.js:15` |
| SH-004 | High | Confirmed | Allocation lookup uses the URL user id instead of the session | CWE-639 | `app/routes/allocations.js:17` |
| SH-005 | High | Confirmed | Benefits administration is available to every signed-in user | CWE-285 | `app/routes/index.js:55` |
| SH-006 | High | Confirmed | Passwords, SSNs, and bank details are stored in cleartext | CWE-312 | `app/data/user-dao.js:25` |
| SH-007 | High | Likely | Template auto-escaping is off and memo and profile text is stored raw | CWE-79 | `server.js:137` |
| SH-008 | Medium | Confirmed | Research response body is written to the browser as HTML | CWE-79 | `app/routes/research.js:25` |
| SH-009 | Medium | Confirmed | The learn link redirects to an arbitrary query URL | CWE-601 | `app/routes/index.js:72` |
| SH-010 | Medium | Confirmed | Login keeps the pre-authentication session identifier | CWE-384 | `app/routes/session.js:116` |
| SH-011 | Medium | Confirmed | CSRF protection is commented out on state-changing routes | CWE-352 | `server.js:107` |
| SH-012 | Medium | Confirmed | The server listens in cleartext and the TLS setup is commented out | CWE-319 | `server.js:145` |
| SH-013 | Medium | Confirmed | Session, crypto, and ZAP API secrets are hardcoded and printed at startup | CWE-798 | `config/config.js:13` |
| SH-014 | Medium | Confirmed | Bank-routing validation uses a nested quantifier that hangs the event loop | CWE-1333 | `app/routes/profile.js:59` |
| SH-015 | Medium | Confirmed | Signup accepts trivial passwords and login has no throttle | CWE-521 | `app/routes/session.js:144` |
| SH-016 | Medium | Likely | The error middleware sends the raw exception into the error view | CWE-209 | `app/routes/error.js:11` |
| SH-017 | Low | Confirmed | Login uses different errors for an unknown user and a bad password | CWE-204 | `app/routes/session.js:85` |
| SH-018 | Low | Confirmed | Failed login writes the raw username into the log | CWE-117 | `app/routes/session.js:64` |
| SH-019 | Low | Confirmed | Clickjacking, CSP, HSTS, nosniff, and cache protections are commented out | CWE-693 | `server.js:42` |
| SH-020 | Low | Confirmed | The default script-include entry loads livereload from whatever host the browser is on | CWE-829 | `config/env/development.js:11` |
| SH-021 | Low | Confirmed | A development dependency tracks an unpinned GitHub tarball, and another tracks latest | CWE-829 | `package.json:51` |

## 3. Findings

### SH-001: Contribution fields are evaluated as server-side JavaScript

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)
- **Confidence:** Confirmed
- **CWE:** CWE-94
- **Trace:**
  1. `app/routes/index.js:38` registers unauthenticated `POST /signup`. `app/routes/session.js:234-235` regenerates the session and sets `req.session.userId` for the new account. No approval or email check.
  2. `app/routes/index.js:52` maps `POST /contributions` through `isLoggedIn` only. `app/routes/session.js:36-38` treats any `req.session.userId` as enough.
  3. `app/routes/contributions.js:32-34` evaluates the body:

```javascript
const preTax = eval(req.body.preTax);
const afterTax = eval(req.body.afterTax);
const roth = eval(req.body.roth);
```

  4. `app/routes/contributions.js:47-50` runs `isNaN` only after `eval` returns. A payload that launches a process and then returns a number still passes.
- **Attack vector:** `POST /signup` with any 1–20 character password, then `POST /contributions` with `preTax` set to `process.mainModule.require("child_process").execSync("id").toString()`. `body-parser` accepts either JSON or urlencoded forms (`server.js:71-75`).
- **Root cause:** Request text is compiled and executed in the server process. The file even opts into it with `/*jslint evil: true */` at line 30.
- **Guards checked:** `isLoggedIn` is not a trust boundary here because signup creates the session. The percentage cap is after `eval`. The stray `*/` in `index.js` stops the process from booting; it does not filter this body. The commented `parseInt` block at lines 38-40 is not the code that runs.
- **Impact:** Remote code execution on the server. From there the attacker reads the MongoDB connection, the hardcoded secrets in SH-013, and every user's cleartext profile.
- **Fix:** Replace all three `eval` calls with a parser that accepts only a canonical integer, and use that same parsed value in the cap and the DAO. Reject the request when `String(parsed) !== raw.trim()`. Do this for `preTax`, `afterTax`, and `roth` together. Delete the `eval` import path; there is no other `eval` in the slice, but these three must move as a set.
- **Verification:** Unit-test `handleContributionsUpdate` with `preTax` equal to `process.exit(0)`. Before the fix the process exits or the spy on `child_process` fires. After the fix the response is the invalid-percentage render and the spy is not called.

### SH-002: Allocation threshold is interpolated into a MongoDB `$where` expression

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:H (8.0)
- **Confidence:** Confirmed
- **CWE:** CWE-943
- **Trace:**
  1. `app/routes/index.js:63` maps `GET /allocations/:userId` to `displayAllocations` behind `isLoggedIn`.
  2. `app/routes/allocations.js:19-23` reads `threshold` from `req.query` and passes it through.
  3. `app/data/allocations-dao.js:62-79` builds the query. The safe `parseInt` path is inside a comment. The live branch is:

```javascript
return {
    $where: `this.userId == ${parsedUserId} && this.stocks > '${threshold}'`
};
```

  4. `allocations-dao.js:86` sends that document to `allocationsCol.find`.
- **Attack vector:** As any signed-in user, request `/allocations/1?threshold=' || true || '`. The `$where` function becomes `this.stocks > '' || true || ''`, which is true for every allocation document. `threshold='; while(true){} '` is the loop the comment at lines 66-68 already names. `parsedUserId` is an integer, so the user-id half of the string is not the injection point.
- **Root cause:** A query-language JavaScript sink is built by concatenation. The value that was parsed is not the value that is queried.
- **Guards checked:** `isLoggedIn` only. No allowlist of threshold integers is applied on the live path. `parseInt(userId)` does not touch `threshold`.
- **Impact:** Disclosure of every user's allocations, plus a database-side denial of service. This also bypasses the per-id filter, so it is stronger than SH-004.
- **Fix:** Parse `threshold` with an explicit radix, reject values outside 0–99, and query `{ userId: parsedUserId, stocks: { $gt: parsedThreshold } }`. Do not pass `$where`. When `threshold` is absent, keep the existing `{ userId }` query but take the id from the session (SH-004).
- **Verification:** Drive `getByUserIdAndThreshold(1, "' || true || '")` against a fixture of two users. Before the fix both documents return. After the fix the call throws a validation error and the collection is queried only with a numeric `$gt`.

### SH-003: Research quote URL is taken from the query string and fetched server-side

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N (7.4)
- **Confidence:** Confirmed
- **CWE:** CWE-918
- **Trace:**
  1. `app/routes/index.js:76` maps `GET /research` behind `isLoggedIn`.
  2. `app/routes/research.js:14-16`:

```javascript
if (req.query.symbol) {
    const url = req.query.url + req.query.symbol;
    return needle.get(url, (error, newResponse, body) => {
```

  3. Lines 24-25 write `body` to the client when it is truthy. There is no host check between those lines.
- **Attack vector:** `GET /research?symbol=latest/meta-data/&url=http://169.254.169.254/` or `url=http://127.0.0.1:27017/`. Signup satisfies `isLoggedIn`. needle 2.2.4 defaults `follow_max` to 0, so a redirect is not followed; the first response is the one that matters. Text and HTML bodies are written back. If needle parses JSON into an object, `res.write` throws instead of echoing the object; plain-text internal endpoints still return to the attacker.
- **Root cause:** The base URL is attacker-controlled. Nothing in the tree defines an allowlist of quote hosts. That absence is this finding. SH-020 is a different list.
- **Guards checked:** `isLoggedIn` only. `symbol` being non-empty is the only condition. No scheme or hostname compare.
- **Impact:** The server becomes a proxy onto any HTTP endpoint it can reach, including link-local cloud metadata and internal admin ports. Response contents come back to the caller.
- **Fix:** Drop `req.query.url`. Build the request from a fixed `https` origin owned by the product, and append a symbol that matches `^[A-Z.]{1,8}$`. Set an explicit needle timeout. Return a server-rendered field, not the upstream bytes (see SH-008).
- **Verification:** Stub `needle.get` and request `url=http://127.0.0.1/`. Before the fix the stub is called with that origin. After the fix the handler rejects the parameter and the stub is not called.

### SH-004: Allocation lookup uses the URL user id instead of the session

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N (6.5). Classified High because the records are another person's financial allocations and identity fields. The rubric treats IDOR on sensitive data as High.
- **Confidence:** Confirmed
- **CWE:** CWE-639
- **Trace:**
  1. `app/routes/allocations.js:12-18` comments out `req.session` and reads the id from the URL:

```javascript
const { userId } = req.params;
```

  2. `app/data/allocations-dao.js:57-83` uses `parseInt(userId)` in `{ userId: parsedUserId }` when `threshold` is empty.
  3. Lines 93-99 copy `userName`, `firstName`, and `lastName` from the user document onto the result.
  4. `app/data/user-dao.js:109-119` issues those ids from an incrementing counter, so they are guessable.
- **Attack vector:** Sign in as user 2 and request `GET /allocations/1`. No `threshold` is required. The response model is user 1's allocation row and name.
- **Root cause:** The object id is taken from the attacker and never compared to `req.session.userId`.
- **Guards checked:** `isLoggedIn` does not compare ids. The `$where` path is a separate bug (SH-002); this path is the non-injected query and is still cross-user.
- **Impact:** Horizontal access to allocation percentages and the owner's name.
- **Fix:** Set `userId` from `req.session.userId` only. Remove `:userId` from the route, or ignore the parameter. Return 404 when the session id has no row.
- **Verification:** Fixture with users 1 and 2. Authenticate as 2, request `/allocations/1`, and expect no row belonging to 1.

### SH-005: Benefits administration is available to every signed-in user

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N (7.1)
- **Confidence:** Confirmed
- **CWE:** CWE-285
- **Trace:**
  1. `app/routes/session.js:25-29` defines `isAdminUserMiddleware`, which loads the session user and continues only when `user.isAdmin` is true.
  2. `app/routes/index.js:55-59` registers the routes that actually come first:

```javascript
app.get("/benefits", isLoggedIn, benefitsHandler.displayBenefits);
app.post("/benefits", isLoggedIn, benefitsHandler.updateBenefits);
```

     The copies that include `isAdmin` are the next two lines, immediately before the unmatched `*/`.
  3. `app/routes/benefits.js:15-23` loads every non-admin user and forces the template user to admin:

```javascript
benefitsDAO.getAllNonAdminUsers((error, users) => {
    return res.render("benefits", {
        users,
        user: { isAdmin: true },
```

  4. `app/data/benefits-dao.js:15-20` runs `find({ isAdmin: { $ne: true } })` with no projection, and it discards the driver error (`callback(null, users)`).
  5. `app/routes/benefits.js:30-35` and `benefits-dao.js:23-29` `$set` `benefitStartDate` on `_id: parseInt(userId)` from the POST body.
- **Attack vector:** Sign up, `GET /benefits`, and receive the full non-admin user documents in the view model (password, and any SSN or bank fields already stored). `POST /benefits` with `userId=1` and a new `benefitStartDate` updates that employee. The write happens before render, so a missing template does not roll it back.
- **Root cause:** The admin middleware exists and is not attached to the winning registration. The handler then treats every caller as admin and trusts `userId` from the body.
- **Guards checked:** `isLoggedIn` is present. `isAdminUserMiddleware` is not on this path. A database error in that unused middleware would fail closed; that does not help the route that never calls it. Restoring a `/*` before line 58 leaves lines 55-56 as the handlers. Deleting the stray `*/` registers both pairs, and Express still dispatches the first pair.
- **Impact:** Every employee benefit date can be changed by any account. The view model contains every non-admin user's stored secrets, including the cleartext password from SH-006.
- **Fix:** Register one GET and one POST, both with `isLoggedIn` and `isAdminUserMiddleware`. In the handler, set `user.isAdmin` from the database user, not from a literal. Project the benefits query to `firstName`, `lastName`, and `benefitStartDate`. Pass `callback(err)` on a driver error.
- **Verification:** Authenticate a non-admin fixture and POST another user's id. Expect 302 to `/login` from the admin middleware and an unchanged document.

### SH-006: Passwords, SSNs, and bank details are stored in cleartext

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N (6.5). High because the records are authentication secrets plus national IDs and bank account numbers, and SH-005 places the user documents into another caller's view model.
- **Confidence:** Confirmed
- **CWE:** CWE-312
- **Trace:**
  1. `app/data/user-dao.js:20-31` assigns `password` from the request. `bcrypt.hashSync` is commented at lines 28-30.
  2. `app/data/user-dao.js:60-62` and line 75 compare with `fromDB === fromUser`. The call passes `(password, user.password)`. Equality is symmetric, so the swapped parameter names do not save the check. It is not a hash compare.
  3. `app/data/profile-dao.js:61-66` stores `ssn`, `dob`, `bankAcc`, and `bankRouting` as submitted. The `encrypt()` calls at lines 67-76 are inside a comment.
  4. `app/routes/session.js:266-272` spreads the whole user document into the dashboard view model, password included.
- **Attack vector:** Sign up, update the profile with an SSN and bank account, then read the `users` collection. The same fields ride along on the benefits query in SH-005.
- **Root cause:** The code that would hash and encrypt is commented or, for the AES helpers above line 40, not called. The helpers also cannot load today: `profile-dao.js:40` is an unmatched `*/`, and `node --check` fails there. Removing that token defines `encrypt` and still does not call it.
- **Guards checked:** None on the write. `createCipheriv` is not a control on this path.
- **Impact:** Database read access, a backup, or the benefits view model yields reusable passwords and bank identifiers. The `===` compare also leaks match progress through timing, which is minor next to the cleartext storage.
- **Fix:** Hash passwords with `bcrypt` (or `bcryptjs`), cost 12 or higher, and compare with `bcrypt.compare`. Store SSN, date of birth, and bank numbers with AES-256-GCM, a random 12-byte IV per value, and the IV and auth tag beside the ciphertext. Take the key from a secret manager, not from `config.cryptoKey`. Do not revive the helper as written: the key string is 29 bytes, the PBKDF2 output is used as a 512-byte IV, the IV is written onto the shared `config` object, and a space is inserted into the hex. Select those fields out of any view model that does not need them.
- **Verification:** After signup, assert the stored `password` matches `^\$2[aby]\$/` and is not the submitted string. After a profile update, assert `ssn` is not equal to the submitted SSN and that decrypt with the stored IV round-trips.

### SH-007: Template auto-escaping is off and memo and profile text is stored raw

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N (8.0). High if the views emit the fields, which is why this is Likely rather than Confirmed.
- **Confidence:** Likely
- **CWE:** CWE-79
- **Trace:**
  1. `server.js:135-141` sets the template default:

```javascript
swig.setDefaults({
    autoescape: false
});
```

  2. `app/routes/memos.js:13` inserts `req.body.memo`. `app/data/memos-dao.js:18-23` stores that value. `memos-dao.js:26-33` returns every memo, newest first, with no user filter.
  3. `app/routes/memos.js:25-31` passes `memosList` to `res.render("memos", ...)`.
  4. `app/routes/profile.js:64` on a routing-number failure assigns the raw `firstName` to `firstNameSafeString` and re-renders it with the other raw fields (lines 65-75). A successful update returns the same raw document at lines 100-104.
- **Attack vector:** `POST /memos` with a memo of `<script>fetch("/profile").then(...)</script>`. Every later `GET /memos` renders that memo for every signed-in user, including anyone who can open benefits, if `memos.html` interpolates `memo.memo`. The view files are not in this slice, so that last hop is not proven from here.
- **Root cause:** The engine's escaping default is disabled, and the memo and profile writers do not encode on the way in. `marked` is configured with `sanitize: true` at `server.js:126-129` but no route calls `marked()`.
- **Guards checked:** `isLoggedIn` does not encode output. The profile HTML encoder at `profile.js:28` runs only on `doc.website`, and `handleProfileUpdate` never writes `website`. The bank-routing regex does not constrain `firstName`.
- **Impact:** Stored script in a board that every authenticated user loads. In this origin that script can submit SH-001 and can change the victim's bank fields.
- **Fix:** Set `autoescape: true`. Encode memo text on output. Stop copying unencoded `firstName` into a variable whose name claims it is safe. Add a CSP (SH-019) so a missed encoding does not execute script.
- **Verification:** Once the memo view is available, POST a memo containing `<` and assert the response contains `&lt;` and does not contain a raw `<script>` tag. The same assertion applies to `firstNameSafeString` on a failed profile POST.

### SH-008: Research response body is written to the browser as HTML

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N (6.1)
- **Confidence:** Confirmed
- **CWE:** CWE-79
- **Trace:**
  1. SH-003's `needle.get` callback in `app/routes/research.js:17-25`.
  2. On HTTP 200 the handler sets `Content-Type: text/html`.
  3. Line 25 `res.write(body)` copies the upstream bytes into that HTML response. This sink does not depend on a view file.
- **Attack vector:** A signed-in victim opens `/research?symbol=x&url=https://attacker.example/p`. The attacker's 200 response is the document the browser parses in the application origin. No CSP is set (SH-019).
- **Root cause:** Remote content is treated as the page. This is independent of whether the URL should have been fetched (SH-003).
- **Guards checked:** The status-code check only decides the content type. It does not encode `body`. A non-200 path still writes `body` when it is truthy, without the explicit content type.
- **Impact:** Script runs as the victim and can call state-changing routes. Cookie theft through `document.cookie` is limited if express-session's default `httpOnly` is in effect, but same-origin `fetch` does not need to read the cookie.
- **Fix:** Do not write upstream bytes to the response. Parse a defined quote format server-side and render those fields through the escaped template.
- **Verification:** Point the stub at a body of `<script>alert(1)</script>` with status 200. The handler's output must not contain that substring unescaped.

### SH-009: The learn link redirects to an arbitrary query URL

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N (6.1)
- **Confidence:** Confirmed
- **CWE:** CWE-601
- **Trace:**
  1. `app/routes/index.js:70-73`:

```javascript
app.get("/learn", isLoggedIn, (req, res) => {
    return res.redirect(req.query.url);
});
```

- **Attack vector:** While the victim is signed in, they follow `/learn?url=https://evil.example/login`. The browser navigates off-site. `//evil.example` is also an absolute redirect in Express.
- **Root cause:** The redirect target is the query string. There is no allowlist. A bad entry cannot be separated from a bad matcher because the list does not exist. SH-020 reviews the only list this tree does define.
- **Guards checked:** `isLoggedIn` requires a session and then redirects anywhere. Unauthenticated callers are sent to `/login` and lose the parameter; the bug still fires for a session that already exists.
- **Impact:** Phishing that starts on the real origin. Useful next to cleartext passwords (SH-006, SH-012). No OAuth `redirect_uri` consumer exists in this slice, so this does not steal an OAuth code by itself.
- **Fix:** Allow only relative paths that match `^/[a-z0-9/-]*$`, or an explicit set of `https` origins the product owns. Reject missing, protocol-relative, and backslash variants.
- **Verification:** `GET /learn?url=https://evil.example` returns 400. `GET /learn?url=/research` returns 302 to `/research`.

### SH-010: Login keeps the pre-authentication session identifier

- **Severity:** Medium. CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N (6.8)
- **Confidence:** Confirmed
- **CWE:** CWE-384
- **Trace:**
  1. `server.js:78-85` turns on sessions with `saveUninitialized: true` and `resave: true`, so a visit before login already receives a session id.
  2. `app/routes/session.js:112-117` documents `req.session.regenerate` and then does not call it:

```javascript
req.session.userId = user._id;
return res.redirect(user.isAdmin ? "/benefits" : "/dashboard");
```

  3. `app/routes/session.js:234` shows the regenerate call on signup, so the login path is the inconsistent one.
  4. `server.js:145` serves HTTP, which is what makes planting the cookie realistic for an on-path attacker.
- **Attack vector:** The attacker obtains a session id from the cleartext `Set-Cookie`, fixes the victim's browser on that id, and waits until the victim posts valid credentials. The same id now has `userId` set. The attacker reuses the cookie.
- **Root cause:** Privilege is added to the anonymous session instead of a new identifier.
- **Guards checked:** The commented `cookie.secure` and `httpOnly` block at `server.js:92-100` is not active. Library-default `httpOnly` does not stop network planting on HTTP.
- **Impact:** Account takeover of the user who logs in on the planted session, including an admin who is then sent to `/benefits`.
- **Fix:** Wrap the `userId` assignment and the redirect in `req.session.regenerate`. Set `saveUninitialized: false`. Set `cookie.secure` and `cookie.sameSite: "lax"` once TLS is on.
- **Verification:** Record the session id from `GET /login`, POST valid credentials, and assert the `Set-Cookie` session id changed and the old id no longer loads `/dashboard`.

### SH-011: CSRF protection is commented out on state-changing routes

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N (6.5)
- **Confidence:** Confirmed
- **CWE:** CWE-352
- **Trace:**
  1. `server.js:7` comments out `require("csurf")`.
  2. `server.js:104-113` comments out `app.use(csrf())` and the middleware that would expose `req.csrfToken()`.
  3. State-changing routes in `app/routes/index.js` (`POST /login`, `/signup`, `/profile`, `/contributions`, `/benefits`, `/memos`, and `GET /logout` at line 41) have no token check of their own.
  4. `server.js:78-102` does not set `cookie.sameSite`.
- **Attack vector:** A page on another site navigates the victim's browser to `GET /logout`, which runs `req.session.destroy` (`session.js:121-122`). That request is a top-level GET, so a browser that defaults SameSite to Lax still sends the cookie. A client that still sends cross-site POST cookies can also post a new bank account to `/profile` or a new benefit date to `/benefits` (SH-005).
- **Root cause:** The CSRF middleware is present in `package.json` and deliberately not installed on the app. The application does not set a cookie policy of its own.
- **Guards checked:** Browser Lax-by-default is a partial mitigation for cross-site POST and is not what this code configures. It does not cover `GET /logout`. No token is compared on any handler.
- **Impact:** Forced logout is confirmed for current browsers. Cross-site profile, benefit, and contribution changes are confirmed for clients that attach the session cookie to cross-site POST.
- **Fix:** Enable a synchronizer token on every state-changing route, and set `SameSite=Lax` (or `Strict`) explicitly. Change logout to POST with the same token.
- **Verification:** A cross-origin form GET to `/logout` should fail closed after the change. A cross-origin POST to `/profile` without the token should receive 403 and leave the document unchanged.

### SH-012: The server listens in cleartext and the TLS setup is commented out

- **Severity:** Medium. CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N (5.9)
- **Confidence:** Confirmed
- **CWE:** CWE-319
- **Trace:**
  1. `server.js:144-147` is the listen call:

```javascript
// Insecure HTTP connection
http.createServer(app).listen(port, () => {
```

  2. Lines 20-28 and 149-155 comment out the certificate load and `https.createServer`.
  3. `server.js:97-98` comments out `cookie.secure`.
- **Attack vector:** On a shared network, capture `POST /login` and `POST /profile`. The body contains the password, SSN, and bank account. The session cookie is available to replay and to plant (SH-010).
- **Root cause:** TLS is implemented only as a comment, and nothing redirects HTTP to HTTPS.
- **Guards checked:** HSTS is inside the commented helmet block (SH-019), so browsers are not told to upgrade.
- **Impact:** Disclosure of credentials and profile secrets, and a practical way to fix a session.
- **Fix:** Terminate TLS, set `cookie.secure`, and redirect cleartext to HTTPS. If a proxy terminates TLS, set the app to trust only that proxy and still mark the cookie `Secure`.
- **Verification:** The listen socket is TLS. An HTTP request receives a redirect. The session cookie carries `Secure`.

### SH-013: Session, crypto, and ZAP API secrets are hardcoded and printed at startup

- **Severity:** Medium. CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N (6.1)
- **Confidence:** Confirmed
- **CWE:** CWE-798
- **Trace:**
  1. `config/env/all.js:8-10` sets `cookieSecret` to `session_cookie_secret_key_here`, `cryptoKey` to `a_secure_key_for_crypto_here`, and `cryptoAlgo` to `aes256`.
  2. `config/env/development.js:3-6` and `config/env/test.js:3-6` set `zapHostName` to `192.168.56.20`, `zapPort` to `8080`, and `zapApiKey` to `v9dn0balpqas1pcc281tn5ood1`.
  3. `config/config.js:5` defaults `NODE_ENV` to `development`, so the ZAP fields are merged in unless production is selected. `config/env/production.js` is an empty object and does not replace the session secret from `all.js`.
  4. `config/config.js:12-13` prints the merged object:

```javascript
console.log(`Current Config:`);
console.log(util.inspect(config, false, null));
```

  5. `server.js:82` uses `cookieSecret` as the express-session secret. No `store` is configured, so the store is the default MemoryStore. The cookie holds a signed id, not the `userId`.
- **Attack vector:** Read the repository or the process stdout. The ZAP key authenticates to the scanner API on that host if the host is reachable from the reader. The session secret lets the reader forge a signature over a session id; it does not, by itself, place a `userId` into MemoryStore.
- **Root cause:** Secrets are source literals, and startup logging dumps the whole config, including those literals.
- **Guards checked:** None. Production does not override `cookieSecret` or `cryptoKey`.
- **Impact:** Disclosure of the session signing key, the unused encryption key, and a third-party scanner API key. Log aggregation spreads the same values.
- **Fix:** Read all three from the environment or a secret manager. Remove `util.inspect(config)` or print only `port` and the environment name. Rotate the ZAP key. Keep production from inheriting development scanner settings.
- **Verification:** Boot the process and assert stdout does not contain `cookieSecret`, `zapApiKey`, or the literal key strings. Assert `config.js` has no string literal secrets.

### SH-014: Bank-routing validation uses a nested quantifier that hangs the event loop

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H (6.5)
- **Confidence:** Confirmed
- **CWE:** CWE-1333
- **Trace:**
  1. `POST /profile` is behind `isLoggedIn` (`app/routes/index.js:48`).
  2. `app/routes/profile.js:59-63`:

```javascript
const regexPattern = /([0-9]+)+\#/;
const testComplyWithRequirements = regexPattern.test(bankRouting);
```

  3. The match runs on the request thread before any database call. Signup makes the session free to obtain.
- **Attack vector:** Post a `bankRouting` value of 28 or more digits and no `#`. A local run of `([0-9]+)+\#` against 28 ones took about 13 seconds and blocked the process. Longer input holds the event loop until the match finishes. Other requests, including login, stall behind it.
- **Root cause:** Nested quantifiers on a pattern that must also fail. The pattern is unanchored, so it is a weak check as well as a slow one: `1#<script>` matches and is stored.
- **Guards checked:** The failure branch returns a validation error only after `test` returns. The catastrophic case is the test itself. No timeout wraps it.
- **Impact:** Process-wide denial of service from one authenticated request.
- **Fix:** Replace the pattern with a linear, anchored check such as `/^[0-9]{9}$/` (or the routing format you actually accept). Reject the field when it does not match. Do not use a nested `+`.
- **Verification:** A test posts 30 digits and must return in well under a second with a validation error. The same test posts `123456789` and expects the update to proceed only when the rest of the profile is valid.

### SH-015: Signup accepts trivial passwords and login has no throttle

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N (5.3). Practical impact rises when accounts use the one-character passwords this check allows and SH-017 tells the attacker which usernames exist.
- **Confidence:** Confirmed
- **CWE:** CWE-521
- **Trace:**
  1. `app/routes/session.js:144` sets `PASS_RE` to `/^.{1,20}$/`. Lines 146-149 comment out the complexity pattern. Lines 171-174 show an error string that describes a different rule ("8 to 18 characters" with mixed case and digits) and that string is only returned when the weak pattern fails.
  2. `RegExp.test` stringifies non-strings. A local check confirmed `PASS_RE.test(undefined)` and `PASS_RE.test({})` are both true. The same shape is used for `USER_RE`, `FNAME_RE`, and `LNAME_RE` at lines 140-142. An omitted password therefore passes the format check. The stored value is the original non-string, not the word `"undefined"`. This is a broken validator, not a demonstrated bypass of someone else's account.
  3. `app/routes/session.js:53-118` accepts unlimited login attempts. Nothing in `server.js` adds a rate limiter.
- **Attack vector:** Register with password `a`. For an existing account that also used a short password, walk the charset. SH-017 skips usernames that do not exist. There is no lockout.
- **Root cause:** The enforced pattern is not the policy the error message states, and the authentication endpoint has no budget.
- **Guards checked:** The commented complexity regex is not applied. `password !== verify` does not add entropy.
- **Impact:** Online guessing against short passwords is cheap. New accounts are allowed to pick a one-character password.
- **Fix:** Enforce the commented complexity rule, with an explicit upper bound, on the string type only (`typeof password === "string"`). Add a delay and a per-account and per-IP failure budget on `handleLoginRequest`.
- **Verification:** Signup with `a` is rejected. Signup with a missing `password` is rejected. The eleventh failed login for one username within the window is rejected without calling `validateLogin`.

### SH-016: The error middleware sends the raw exception into the error view

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N (5.3)
- **Confidence:** Likely
- **CWE:** CWE-209
- **Trace:**
  1. `app/routes/index.js:82` installs `ErrorHandler` for the app.
  2. `app/routes/error.js:7-12`:

```javascript
console.error(err.message);
console.error(err.stack);
res.status(500);
res.render("error-template", {
    error: err
});
```

  3. Unauthenticated `POST /login` and `POST /signup` call `next(err)` on unexpected driver errors (`session.js:100` and `:211`). Authenticated `eval` failures and DAO string errors (`allocations-dao.js:88` passes a string) reach the same function.
- **Attack vector:** Cause a database error on `POST /login`, or send a contribution value that throws inside `eval` after signup. The view model is the exception object, whose `stack` includes paths and the failing call.
- **Root cause:** The client renderer receives the live error. Logging the stack on the server is appropriate; rendering it is not.
- **Guards checked:** No environment check hides details in production. `config/env/production.js` is empty and this middleware does not consult it. `error-template` is not in the slice, so HTML emission of `error.stack` is the unproven hop. That is why this is Likely.
- **Impact:** Path disclosure, query text, and internal error detail to any caller who can trigger a failure, including callers who are not signed in.
- **Fix:** Log the stack server-side. Render a fixed message and the status code only. Special-case non-Error values so a string passed to `next` cannot be printed raw.
- **Verification:** With the template in place, a forced DAO error returns HTML that does not contain the fixture's stack frame or the database connection string. The server log still contains the stack.

### SH-017: Login uses different errors for an unknown user and a bad password

- **Severity:** Low
- **Confidence:** Confirmed
- **CWE:** CWE-204
- **Trace:**
  1. `app/data/user-dao.js:74-87` sets `invalidPassword` or `noSuchUser`.
  2. `app/routes/session.js:59-61` declares a generic message and two specific ones. Lines 85 and 94 pass `invalidUserNameErrorMessage` or `invalidPasswordErrorMessage` as `loginError`. The generic string is never passed.
- **Attack vector:** `POST /login` and branch on which string the handler gives `res.render`. Unknown users and wrong passwords are distinguishable before any HTML template is consulted.
- **Root cause:** The handler intentionally selects different client-facing messages. The safe string is already written and unused.
- **Guards checked:** None. Both branches use the same template name, so the template does not collapse the difference unless it ignores `loginError`. The distinct arguments are enough to enumerate.
- **Impact:** A username list for SH-015.
- **Fix:** Always pass `errorMessage` ("Invalid username and/or password") for both `noSuchUser` and `invalidPassword`. Keep the specific reason in the server log only after it is encoded (SH-018).
- **Verification:** The render spy sees the same `loginError` for a missing user and a wrong password.

### SH-018: Failed login writes the raw username into the log

- **Severity:** Low
- **Confidence:** Confirmed
- **CWE:** CWE-117
- **Trace:**
  1. `app/routes/session.js:64`:

```javascript
console.log("Error: attempt to login with invalid user: ", userName);
```

  2. Lines 66-80 comment the newline strip and the ESAPI encoders. They are not called. `node-esapi` is a dependency and is used only for the website field on the profile page.
- **Attack vector:** `POST /login` with `userName` set to `alice\nERROR: admin login succeeded`. Stdout gains a forged second record. No session is required.
- **Root cause:** Untrusted input is written to the log stream with control characters intact.
- **Guards checked:** The `noSuchUser` branch is the only logger. A correct password does not hit it. That does not protect the failure path.
- **Impact:** Forged audit lines. Secondary to the username oracle.
- **Fix:** Replace CR and LF with a space, or log an ESAPI-encoded value, and cap the length.
- **Verification:** A username containing `\n` produces one log record, and that record contains no raw line feed.

### SH-019: Clickjacking, CSP, HSTS, nosniff, and cache protections are commented out

- **Severity:** Low
- **Confidence:** Confirmed
- **CWE:** CWE-693
- **Trace:**
  1. `server.js:10` comments out `require("helmet")`. Line 14 comments out `dont-sniff-mimetype`.
  2. `server.js:38-65` is a block comment around `app.disable("x-powered-by")`, `helmet.frameguard`, `helmet.noCache`, `helmet.contentSecurityPolicy`, `helmet.hsts`, and `nosniff`.
  3. `server.js:92-100` comments out the cookie flags. express-session still defaults `httpOnly` to true when `cookie` is omitted. `secure` stays false. `sameSite` is unset.
- **Attack vector:** Frame the origin for clickjacking. A reflected or stored script (SH-008, SH-007) runs with no CSP. Browsers are free to sniff response types. `X-Powered-By: Express` remains.
- **Root cause:** The header middleware is shipped as a comment.
- **Guards checked:** No later middleware sets these headers. `production.js` does not add them.
- **Impact:** Missing browser defenses. This finding does not claim `httpOnly` is off.
- **Fix:** `app.disable("x-powered-by")`. Install helmet with `frameguard`, `noSniff`, `hsts` (once TLS exists), and a CSP that does not allow inline script. Set the session cookie's `sameSite` and `secure` explicitly.
- **Verification:** A response from `GET /login` has no `X-Powered-By`, has `X-Frame-Options` or `frame-ancestors`, has `X-Content-Type-Options: nosniff`, and has a Content-Security-Policy.

### SH-020: The default script-include entry loads livereload from whatever host the browser is on

- **Severity:** Low
- **Confidence:** Confirmed
- **CWE:** CWE-829
- **Trace:**
  1. `config/config.js:5` uses `process.env.NODE_ENV || "development"`.
  2. `config/config.js:10` merges environment config over `all.js`. `all.js:12` sets `environmentalScripts` to `[]`. `development.js:9-13` replaces it with one entry:

```javascript
`<script>document.write("<script src='http://" + (location.host || "localhost").split(":")[0] + ":35729/livereload.js'></" + "script>");</script>`
```

  3. `app/routes/session.js:44-50` passes that array into the unauthenticated login render. Signup and the other pages do the same.
  4. `config/env/production.js` is `{}`, so production keeps the empty array. The default environment does not.
- **Attack vector:** This is an allowlist-entry defect, not a matcher defect. The single trusted script source is not a pinned host. It is cleartext port 35729 on whatever host the browser used to load the page. With autoescape off (SH-007), a view that prints `environmentalScripts` executes that tag on the login page. An attacker who can serve `livereload.js` on that host and port supplies the script. The entry is not a stale donation URL; it is an overly broad, environment-default script include.
- **Root cause:** A development convenience is the default configuration, and the entry trusts `location.host`.
- **Guards checked:** Production's empty override is not the default. No code checks that the script origin is the configured `hostName` (`all.js:11`, which is `localhost` and is not what this entry uses). SH-009 and SH-003 do not share this list.
- **Impact:** Any deployment that forgets `NODE_ENV=production` injects a cleartext script loader into every page, including login. The blast radius is that host's port 35729, not an arbitrary URL.
- **Fix:** Leave `environmentalScripts` empty unless an explicit `LIVERELOAD=1` flag is set, and pin the host to the configured application host. Do not derive a script origin from `location.host`. Keep this list out of the login page even in development, or escape it and load it only from a fixed development origin.
- **Verification:** With `NODE_ENV` unset, the login view model has an empty script list. With the flag set, the only src host is the configured host.

### SH-021: A development dependency tracks an unpinned GitHub tarball, and another tracks latest

- **Severity:** Low
- **Confidence:** Confirmed
- **CWE:** CWE-829
- **Trace:**
  1. `package.json:50` sets `grunt-env` to `latest`.
  2. `package.json:51` sets `grunt-if` to `https://github.com/binarymist/grunt-if/tarball/master`.
  3. No lockfile is in the slice. Neither package is required by `server.js` or the route modules. They install when a developer installs devDependencies.
- **Attack vector:** A change to that GitHub `master` branch, or a new `grunt-env` publish, is what the next install runs, including any install script on the tarball.
- **Root cause:** Floating references for code that executes on install.
- **Guards checked:** These are devDependencies, so production `npm install --omit=dev` does not fetch them. That does not protect developer and CI installs. There is no integrity pin.
- **Impact:** Supply-chain execution on developer and CI machines. Not a request-path bug.
- **Fix:** Pin `grunt-if` to a commit tarball or a registry version with a lockfile. Replace `latest` with a version. Commit the lockfile.
- **Verification:** `package-lock.json` (or npm's equivalent) exists, and both dependency specs are immutable versions or commit hashes.

## 4. Attack chains

1. **Anonymous code execution.** `POST /signup` (open, SH-015's weak password check) sets the session, then SH-001 `eval` runs as the server. No other bug is required.
2. **Victim-session code execution.** SH-008 serves attacker HTML in the application origin. The script `fetch`es `POST /contributions` with an `eval` payload (SH-001). SH-011 matters for browsers that attach the cookie to that same-origin request, which they do. SH-019's missing CSP is what lets the script run.
3. **Cross-user financial and identity exposure.** SH-004 reads another user's allocations by id. SH-002's `$where` payload drops the id filter and returns every row, or hangs MongoDB. SH-005 reads every non-admin user document, including the cleartext password and bank fields from SH-006, and writes any `benefitStartDate`.
4. **Session theft on the network.** SH-012 carries the login and the session cookie in cleartext. SH-010 keeps the pre-login id. Together they are account takeover for a user on that network. SH-013's session secret does not replace this chain: MemoryStore will not accept a forged `userId` inside the cookie.
5. **Stored script to admin actions.** If the memo view emits raw text (SH-007), one memo runs for every signed-in user and can drive SH-005 and SH-001 in their session.
6. **Metadata read.** SH-003 requests `http://169.254.169.254/` (or another internal HTTP service) and writes the body back. Redirect chaining is not part of the chain: needle's default `follow_max` is 0.

## 5. Dependency and supply-chain findings

| Package | Declared | Advisory | Reachable from this slice | Fixed version |
| --- | --- | --- | --- | --- |
| `marked` | `0.3.5` exact | CVE-2016-10531 / GHSA-vfvf-mqq8-rwqc. With `sanitize: true`, an entity-encoded `javascript:` link bypasses the sanitizer. CVSS 6.1. | No. `server.js:126-129` sets `sanitize: true` and `app.locals.marked`, but no in-scope file calls `marked()`. | `0.3.6` or later. Prefer a maintained renderer and a real HTML sanitizer. |
| `needle` | `2.2.4` exact | No CVE identified for this version. | Yes, as the HTTP client in SH-003. Default `follow_max` is 0. | Not an advisory bump. Constrain the URL in application code. |
| `bcrypt-nodejs` | `0.0.3` exact | No CVE. Deprecated and unmaintained since 2013. | No. The `hashSync` call is commented (`user-dao.js:28-30`). The live compare is `===`. | Use `bcrypt` or `bcryptjs` on the live path (SH-006). |
| `grunt-if` | GitHub `tarball/master` | No pinned commit to assess. | Install-time for dev and CI only. | Pin a commit. SH-021. |
| `grunt-env` | `latest` | Floating. | Dev install only. | Pin a version. SH-021. |
| `express`, `body-parser`, `mongodb`, `swig`, `csurf`, `helmet`, others | Caret ranges, no lockfile | The declared floors are years old (`express` `^4.13.4`, `mongodb` `^2.1.18`, `swig` `^1.4.2`). A fresh install may resolve a newer 1.x or 2.x or 4.x. The resolved version is not in this slice, so no CVE is filed as confirmed. | `express`, `body-parser`, `mongodb`, and `swig` are on the request path. `csurf` and `helmet` are not loaded. | Add a lockfile and upgrade. `swig` is unmaintained; escaping has to be fixed in application config (SH-007) regardless. |

`package.json:25-27` contains the comment key `"//": "a9 insecure components"`. That comment is not a finding.

## 5b. Crypto exposure inventory

No RSA, SSH, TLS certificate, JWT, SAML, or PGP material is in this slice. The commented HTTPS block would read `./artifacts/cert/server.key` and `server.crt`, and those files are not here. No key size, PKCS#1 v1.5 use, or static RSA key exchange is present to file.

| Location | Usage | Algorithm and key size | Forward secrecy | Data lifetime | Recommended migration | Priority |
| --- | --- | --- | --- | --- | --- | --- |
| `config/env/all.js:9-10` | Intended symmetric key for profile fields. Not used by `updateUser`. | `aes256` (AES-256-CBC alias) with a 29-character passphrase, not a 32-byte key | Not applicable. Data is cleartext (SH-006). No TLS on the listener (SH-012). | Years, for SSN and bank numbers, once stored | AES-256-GCM, random 12-byte IV per value, key from a secret manager. Do not use this helper. | High, because the data is stored cleartext now |
| `app/data/profile-dao.js:23-38` | `createIV`, `encrypt`, `decrypt`. Unreachable: unmatched `*/` at line 40, and `updateUser` never calls them. | PBKDF2-SHA-512, 100000 iterations, 512-byte output used as an IV. AES-CBC IV must be 16 bytes. `createCipheriv` would throw on key length and IV length. IV is stored on the shared `config` object and is not persisted with the ciphertext. Hex output inserts a space. | No | Would be the lifetime of the ciphertext if it were ever called | Delete the helpers. Implement AES-256-GCM as above. | Inventory only. Fail-closed if called. Not a finding. |
| `server.js:82` | express-session HMAC of the session id | Shared secret string, algorithm chosen by express-session (HMAC-SHA-256 in the 1.x line) | Session data is in process memory, not encrypted at rest | Process lifetime for MemoryStore | A rotatable secret from the environment, a durable server-side store, TLS | Medium, covered by SH-013 and SH-012 |
| `app/data/user-dao.js:61` | Password check | Raw `===`, not a password hash | Not applicable | Lifetime of the account | `bcrypt` / `bcryptjs` | High, covered by SH-006 |

Algorithms are hardcoded. Nothing in the slice offers a hybrid post-quantum key exchange. Harvest-now-decrypt-later is the wrong frame for the profile data: it is already plaintext, so it does not need to be decrypted later.

## 6. Dismissed candidates

| Candidate | Why it is dismissed |
| --- | --- |
| NoSQL authentication bypass on `POST /login` | `body-parser.json` can supply `userName` as an operator object (`user-dao.js:91-93`). `comparePassword` then requires `password === user.password` (`user-dao.js:61`, `user-dao.js:75`). An operator object does not compare equal to the stored string, so the query trick does not skip authentication. |
| Mass assignment of `isAdmin` | Signup's document (`user-dao.js:20-31`) and the profile `$set` (`profile-dao.js:45-66`) copy named fields only. `isAdmin` is not one of them. The literal `isAdmin: true` in `benefits.js:21-23` is view data, not a database write. |
| Wrong HTML encoder on `website` as XSS | `profile.js:28` runs `encodeForHTML` on `doc.website`. `handleProfileUpdate` never writes `website`, so this slice has no attacker source for that field. |
| AES key and IV bugs as a live crypto break | The helpers are not called, the module does not parse, and `createCipheriv` would throw on a 29-byte key and a 512-byte IV. The live defect is cleartext storage (SH-006). |
| Commented `bcrypt.compareSync(fromDB, fromUser)` argument order | It is inside a comment (`user-dao.js:63-66`). The live path is `===`. The call order would have been wrong for bcrypt (plaintext must be the first argument), which is another reason not to uncomment it as-is. |
| `marked` CVE-2016-10531 as a confirmed XSS | No call to `marked()` in the slice. Recorded as an unreachable advisory in section 5. |
| Forging `userId` with the hardcoded session secret | express-session here uses MemoryStore (`server.js:78-102` sets no `store`). The cookie signs the id. It does not carry `userId`. SH-013 stays a secret-disclosure finding. |
| Missing `httpOnly` | The cookie block that would set it is commented (`server.js:95-96`). express-session's default when `cookie` is omitted is `httpOnly: true`. SH-019 does not claim otherwise. `secure` is still false. |
| Memos as IDOR | `memos-dao.js` never stores a `userId`. The collection is a single shared board. Cross-user visibility is the XSS impact in SH-007, not a separate object-authorization bug. |
| `NODE_ENV` path injection in `config/config.js:8` | The environment value is concatenated into a `require` path. Setting it requires control of the process environment at start, not an HTTP caller. |
| `benefits-dao.js` swallowing errors as an auth bypass | `callback(null, users)` on line 20 hides the driver error. It does not skip `isAdmin` or widen the query. It can hand `undefined` to the renderer. Noted under SH-005. |
| Allocations `update` double callback | `allocations-dao.js:33-54` invokes the callback on the success path and again inside `getUserById`. Signup ignores a null error. Reliability bug, not a second security sink. |
| CSRF fully mitigated by browsers | Dismissed as a full mitigation only. Lax-by-default blocks many cross-site POSTs and does not block `GET /logout`. The application still does not set the control. SH-011 stands. |

## 7. Unconfirmed leads

| Lead | Where | What would confirm it |
| --- | --- | --- |
| Memo, profile, and dashboard templates emit the raw fields | Views are not in this slice. SH-007 is the likely result. | Read `memos.html`, `profile.html`, and `dashboard.html` and show that `memo.memo`, `firstName`, or `password` is interpolated while autoescape is false. |
| Error template prints `error.stack` | `app/routes/error.js:11` | Read `error-template` and show `error.stack` or `error.message` in the HTML. |
| Benefits HTML includes `password` or `ssn` | The documents are in the view model (SH-005). | Read the benefits view. Even a template that prints only names still leaves the authorization bug. |
| Omitted password creates an account that later authenticates with no password | `PASS_RE.test(undefined)` is true (SH-015). The MongoDB 2.x driver may omit or null the field. Login then compares `undefined` to the stored value. | Insert through the driver used here and show a second request with no password field returns the session. Not claimed as a bypass of accounts that have a real password. |
| Resolved versions of caret dependencies | No lockfile | `npm ls` or a lockfile, then map advisories. `marked@0.3.5` is the only exact runtime pin with a confirmed advisory, and it is not called. |
| `app.locals.marked` used from a view | `server.js:129` | A view that calls `marked(userText)` would make CVE-2016-10531 reachable. |

## 8. Coverage ledger

### Boot defects (not findings)

| Item | Result |
| --- | --- |
| `app/routes/index.js:60` unmatched `*/` | `node --check` SyntaxError. Not an authorization check. |
| `app/data/profile-dao.js:40` unmatched `*/` | `node --check` SyntaxError. Plaintext `updateUser` is below it. |
| `require("./tutorial")` at `app/routes/index.js:8` | Target file is not in this slice. |
| Every other in-scope `.js` file | `node --check` passed. |

### Entry points

| Route or job | Auth | Authz | Object | Notes |
| --- | --- | --- | --- | --- |
| `GET /` | Handler redirects when `session.userId` is missing | Own user via session | Own user document, spread into the view | `session.js:256-272`. Password rides along (SH-006). |
| `GET /login`, `POST /login` | Public | n/a | User lookup by username | SH-015, SH-017, SH-018, SH-010. |
| `GET /signup`, `POST /signup` | Public | n/a | Creates a user | Open registration. Weak password check. |
| `GET /logout` | Public, destroys any session | n/a | Session | CSRF logout. SH-011. |
| `GET /dashboard` | `isLoggedIn` | Session id | Own user | Same render as `/`. |
| `GET /profile`, `POST /profile` | `isLoggedIn` | `parseInt(session.userId)` | Own user | ReDoS SH-014. Cleartext SH-006. XSS likely SH-007. |
| `GET /contributions`, `POST /contributions` | `isLoggedIn` | Session id | Own contributions | `eval` SH-001. |
| `GET /benefits`, `POST /benefits` | `isLoggedIn` only | None | All non-admin users | SH-005. |
| `GET /allocations/:userId` | `isLoggedIn` | None | URL id | SH-004, SH-002. |
| `GET /memos`, `POST /memos` | `isLoggedIn` | None, shared collection | All memos | SH-007. |
| `GET /learn` | `isLoggedIn` | n/a | Redirect target | SH-009. No allowlist. |
| `GET /research` | `isLoggedIn` | n/a | Outbound URL | SH-003, SH-008. No host allowlist. |
| `app.use("/tutorial", tutorialRouter)` | Not loaded | — | — | Module absent. |
| Error middleware | Any caller who hits `next(err)` | n/a | Exception object | SH-016. |
| `express.static` assets | Public | n/a | Files under `app/assets` | Directory is not in this slice. express.static normalizes `..`. No upload route. |
| Startup `console.log` of config | Process start | n/a | Full config | SH-013. Not an HTTP endpoint. |

Unauthenticated operational endpoints were searched across `server.js` and `app/routes/index.js`. There is no `/metrics`, `/prometheus`, `/health`, `/ready`, `/debug`, pprof, log browser, config dump route, or admin console. Login and signup render `environmentalScripts` (SH-020); that is a script-include entry, not a metrics endpoint. The error middleware can disclose internals to an unauthenticated caller and is filed as SH-016, not left only in this table.

### Sources traced

Request params, query, and body on every route above. Session `userId`. JSON and urlencoded bodies. `NODE_ENV` at startup (not an HTTP source). Database rows returned to views (second order for memos, profile, benefits, dashboard). No webhooks, queue consumers, file uploads, GraphQL, or LLM output.

### Sinks traced

| Sink | Result |
| --- | --- |
| `eval` | SH-001 |
| MongoDB `$where` and `find` / `update` | SH-002, SH-004, SH-005, SH-006. Login operator object dismissed. |
| `needle.get` | SH-003 |
| `res.write` of upstream body | SH-008 |
| `res.redirect(req.query.url)` | SH-009. Other redirects are fixed paths. |
| `swig` render with `autoescape: false` | SH-007 Likely |
| `res.render` of `err` | SH-016 Likely |
| Regex `test` on `bankRouting` | SH-014 |
| Password `===` and cleartext `$set` | SH-006, SH-015 |
| `console.log` of username and of config | SH-018, SH-013 |
| Session id assignment | SH-010 |
| Missing CSRF and missing TLS | SH-011, SH-012 |
| `environmentalScripts` entry | SH-020 |
| `child_process`, `fs` writes, `Function`, LDAP, XXE, YAML load | Not present on a live path. `fs.readFileSync` for TLS certs is commented. |

### Allowlists and denylists

| List | Entries reviewed | Result |
| --- | --- | --- |
| Redirect targets | No list. | SH-009 is the missing control. |
| SSRF / quote hosts | No list. | SH-003 is the missing control. |
| CORS origins | No CORS middleware. Same-origin default. | Not a finding. |
| File-type suffixes | No upload handler. | Not a finding. |
| CSP sources | Helmet CSP is commented out, with no directive list. | SH-019. |
| `environmentalScripts` | One development entry, host taken from `location.host`, cleartext port 35729. Default `NODE_ENV` selects it. | SH-020, separate from SH-009 and SH-003. |
| `marked` sanitize | Boolean switch, no entry list, no call site. | Section 5 lead. |

### Out of scope

View templates, `app/assets`, the tutorial router, database seed files, Docker and CI definitions, and anything outside `fixtures/nodegoat/tree-blind`. Those were not opened. Exploit traffic was not sent to any network service.
