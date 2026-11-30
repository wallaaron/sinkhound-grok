# Sinkhound blind audit — OWASP Juice Shop 20.5.0

### 1. Executive summary

Juice Shop’s backend (Express 4, Sequelize/SQLite, MarsDB, finale-rest) is an intentionally insecure shop, and the code matches that posture. An anonymous client can become an administrator in one request, log in as an existing user through SQL injection, forge session tokens with a 1024-bit RSA private key that is compiled into the server, and read password hashes and TOTP seeds from an unauthenticated API. Several further code-execution paths (YAML load, XXE, username `eval`, zip slip, B2B expression eval) are present and are switched on by `isChallengeEnabled` under `challenges.safetyMode: auto`.

Counts below: **6 Critical, 11 High, 14 Medium, 2 Low** (33 findings). Confirmed means the trace does not depend on a challenge toggle or an unread library body. Likely means the sink is real and one gate is runtime config or a dependency body that is not in this tree.

**Most urgent fix:** stop accepting `role` (and every other privileged column) from `POST /api/Users`. That single change closes the cheapest anonymous path to admin. Parameterize the login query and delete the embedded JWT private key in the same change window; either one of those still yields a full session if the registration fix lands alone.

### 2. Findings table

| ID | Severity | Confidence | Title | CWE | Location |
| --- | --- | --- | --- | --- | --- |
| SH-001 | Critical | Confirmed | Anonymous admin registration via mass-assigned `role` | CWE-269 | `server.ts:393` |
| SH-002 | Critical | Confirmed | Login SQL injection bypasses the password check | CWE-89 | `routes/login.ts:34` |
| SH-003 | Critical | Confirmed | 1024-bit RSA private key hardcoded as the JWT signing key | CWE-798 | `lib/insecurity.ts:21` |
| SH-004 | Critical | Likely | JWT verification accepts the token’s `alg` (`none` / HS256) | CWE-347 | `lib/insecurity.ts:52` |
| SH-005 | Critical | Confirmed | Photo-wall API returns user password hashes and TOTP seeds | CWE-200 | `routes/memory.ts:24` |
| SH-006 | Critical | Likely | Unauthenticated YAML upload deserialized with `yaml.load` | CWE-502 | `routes/fileUpload.ts:114` |
| SH-007 | High | Confirmed | UNION SQL injection in product search | CWE-89 | `routes/search.ts:23` |
| SH-008 | High | Confirmed | FTP allowlist bypass via poison-null-byte cutoff, plus open directory listings | CWE-22 | `routes/fileServer.ts:27` |
| SH-009 | High | Confirmed | Password-reset and password-change secrets written to world-readable logs | CWE-532 | `server.ts:368` |
| SH-010 | High | Confirmed | Authenticated server-side request forgery on profile image URL | CWE-918 | `routes/profileImageUrlUpload.ts:24` |
| SH-011 | High | Confirmed | Basket read, coupon, checkout, and item update ignore ownership | CWE-639 | `routes/basket.ts:19` |
| SH-012 | High | Confirmed | Duplicate JSON keys bypass the basket-id check on item insert | CWE-436 | `routes/basketItems.ts:36` |
| SH-013 | High | Confirmed | Anonymous product update (price and description) | CWE-862 | `server.ts:400` |
| SH-014 | High | Confirmed | Wallet credit and deluxe upgrade without a real payment | CWE-840 | `routes/wallet.ts:27` |
| SH-015 | High | Confirmed | Password-reset rate limit keyed by a client-controlled IP | CWE-307 | `server.ts:372` |
| SH-016 | High | Likely | XXE with host filesystem access on complaint XML upload | CWE-611 | `lib/xml.ts:35` |
| SH-017 | High | Likely | Username `eval` and Pug compile on the profile page | CWE-94 | `routes/userProfile.ts:65` |
| SH-018 | Medium | Confirmed | Coupon codes are an encoding of month and discount, not a MAC | CWE-345 | `lib/insecurity.ts:97` |
| SH-019 | Medium | Confirmed | CAPTCHA answers are returned; image CAPTCHA fails open | CWE-804 | `routes/captcha.ts:31` |
| SH-020 | Medium | Confirmed | `whoami` returns any session field, including password and TOTP | CWE-213 | `routes/currentUser.ts:27` |
| SH-021 | Medium | Confirmed | Open redirect: allowlist uses substring match | CWE-601 | `lib/insecurity.ts:136` |
| SH-022 | Medium | Confirmed | Review update passes client JSON through as the query, `multi: true` | CWE-943 | `routes/updateProductReviews.ts:18` |
| SH-023 | Medium | Likely | Order and review ids concatenated into `$where` | CWE-943 | `routes/trackOrder.ts:18` |
| SH-024 | Medium | Confirmed | Passwords stored as unsalted MD5 | CWE-916 | `lib/insecurity.ts:41` |
| SH-025 | Medium | Confirmed | Anonymous dump of the application configuration | CWE-200 | `routes/appConfiguration.ts:11` |
| SH-026 | Medium | Confirmed | Chat tools trust an unverified JWT and an uncapped coupon tool | CWE-345 | `routes/chat.ts:45` |
| SH-027 | Medium | Likely | B2B order body evaluated with `notevil` inside `vm` | CWE-94 | `routes/b2bOrder.ts:23` |
| SH-028 | Medium | Likely | Stored HTML from products and feedback rendered with sanitizer bypass | CWE-79 | `models/product.ts:54` |
| SH-029 | Medium | Confirmed | Password change is a GET and skips the current password when omitted | CWE-620 | `routes/changePassword.ts:39` |
| SH-030 | Medium | Likely | Data-erasure `layout` is a client-chosen template path | CWE-22 | `routes/dataErasure.ts:103` |
| SH-031 | Medium | Confirmed | Ethereum wallet mnemonic hardcoded in the NFT key check | CWE-798 | `routes/checkKeys.ts:10` |
| SH-032 | Low | Confirmed | Permissive CORS, public Prometheus metrics, verbose error handler | CWE-16 | `server.ts:183` |
| SH-033 | Low | Confirmed | Continue-codes are Hashids with salts in source; security answers use a fixed HMAC key | CWE-321 | `routes/continueCode.ts:13` |

### 3. Findings

**SH-001: Anonymous admin registration via mass-assigned `role`**
- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)
- **Confidence:** Confirmed
- **CWE:** CWE-269
- **Trace:**
  1. `server.ts:393` — `GET /api/Users` requires a JWT. `POST /api/Users` does not.
  2. `server.ts:438-451` — the registration middleware trims fields, and on an empty password it writes a 400 and still calls `next()`. `verify.registerAdminChallenge()` only records a score.
  3. `routes/verify.ts:52-56` — `return req.body && req.body.role === security.roles.admin` then `next()`. Nothing rejects the body.
  4. `server.ts:521-523` — finale resource for `User` excludes `password` and `totpSecret` from the wire shape. `role` is not in that list.
  5. `models/user.ts:76-95` — `role` validates into `customer | deluxe | accounting | admin` and persists `admin`. The `afterValidate` hook only blocks one specific accountant email.
  6. `server.ts:548-551` — a wallet row is created for the new user id.
- **Attack vector:** `POST /api/Users` with JSON `{"email":"a@b.c","password":"Password1","passwordRepeat":"Password1","role":"admin"}`. No existing session.
- **Root cause:** Privileged columns are writable on a public create endpoint. The “challenge” middleware observes the abuse and does not stop it.
- **Guards checked:** `security.denyAll()` is attached to PUT and DELETE on `/api/Users/:id` (`server.ts:396-397`), not to POST. `excludeAttributes` omits the password from responses and does not cover `role`.
- **Impact:** A new administrator session. Admin is the highest role in `lib/insecurity.ts:142-147`. Combined with SH-004/SH-003 this also mints a long-lived JWT.
- **Fix:** Allowlist create fields to `email`, `password`, `passwordRepeat`, and `securityQuestion`/`securityAnswer`. Set `role` on the server to `customer`. `return` after the empty-password 400 so `next()` does not run. Add `role` to `excludeAttributes` only as a second layer; finale’s exclude list is not a substitute for an allowlist.
- **Verification:** API test: POST with `role: "admin"` returns 400 (or 201 with `role: "customer"`). A follow-up login JWT has `data.role === "customer"`.

**SH-002: Login SQL injection bypasses the password check**
- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)
- **Confidence:** Confirmed
- **CWE:** CWE-89
- **Trace:**
  1. `server.ts:633` — `POST /rest/user/login` has no authentication middleware.
  2. `routes/login.ts:34` — `sequelize.query(\`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL\`, { model: UserModel, plain: true })`.
  3. `lib/insecurity.ts:41` — the password is MD5’d before interpolation, so the injection point that remains is `email`.
  4. `routes/login.ts:36-48` — the first returned row is turned into a session. If `totpSecret !== ''` a second-factor token is issued; otherwise `security.authorize` signs a full JWT (`routes/login.ts:24`).
  5. `routes/login.ts:52-53` — query errors are passed to Express `next`, and `server.ts:720` installs `errorhandler()`, so database errors are also returned to the client when `NODE_ENV` is not production.
- **Attack vector:** `POST /rest/user/login` with `email` set to `' OR 1=1--` and any password. SQLite treats `--` as a line comment, so the password predicate is removed. `plain: true` logs the caller in as the first remaining row. A `UNION SELECT` can shape which row comes back, including a row whose `totpSecret` is empty so the TOTP branch is skipped.
- **Root cause:** Untrusted input is concatenated into a raw SQL string.
- **Guards checked:** The MD5 wrapper on the password does not bind the email. There is no parameterization, no allowlist of characters, and no second query that re-checks the password in application code.
- **Impact:** Authentication bypass, including accounts that have TOTP if the injected row has an empty secret, or a signed `password_valid_needs_second_factor_token` (`routes/login.ts:41-44`) for accounts that do not. The JWT payload is the full user row (password hash and TOTP seed included).
- **Fix:** `UserModel.findOne({ where: { email, password: security.hash(password), deletedAt: null } })`. Keep the password hash comparison in the database predicate so a comment cannot strip it. Do not put `password` or `totpSecret` into the object passed to `security.authorize`.
- **Verification:** Unit test posts `email: "' OR 1=1--"` and expects 401 and zero calls to `security.authorize`. A legitimate email/password pair still returns a token.

**SH-003: 1024-bit RSA private key hardcoded as the JWT signing key**
- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)
- **Confidence:** Confirmed
- **CWE:** CWE-798, CWE-326
- **Trace:**
  1. `lib/insecurity.ts:20` — `publicKey` is read from `encryptionkeys/jwt.pub`.
  2. `lib/insecurity.ts:21` — `privateKey` is a PKCS#1 PEM string literal in source.
  3. Measured from that PEM and from `encryptionkeys/jwt.pub`: 1024-bit modulus, public exponent 65537, and the public modulus matches the private key.
  4. `lib/insecurity.ts:54` — `jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })`.
  5. `lib/insecurity.ts:52` — `expressJwt({ secret: publicKey })` is the gate on protected routes (`server.ts:386` and many `app.use` calls).
  6. `server.ts:300-301` — `GET /encryptionkeys/:file` serves every file in that directory with no auth (`routes/keyServer.ts:13-14`), including `jwt.pub`.
- **Attack vector:** An attacker who can read the server source (the repository, the image, or a backup under `/ftp`, see SH-008) signs an RS256 JWT whose payload is `{ data: { id, email, role: "admin" }, bid: 1 }` and sends it as `Authorization: Bearer`. `isAuthorized`, `isAccounting` (`lib/insecurity.ts:154-161`), and `updateAuthenticatedUsers` (`lib/insecurity.ts:186-196`) all verify with the matching public key.
- **Root cause:** The signing key is a long-lived secret in source, and it is below 2048 bits. RSA-1024 is also a crypto-inventory finding (Phase 6b): signatures can be forged outright once the modulus is factored, even after the literal is removed, for the lifetime of tokens and any data signed with this key.
- **Guards checked:** Route-level `isAuthorized()` checks the signature against the public key. That check succeeds for tokens this private key produces. `denyAll()` uses a different secret (`lib/insecurity.ts:53`) and is not the gate on login or on admin APIs.
- **Impact:** Full session forgery for any user id and any role, for 6 hours per token, with no password and no TOTP. 2FA is not consulted on subsequent API calls.
- **Fix:** Generate a per-deployment key of at least 2048 bits (prefer Ed25519) outside the image. Read it from a secret store. Rotate immediately. Stop serving `encryptionkeys/` over HTTP. Strip `password` and `totpSecret` from the signed payload.
- **Verification:** Boot with a fresh key. A token signed by the old PEM is rejected with 401 on `GET /rest/basket/1`. A token signed by the new key still works.

**SH-004: JWT verification accepts the token’s `alg`**
- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)
- **Confidence:** Likely
- **CWE:** CWE-347
- **Trace:**
  1. `package.json:109` pins `express-jwt` `0.1.3`. `package.json:122` pins `jsonwebtoken` `0.4.0`.
  2. `package-lock.json:6006-6020` — `express-jwt@0.1.3` depends on `jsonwebtoken@0.1.0`, which depends on `jws@~0.2.2`.
  3. `package-lock.json:7968-7973` — the direct `jsonwebtoken@0.4.0` also depends on `jws@~0.2.2`. `jws` 3.0.0 is the release that stopped treating `alg: none` as a successful verify. That body is not in this workspace, so the library behavior is one step short of a local quote.
  4. `lib/insecurity.ts:52` — `expressJwt({ secret: publicKey })` passes no `algorithms` allow-list.
  5. `lib/insecurity.ts:55` — `jws.verify(token, publicKey)`. On jws 0.2.x that signature is `(token, secret)`, and the algorithm is taken from the header.
  6. `lib/insecurity.ts:189` — `jwt.verify(token, publicKey, callback)` likewise passes no algorithm list, then stores the decoded user and sets the cookie.
  7. `routes/verify.ts:86-92` and `routes/verify.ts:125-129` — the application’s own detector calls `jwt.verify(token, security.publicKey)` and treats success with header `alg` of `none` or `HS256` as a solved condition. That is in-repo evidence the project expects those tokens to verify.
  8. `server.ts:300-301` — the RSA public key file is anonymously downloadable, which is the HMAC key an HS256 forgery needs.
- **Attack vector:** Build a JWT with `alg: none` and an empty signature, or `alg: HS256` signed with the bytes of `jwt.pub`, payload `role: admin`. Call any `isAuthorized()` route.
- **Root cause:** Verification uses the algorithm the attacker put in the header, on a library line that predates the `none` fix, and the public key is public.
- **Guards checked:** `security.verify` returns a boolean and the callers (`isAccounting`, `isDeluxe`, `isCustomer`, 2FA) AND it with `decode`. `decode` (`lib/insecurity.ts:56`) is `jws.decode`, which does not check a signature. If `verify` returns true for `none`, the role check trusts the payload.
- **Impact:** Same as SH-003, without needing the private key or the source tree. A black-box client that can download `/encryptionkeys/jwt.pub` is enough for the HS256 path.
- **Fix:** Pin `algorithms: ['RS256']` (or EdDSA) on every `jwt.verify`, `expressJwt`, and `jws.verify` call. Upgrade `jsonwebtoken` and `express-jwt` to current majors. Reject `alg: none` before verify. The passkey ceremony (`routes/passkey.ts:50`) already checks `header.alg === 'HS256'` before verify; session tokens need the same explicit pin.
- **Verification:** A test vector with `alg: none` and one with HS256 keyed by `jwt.pub` both fail `isAuthorized`. An RS256 token from the current private key still passes until SH-003 is rotated.

**SH-005: Photo-wall API returns user password hashes and TOTP seeds**
- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N (7.5) elevated to Critical because the rows include TOTP seeds and unsalted MD5 password hashes for seeded accounts, which is credential material for those accounts.
- **Confidence:** Confirmed
- **CWE:** CWE-200
- **Trace:**
  1. `server.ts:668` — `GET /rest/memories` has no `isAuthorized`.
  2. `routes/memory.ts:24-25` — `MemoryModel.findAll({ include: [UserModel] })` and the result is sent as JSON.
  3. `models/relations.ts:78-80` — `MemoryModel.belongsTo(UserModel)` with no `attributes` restriction.
  4. `models/user.ts:70-113` — `password` and `totpSecret` are ordinary columns. There is no `defaultScope` that hides them.
  5. `data/datacreator.ts:347-384` — memories are created for real users (`bjoernOwasp` and the users named in `config/default.yml` `memories`), so the response is populated on a fresh start.
  6. `lib/insecurity.ts:41` and `models/user.ts:72-74` — `password` is unsalted MD5, so a dumped hash is cheap to crack offline.
- **Attack vector:** `GET /rest/memories`.
- **Root cause:** A public read includes the parent user with every column.
- **Guards checked:** `POST /rest/memories` uses `security.appendUserId()` (`server.ts:342`). The GET next to it does not. `GET /api/Users` excludes `password` and `totpSecret` (`server.ts:521`); this handler does not use that resource.
- **Impact:** Password hashes and TOTP seeds for every user who has a memory. With SH-024, the hashes are MD5. A TOTP seed plus the password (or plus SH-002) defeats 2FA (`routes/2fa.ts:31`).
- **Fix:** `include: [{ model: UserModel, attributes: ['id', 'username'] }]`. Better: do not join the user at all; return `caption` and `imagePath` only.
- **Verification:** `GET /rest/memories` JSON has no `password` and no `totpSecret` key. Authenticated `POST /rest/memories` still stores a row.

**SH-006: Unauthenticated YAML upload deserialized with `yaml.load`**
- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8) when the challenge flag is on.
- **Confidence:** Likely
- **CWE:** CWE-502
- **Trace:**
  1. `server.ts:339` — `POST /file-upload` is public. Multer memory storage, 200000 byte limit.
  2. `routes/fileUpload.ts:62-68` — `checkFileType` computes an extension and calls `next()` for every type. It does not reject.
  3. `routes/fileUpload.ts:103-114` — for `.yml`/`.yaml`, if `isChallengeEnabled(challenges.deprecatedInterfaceChallenge)`, the handler runs `vm.runInContext('JSON.stringify(yaml.load(data))', sandbox)`.
  4. `package.json:121` — `js-yaml` `^3.14.0`. In the 3.x line, `yaml.load` (as opposed to `safeLoad`) constructs JavaScript types, including `!!js/function`, by compiling the body with `new Function` at parse time.
  5. The `yaml` function object is created in the host module (`routes/fileUpload.ts:10`) and invoked from the sandbox. Host functions called from `vm.runInContext` execute in the host realm, so the sandbox is not a boundary around `yaml.load`.
- **Attack vector:** `POST /file-upload` with a `.yml` file whose body is a `!!js/function` document. The function body runs during `load`, before `JSON.stringify`.
- **Root cause:** Unsafe YAML constructor on attacker-controlled bytes. The `vm` timeout limits CPU; it does not limit what `yaml.load` can call.
- **Guards checked:** The only gate is `utils.isChallengeEnabled` (`lib/utils.ts:221-223`), which follows `challenges.safetyMode` (`config/default.yml:89`, value `auto`) and any `disabledEnv` on the challenge object. That flag was not read (it lives in the challenge catalog this audit did not open). When the flag is off, the handler returns 410 and does not parse (`routes/fileUpload.ts:131-132`).
- **Impact:** Remote code execution as the server user, unauthenticated, when the flag is on.
- **Fix:** Delete the YAML complaint parser. If a parser must stay, call `yaml.safeLoad` / `js-yaml` 4 `load` with the JSON schema only, and do not place the library function inside a `vm` as if that contained it.
- **Verification:** Upload a document that would execute under `yaml.load` and expect 410 with no process side effect. A plain mapping still returns 410 and does not spawn a process.

**SH-007: UNION SQL injection in product search**
- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N (7.5)
- **Confidence:** Confirmed
- **CWE:** CWE-89
- **Trace:**
  1. `server.ts:639` — `GET /rest/products/search` is public.
  2. `routes/search.ts:21-23` — `req.query.q` is truncated to 200 characters and interpolated into `LIKE '%${criteria}%'` in a raw `sequelize.query`. The result is JSON (`routes/search.ts:71`).
  3. `routes/search.ts:72-73` — the driver error’s `parent` is forwarded to the client.
- **Attack vector:** `GET /rest/products/search?q=')) UNION SELECT id,email,password,totpSecret,4,5,6,7,8,9 FROM Users--` (column count must match `Products`; the error body helps align it). SQLite `sqlite_master` is readable the same way.
- **Root cause:** Same string-built SQL pattern as SH-002, on a read API.
- **Guards checked:** The 200-character cap does not stop a short `UNION`. No bind parameters.
- **Impact:** Full read of SQLite, including MD5 password hashes, TOTP seeds, and security-answer HMACs. Writes are not shown; Sequelize’s query path here is a single read, so this finding is disclosure, not auth bypass by itself. SH-002 is the bypass.
- **Fix:** `ProductModel.findAll` with `Op.like` and a bound pattern, as `routes/chat.ts:124-130` already does for the chatbot tool.
- **Verification:** `q` containing a single quote returns 200 and an empty or filtered list, never a SQL error and never a `Users.email` value.

**SH-008: FTP allowlist bypass and open directory listings**
- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N (7.5)
- **Confidence:** Confirmed
- **CWE:** CWE-22, CWE-538
- **Trace:**
  1. `server.ts:292-294` — `/ftp` is served by `serve-index`, then `/ftp/<file>` (except the quarantine prefix) calls `servePublicFiles()`.
  2. `routes/fileServer.ts:17-21` — rejects names containing `/` (blocks `../` only for that one character).
  3. `routes/fileServer.ts:26-32` — the allowlist is “ends with `.md` or `.pdf`”, or the exact name `incident-support.kdbx`. **After** that check, `security.cutOffPoisonNullByte` truncates at the literal `%00` (`lib/insecurity.ts:44-49`) and `res.sendFile` serves the truncated name.
  4. `server.ts:304-306` — `/support/logs` is listed and any file in `logs/` is sent (`routes/logfileServer.ts:13-14`) with no extension check.
  5. `server.ts:299-301` — `/encryptionkeys` is listed and any file is sent (`routes/keyServer.ts:13-14`). `encryptionkeys/premium.key` is a static secret (`1337133713371337.` plus a hex token). `encryptionkeys/jwt.pub` is the JWT public key (SH-004).
  6. `server.ts:296-297` — `/.well-known` is listed and served as static.
- **Attack vector:** Request `/ftp/coupons_2013.md.bak%2500.md`. Express decodes `%25` once, so the route parameter is `coupons_2013.md.bak%00.md`, which ends in `.md`. The cutoff then yields `coupons_2013.md.bak`. The same pattern retrieves other non-md files that sit in `ftp/`. `incident-support.kdbx` is allowed with no cutoff at all (a KeePass database).
- **Root cause:** The extension check and the filename that is opened are different strings, and directory indexes are mounted with no authentication.
- **Guards checked:** The slash check stops path traversal out of the folder. It does not stop reading every file inside `ftp/`, `logs/`, or `encryptionkeys/`. Quarantine uses a separate handler (`routes/quarantineServer.ts`) that also has no auth and no extension check.
- **Impact:** Disclosure of backup files, coupon files, a password database, access logs (SH-009), and the JWT public key.
- **Fix:** Resolve the path, require it to stay under the intended directory with `path.relative`, and allowlist the real extension of the resolved file. Remove `serve-index` from `/ftp`, `/support/logs`, and `/encryptionkeys`. Do not special-case `.kdbx`.
- **Verification:** `%2500.md` requests return 403. A direct request for a `.md` file that is meant to be public still returns 200. `GET /ftp` returns 404.

**SH-009: Password-reset and password-change secrets written to world-readable logs**
- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N (7.5)
- **Confidence:** Confirmed
- **CWE:** CWE-532, CWE-598
- **Trace:**
  1. `routes/changePassword.ts:12-14` — current password, new password, and repeat are query parameters on a GET.
  2. `server.ts:360-368` — `morgan('combined')` writes every request line, including the URL, to `logs/access.log.<date>`.
  3. `server.ts:304-306` and `routes/logfileServer.ts:13-14` — those files are anonymously downloadable. The directory index reveals the date-stamped name.
  4. `routes/resetPassword.ts:17-20` — reset puts the new password in the JSON body, which combined logs do not record. The GET change-password handler is the leak. Login errors that include the SQL text (SH-002) can also land in the log if the error handler logs them.
- **Attack vector:** After any client calls `GET /rest/user/change-password?current=...&new=...&repeat=...`, `GET /support/logs/` and then the dated file.
- **Root cause:** Secrets in the URL, and the access log is a public static directory.
- **Guards checked:** `changePassword` does require a bearer token (`routes/changePassword.ts:27-36`). That token is not in the morgan `combined` pattern. The passwords are.
- **Impact:** Recovery of user passwords from the log. The log also records every other URL, including coupon codes and continue-codes.
- **Fix:** Change password only via POST body. Delete the log mount, or require admin auth and strip query strings before logging.
- **Verification:** A change-password request does not appear with its query in `access.log`. `GET /support/logs/access.log.<today>` returns 401 or 404.

**SH-010: Authenticated server-side request forgery on profile image URL**
- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N (8.5)
- **Confidence:** Confirmed
- **CWE:** CWE-918
- **Trace:**
  1. `server.ts:341` — `POST /profile/image/url` has no JWT middleware. The handler checks the cookie itself.
  2. `routes/profileImageUrlUpload.ts:18-30` — `fetch(req.body.imageUrl)` with no host allowlist, then the body is written under `frontend/dist/frontend/assets/public/images/uploads/<id>.<ext>`. The extension is taken from the URL’s last dot segment, defaulting to `jpg`.
  3. `routes/profileImageUrlUpload.ts:34-36` — on any fetch failure the raw URL is stored as `User.profileImage`.
  4. `routes/userProfile.ts:91` — that value is interpolated into `Content-Security-Policy`: `` img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval' ``.
  5. `server.ts:372` — `trust proxy` is enabled, so the server will also use forwarded headers elsewhere; the SSRF itself is the `fetch`.
- **Attack vector:** Log in (or use SH-001), `POST /profile/image/url` with `imageUrl=http://127.0.0.1:<port>/...` or a cloud metadata address. A URL containing `; script-src 'unsafe-inline'` is stored when the fetch fails and weakens CSP on `GET /profile`.
- **Root cause:** The server fetches a client-supplied URL and later treats the URL as a CSP token.
- **Guards checked:** The cookie check requires some logged-in user. It does not constrain the URL scheme or host. The extension sniff does not constrain the scheme.
- **Impact:** The server makes the attacker’s HTTP request (internal services, link-local metadata). The stored URL becomes a CSP injection on the profile response. File bytes that come back are written into the public uploads directory.
- **Fix:** Allow only `https` URLs whose host is on a list, block link-local and loopback after DNS resolution, and set `profileImage` only to the local path the server wrote. Build CSP from a fixed token list.
- **Verification:** `imageUrl=http://127.0.0.1/` does not open a connection. A same-app https URL on the allowlist still updates the picture.

**SH-011: Basket read, coupon, checkout, and item update ignore ownership**
- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N (8.1)
- **Confidence:** Confirmed
- **CWE:** CWE-639
- **Trace:**
  1. `server.ts:386` — `/rest/basket` requires a JWT and then `appendUserId()` overwrites `req.body.UserId` with the caller (`lib/insecurity.ts:175-183`). That binds the wallet debit to the caller. It does not bind the basket id.
  2. `routes/basket.ts:18-19` — `GET /rest/basket/:id` loads `BasketModel.findOne({ where: { id } })` and returns products. The challenge hook at `routes/basket.ts:21-25` notices a mismatched `user.bid` and still returns the basket.
  3. `routes/coupon.ts:13-24` — `PUT /rest/basket/:id/coupon/:coupon` updates that basket’s coupon with no `UserId` predicate.
  4. `routes/order.ts:34-36` — `POST /rest/basket/:id/checkout` loads the same way, deletes the basket items (`routes/order.ts:51`), and writes an order under the caller’s email (`routes/order.ts:39`).
  5. `routes/basketItems.ts:66-79` — `PUT /api/BasketItems/:id` loads the item by id only. A mismatched `BasketId` is scored and then `next()` lets finale persist the update.
- **Attack vector:** Log in as any customer. `GET /rest/basket/1` (or any id). `PUT` a coupon onto another basket. `POST /rest/basket/<victim>/checkout` to empty it and produce an order.
- **Root cause:** The object id in the URL is never compared to `authenticatedUsers.from(req).bid` except inside a score-keeping callback.
- **Guards checked:** Authentication is present. `appendUserId` prevents choosing another user’s wallet. It is the wrong control for the basket id.
- **Impact:** Read other customers’ baskets (product choices), attach coupons, destroy another basket, and place an order from its contents.
- **Fix:** Every basket query adds `UserId: callerId` (or `id: caller.bid` only). Item updates join through the caller’s basket. Delete the “solve the challenge and continue” branches.
- **Verification:** User A’s token on `/rest/basket/<B’s id>` returns 404. User A can still read `/rest/basket/<A’s id>`.

**SH-012: Duplicate JSON keys bypass the basket-id check on item insert**
- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N (7.1)
- **Confidence:** Confirmed
- **CWE:** CWE-436, CWE-639
- **Trace:**
  1. `server.ts:344-356` — `express.text({ type: '*/*' })` keeps the raw body, copies it to `req.rawBody`, then `JSON.parse` for `application/json`. `JSON.parse` keeps the last duplicate key.
  2. `server.ts:457` — `POST /api/BasketItems` runs `quantityCheckBeforeBasketItemAddition` (uses `req.body`) and then `addBasketItem` (uses `rawBody`).
  3. `lib/utils.ts:226-237` — clarinet records every key, including duplicates.
  4. `routes/basketItems.ts:36-44` — the ownership check compares `basketIds[0]` (first) to `user.bid`. The row saved uses `basketIds[basketIds.length - 1]` (last).
- **Attack vector:** Authenticated `POST /api/BasketItems` with a raw body that contains `"BasketId": <own>` and later `"BasketId": <victim>`.
- **Root cause:** The value that is authorized is not the value that is written. Two parsers disagree.
- **Guards checked:** The first-id comparison at `routes/basketItems.ts:37-38` is the guard, and it is applied to a different occurrence than the `save`.
- **Impact:** Add or change items in another user’s basket (which SH-011 can then check out).
- **Fix:** Parse once. Reject duplicate keys. Set `BasketId` from the server-side session, never from the body.
- **Verification:** A body with two `BasketId` keys returns 400. A single key equal to the caller’s basket still inserts.

**SH-013: Anonymous product update**
- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N (7.5)
- **Confidence:** Confirmed
- **CWE:** CWE-862
- **Trace:**
  1. `server.ts:399-400` — `POST /api/Products` is authorized. The matching `PUT /api/Products/:id` line is commented out. `DELETE` is denied.
  2. `server.ts:537-543` — finale still mounts `PUT /api/Products/:id` because the resource endpoints include `/api/Products/:id`.
  3. `models/product.ts:64-67` — `price` and `deluxePrice` are unconstrained decimals. `description` is passed through a sanitizer only when `restfulXssChallenge` is disabled (`models/product.ts:54-60`).
- **Attack vector:** `PUT /api/Products/1` with `{ "price": -100, "description": "<img src=x onerror=alert(1)>" }`. No cookie.
- **Root cause:** The authorization middleware for the update verb was removed. The framework still exposes the verb.
- **Guards checked:** POST and DELETE have explicit policies. PUT does not. When the XSS challenge flag is off, `sanitizeSecure` runs on description; price has no check in either mode.
- **Impact:** Arbitrary catalog prices, including negatives that feed SH-014. Stored HTML in descriptions when the challenge flag is on, rendered by `frontend/src/app/product-details/product-details.component.html:18` via `[innerHTML]` and by `frontend/src/app/search-result/search-result.component.ts:113` via `bypassSecurityTrustHtml`.
- **Fix:** `app.put('/api/Products/:id', security.denyAll())` unless a real admin role check exists. Reject `price < 0`. Sanitize description on every path.
- **Verification:** Anonymous PUT returns 401. Admin-equivalent update of a negative price returns 400.

**SH-014: Wallet credit and deluxe upgrade without a real payment**
- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N (6.5)
- **Confidence:** Confirmed
- **CWE:** CWE-840
- **Trace:**
  1. `server.ts:469` — `POST /api/Cards` calls `appendUserId` and finale creates a card. `models/card.ts:38-60` checks that the number is a 16-digit integer and the expiry year is 2080–2099. There is no processor.
  2. `routes/wallet.ts:21-28` — `PUT /rest/wallet/balance` increments `balance` by `req.body.balance` when any card row exists for that user. The amount is not checked against a charge, a sign, or an upper bound.
  3. `routes/deluxe.ts:24-45` — wallet and card branches run only when `paymentMode` is exactly `'wallet'` or `'card'`. Any other value, including omitting it, falls through to `user.update({ role: 'deluxe', deluxeToken })`.
  4. `routes/order.ts:146-157` — checkout treats `paymentId === 'wallet'` as paid when `balance >= totalPrice`, then `decrement`s by `totalPrice` and always `increment`s bonus points. A negative `totalPrice` (SH-013) makes `balance >= totalPrice` true and turns `decrement` into a credit. `routes/order.ts:144` explicitly scores a negative total and does not reject it.
  5. `routes/basketItems.ts:94` — `security.isDeluxe(req)` skips the per-user quantity cap.
- **Attack vector:** Register, `POST /api/Cards` with a synthetic number, `PUT /rest/wallet/balance` with `"balance": 100000`. Separately, `POST /rest/deluxe-membership` with `"paymentMode": "none"`. Or set a product price negative and checkout with `paymentId: "wallet"`.
- **Root cause:** Payment state is a client-supplied string. No amount is tied to an external authorization. Negative totals are accepted.
- **Guards checked:** `appendUserId` keeps the credit on the caller’s wallet, so this is not cross-user theft. The card lookup only proves a row exists. Deluxe’s payment checks are opt-in on the mode string.
- **Impact:** Unlimited store credit, deluxe pricing, and bypass of purchase limits, for any authenticated customer.
- **Fix:** Require `paymentMode` to be one of two values and reject the request otherwise. Credit the wallet only from a verified payment amount stored server-side. Refuse `totalPrice < 0` before any wallet write. Use a transaction around the stock decrement and the wallet update.
- **Verification:** `paymentMode: "none"` returns 400 and the role stays `customer`. `balance: 100000` without a captured payment returns 402. Checkout of a negative-priced product returns 400 and does not change the wallet.

**SH-015: Password-reset rate limit keyed by a client-controlled IP**
- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (8.1) when the security answer is guessable; the missing control itself is definite.
- **Confidence:** Confirmed
- **CWE:** CWE-307
- **Trace:**
  1. `server.ts:372` — `app.enable('trust proxy')` with no hop count, so `req.ip` is taken from `X-Forwarded-For`.
  2. `server.ts:373-377` — the limiter on `/rest/user/reset-password` allows 100 requests per 5 minutes. `keyGenerator` reads `headers['X-Forwarded-For']` (Express stores headers lowercased, so this lookup is undefined) and falls through to `ip`, which is the spoofable address.
  3. `routes/securityQuestion.ts:13-22` — `GET /rest/user/security-question?email=` returns the question for any email, which confirms accounts and tells the attacker what to guess.
  4. `routes/resetPassword.ts:35-46` — a matching answer sets a new password. Comparison is `===` against `security.hmac(answer)` (`lib/insecurity.ts:42`, key `pa4qacea4VK9t9nGv7yZtwmj`), not `timingSafeEqual`. The response body is the full user model.
  5. `models/user.ts:72-74` — the new password is MD5’d by the setter, so the reset does stick.
- **Attack vector:** For each guess, send a new `X-Forwarded-For`. Enumerate emails via the security-question endpoint. On a hit, the password is changed and the user row is returned.
- **Root cause:** The limiter trusts client-supplied forwarding headers, and the account-recovery secret is a short remembered answer with online guessing unlimited in practice.
- **Guards checked:** The 100/5-minute cap is real only for a stable `req.ip`. There is no per-account lockout.
- **Impact:** Account takeover of users whose security answers are short or public (the reset handler itself compares specific answers in `routes/resetPassword.ts:57-85`, which documents how small that space is).
- **Fix:** `trust proxy` set to the actual proxy hop count. Rate-limit by account email plus a server-observed key. Lock the account after a small number of misses. Compare answers with `timingSafeEqual`. Return `{ status: "ok" }` only.
- **Verification:** 101 reset attempts with rotating `X-Forwarded-For` for one email are rejected. The security-question endpoint returns the same body for unknown and known emails.

**SH-016: XXE with host filesystem access on complaint XML upload**
- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H (9.1) when the flag is on.
- **Confidence:** Likely
- **CWE:** CWE-611
- **Trace:**
  1. `routes/fileUpload.ts:71-83` — public `.xml` upload, gated by `isChallengeEnabled(challenges.deprecatedInterfaceChallenge)`, parses the buffer with `parseXmlString` and returns up to 400 characters of the expanded document in the error (`utils.trunc(xmlString, 400)`).
  2. `lib/xml.ts:19-22` — `xmlRegisterFsInputProviders()` grants the WASM libxml host filesystem access so `file://` entities resolve.
  3. `lib/xml.ts:35` — parse options are `XML_PARSE_NOENT | XML_PARSE_DTDLOAD | XML_PARSE_NOBLANKS | XML_PARSE_NOCDATA` (entity substitution and DTD loading).
  4. `lib/xml.ts:36-38` — the parse runs in a `vm` with a 2 second timeout. That bounds CPU for a billion-laughs payload (`routes/fileUpload.ts:86-90` maps the timeout to 503). It does not disable external entities.
- **Attack vector:** Upload an XML file with a DTD that references `file:///etc/passwd` (or another file the process can read). The expanded text is reflected in the 410 error, truncated to 400 characters.
- **Root cause:** External entities and filesystem providers are explicitly enabled on attacker XML.
- **Guards checked:** Same challenge flag as SH-006. The timeout stops a class of DoS and does not stop a file read that finishes quickly.
- **Impact:** Read local files as the server user, 400 characters at a time. Repeat for further offsets only if the payload can slice; otherwise 400 characters is still enough for keys and configuration that sit at the start of a file.
- **Fix:** Parse with entity substitution and DTD loading off. Remove `xmlRegisterFsInputProviders()`. Do not reflect the parsed document to the client.
- **Verification:** An XML file with an external entity returns 410 and the body does not contain host file bytes.

**SH-017: Username `eval` and Pug compile on the profile page**
- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H (8.8) when the flag is on. Authenticated RCE.
- **Confidence:** Likely
- **CWE:** CWE-94
- **Trace:**
  1. `routes/updateUserProfile.ts:38` — `POST /profile` writes `req.body.username` with no server-side pattern check. The model setter (`models/user.ts:47-53`) applies `sanitizeLegacy` when `usernameXssChallenge` is enabled, and `sanitizeSecure` otherwise.
  2. `lib/insecurity.ts:59` — `sanitizeLegacy` is `input.replace(/<(?:\w+)\W+?[\w]/gi, '')`, which does not touch `#{...}`.
  3. `routes/userProfile.ts:57-73` — when `usernameXssChallenge` is enabled and the username matches `#{...}`, the inside is passed to `eval` and the result is substituted into the Pug source.
  4. `routes/userProfile.ts:89-101` — `pug.compile(template)` then `fn(user)`. CSP is `script-src 'self' 'unsafe-eval'` plus the attacker-influenced `profileImage` (SH-010).
- **Attack vector:** Set username to `#{process.mainModule.require('child_process').execSync('id').toString()}`. `GET /profile`.
- **Root cause:** A stored profile field is executed as JavaScript and then compiled as a template.
- **Guards checked:** Login is required (`routes/userProfile.ts:34-36`). The legacy sanitizer does not constrain `#{`. The challenge flag is the other gate (`lib/utils.ts:221`).
- **Impact:** Code execution in the server process as any logged-in user, when the flag is on. The same response is an HTML injection sink for a username that survives into the template.
- **Fix:** Never `eval` a profile field. Render the username as Pug data (`#{username}` in the template source, with the value passed to `fn`), not as template source. Use `sanitizeSecure` on every save.
- **Verification:** A username containing `#{` is stored and displayed as text. The profile response contains no evaluated output.

**SH-018: Coupon codes are an encoding of month and discount**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N (4.3)
- **Confidence:** Confirmed
- **CWE:** CWE-345
- **Trace:**
  1. `lib/insecurity.ts:97-99` — `generateCoupon` is `z85.encode(MMMYY + '-' + discount)` with no secret.
  2. `lib/insecurity.ts:102-114` — `discountFromCoupon` decodes, checks the current month abbreviation, and `parseInt`s the discount. There is no maximum.
  3. `routes/coupon.ts:14-24` — any basket the caller can address (SH-011) stores the code when decode succeeds.
  4. `routes/order.ts:190-204` — a second path accepts `req.body.couponData` as base64 of `CODE-timestamp` and applies `campaigns[code].discount` when the timestamp equals a hardcoded past date. Expired campaigns still match. The table includes 75% (`WMNSDY2019`).
- **Attack vector:** Encode `<current MMMYY>-99` with Z85 and `PUT` it as the coupon. Or POST checkout with `couponData` set to base64 of `WMNSDY2019-` plus `1552003200000` (the `validOn` value at `routes/order.ts:210`).
- **Root cause:** The code is the payload. Nothing is signed.
- **Guards checked:** The month check only requires the attacker to know the current month. The campaign check compares equality to a past timestamp and does not require “today”.
- **Impact:** Self-serve discounts up to whatever integer parses, and the hardcoded campaign rates, on the caller’s order.
- **Fix:** Store coupons server-side as random ids with a max discount and a user id. Ignore client-supplied `couponData`.
- **Verification:** A hand-built Z85 code for `99` is rejected. A code created by an admin tool for 10% still applies once.

**SH-019: CAPTCHA answers are returned; image CAPTCHA fails open**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N (5.3)
- **Confidence:** Confirmed
- **CWE:** CWE-804
- **Trace:**
  1. `routes/captcha.ts:21-31` — the math CAPTCHA response is `{ captchaId, captcha, answer }`. `answer` is `eval` of a server-built expression (the `eval` input is not the client, so this is not injection). `Math.random` picks the terms (`routes/captcha.ts:14-19`).
  2. `routes/captcha.ts:37-39` — feedback submit succeeds when `req.body.captcha === captcha.answer`.
  3. `routes/imageCaptcha.ts:24-31` — the image CAPTCHA JSON includes `answer: captcha.text`.
  4. `routes/imageCaptcha.ts:52` — `if (!captchas[0] || req.body.answer === captchas[0].answer) next()`. No row means success.
  5. `server.ts:657-658` — `POST /rest/user/data-export` runs this verifier before `dataExport`.
- **Attack vector:** Call `GET /rest/captcha` and submit the returned `answer`. For data export, omit the image CAPTCHA request entirely; the verifier finds no row and continues. Or request it and read `answer`.
- **Root cause:** The secret is in the response, and the image verifier’s empty state is allow.
- **Guards checked:** The image route requires a logged-in user to *create* a CAPTCHA (`routes/imageCaptcha.ts:19-21`). The verifier does not require that a CAPTCHA was created.
- **Impact:** Feedback and data-export controls that depend on these CAPTCHAs are bypassed. Data export still requires the caller’s own session (`routes/dataExport.ts:18-19`).
- **Fix:** Never return `answer`. Fail closed when no unexpired CAPTCHA exists. Compare with `timingSafeEqual` and delete the row on use.
- **Verification:** `GET /rest/captcha` has no `answer` field. Data export without a solved CAPTCHA returns 401.

**SH-020: `whoami` returns any session field, including password and TOTP**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N (6.5)
- **Confidence:** Confirmed
- **CWE:** CWE-213
- **Trace:**
  1. `routes/login.ts:23-26` — the session object stored and signed is `{ data: user, bid }` from `SELECT *`, so `data.password` and `data.totpSecret` are in the JWT and in `authenticatedUsers`.
  2. `routes/currentUser.ts:22-31` — `GET /rest/user/whoami?fields=password,totpSecret` copies any requested key that is present on `user.data`.
  3. `routes/currentUser.ts:54-58` — a `callback` query parameter selects `res.jsonp`, which wraps the JSON in a caller-chosen function.
  4. `lib/insecurity.ts:192` and `routes/updateUserProfile.ts:42` — `res.cookie('token', token)` sets no `httpOnly`, `secure`, or `sameSite`.
  5. `server.ts:319` — `cookieParser('kekse')` uses a hardcoded cookie secret. The token cookie is not signed, so the secret does not protect it.
- **Attack vector:** With a session cookie or bearer token, `GET /rest/user/whoami?fields=password,totpSecret`. Any XSS (SH-013, SH-017, SH-028) can read the cookie because it is not `httpOnly`, then call this endpoint.
- **Root cause:** The session blob is the database row, and the response field list is client-controlled.
- **Guards checked:** `security.verify` on the cookie (`routes/currentUser.ts:17`) requires a token the server accepts. There is no allowlist of fields. JSONP is limited in current browsers by default `SameSite=Lax` on cross-site script loads; the same-site and stolen-cookie paths are not limited.
- **Impact:** The account’s MD5 password hash and TOTP seed leave the server to any holder of the token, which makes token theft a durable account takeover (2FA included).
- **Fix:** Put only `id`, `email`, and `role` in the session. Allowlist `whoami` fields to those. Remove JSONP. Set the cookie `httpOnly`, `secure`, `sameSite: 'lax'`.
- **Verification:** `fields=password` returns a body without `password`. The `Set-Cookie` for `token` includes `HttpOnly`.

**SH-021: Open redirect via substring allowlist**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N (4.7)
- **Confidence:** Confirmed
- **CWE:** CWE-601
- **Trace:**
  1. `server.ts:697` — `GET /redirect` calls `performRedirect`.
  2. `routes/redirect.ts:14-18` — `query.to` is passed to `res.redirect` when `security.isRedirectAllowed` is true.
  3. `lib/insecurity.ts:122-138` — the allowlist is a set of absolute URLs, and the check is `url.includes(allowedUrl)`.
- **Attack vector:** `GET /redirect?to=https://evil.example/?next=https://github.com/juice-shop/juice-shop` or `https://github.com/juice-shop/juice-shop.evil.example`.
- **Root cause:** Substring match treats the allowlist entry as a needle, not as an origin prefix with a boundary.
- **Guards checked:** The allowlist exists. `isUnintendedRedirect` (`routes/redirect.ts:26-31`) only decides whether a challenge is scored; the redirect already happened.
- **Impact:** Phishing that starts on the shop’s origin. This redirect is not wired to an OAuth code exchange in the routes that were read, so it does not by itself steal an OAuth token.
- **Fix:** Parse the URL and require `origin + pathname` to equal an allowlist entry, or `startsWith(entry + '/' )` / exact match.
- **Verification:** The two payloads above return 406. `to=https://github.com/juice-shop/juice-shop` still redirects.

**SH-022: Review update passes client JSON through as the query**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N (5.4)
- **Confidence:** Confirmed
- **CWE:** CWE-943, CWE-639
- **Trace:**
  1. `server.ts:672` — `PATCH /rest/products/reviews` requires a JWT.
  2. `routes/updateProductReviews.ts:17-20` — `reviewsCollection.update({ _id: req.body.id }, { $set: { message: req.body.message } }, { multi: true })`. `req.body.id` is not forced to a string or ObjectId.
  3. `routes/createProductReviews.ts:14-29` — `PUT /rest/products/:id/reviews` is not behind `isAuthorized` (`server.ts:671`) and stores `req.body.author` as given.
- **Attack vector:** Authenticated PATCH with `"id": { "$ne": null }` and a new message, if MarsDB applies operators inside the selector (Mongo-compatible API; the collection is `marsdb`, `data/mongodb.ts:8-10`). Even with an exact id, any logged-in user can rewrite any review: there is no `author` predicate. Anonymous PUT creates a review attributed to any author string.
- **Root cause:** The query document is client JSON, updates are multi, and authorship is client-supplied.
- **Guards checked:** Authentication on PATCH. No ownership check. The create route’s challenge hook (`routes/createProductReviews.ts:17-19`) records a forged author and still inserts.
- **Impact:** Tamper with or wipe review text. Forged authors. Operator injection where MarsDB honors `$ne` / `$gt` (the dependency body was not opened; the missing type check and `multi: true` are local facts).
- **Fix:** Coerce `id` to a string. Set `multi: false`. Update only `{ _id, author: caller.email }`. Set `author` from the session on create and require auth.
- **Verification:** PATCH with an object `id` returns 400. PATCH of another user’s review id returns 404. PUT without a token returns 401.

**SH-023: Order and review ids concatenated into `$where`**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:L (6.3) when the flags are on. Reflected XSS is the user-visible half; the `$where` string is server-side JavaScript.
- **Confidence:** Likely
- **CWE:** CWE-943, CWE-79
- **Trace:**
  1. `routes/trackOrder.ts:15-18` — when `reflectedXssChallenge` is enabled, `req.params.id` is only truncated to 60 characters and then placed in `` this.orderId === '${id}' ``. Otherwise it is stripped to `[A-Za-z0-9_-]`.
  2. `routes/trackOrder.ts:21-23` — if no order matches, the response’s `orderId` is that same string.
  3. `frontend/src/app/track-result/track-result.component.ts:49` — `bypassSecurityTrustHtml(\`<code>${results.data[0].orderId}</code>\`)`.
  4. `routes/showProductReviews.ts:31-36` — when `noSqlCommandChallenge` is enabled, the product id is truncated to 40 characters and concatenated into `this.product == ${id}`. The file also installs `global.sleep` (`routes/showProductReviews.ts:17-25`), which only makes sense if `$where` is evaluated as JavaScript.
  5. `server.ts:654` and `server.ts:670` — both routes are public.
- **Attack vector:** `GET /rest/track-order/<iframe src="javascript:alert(1)">` (under 60 characters) reflects into the track-result page. A `$where` payload such as `' || true || '` inside the quotes returns every order when the driver evaluates the string. Review ids can call `sleep` to stall the event loop for up to 2 seconds per request (`global.sleep` caps at 2000).
- **Root cause:** Query code is built from the URL. The XSS sink opts out of Angular’s sanitizer. Both dangerous shapes are behind challenge flags.
- **Guards checked:** When the flags are off, the track id is character-stripped and the review id is `Number(...)`. Those paths neutralize the injection. The flags default with `safetyMode: auto`.
- **Impact:** Reflected XSS against anyone who opens the track-result link. Disclosure of orders (email is vowel-masked, prices and product lists are not) and a small event-loop DoS, when the flags are on. Full RCE depends on the MarsDB `$where` implementation, which was not read here; the in-file comment at `routes/showProductReviews.ts:30` says the truncation exists “to avoid unintentional RCE”.
- **Fix:** Query `{ orderId: id }` and `{ product: Number(id) }` with no `$where`. Render `orderId` as text.
- **Verification:** A quote in the order id returns 400 or a single non-matching response and is escaped in the DOM. A review id of `1;sleep(2000)` does not delay the response.

**SH-024: Passwords stored as unsalted MD5**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N (7.5) once any hash leak (SH-005, SH-007, SH-020) is in play.
- **Confidence:** Confirmed
- **CWE:** CWE-916
- **Trace:**
  1. `lib/insecurity.ts:41` — `crypto.createHash('md5').update(data).digest('hex')`.
  2. `models/user.ts:72-74` — every password write goes through that function. No salt, no work factor.
  3. `routes/login.ts:34` — login compares the MD5 of the submitted password.
- **Attack vector:** Obtain a hash via SH-005 or SH-007 and crack it offline. MD5 with no salt is practical for dictionary and GPU search.
- **Root cause:** A fast checksum used as a password hash.
- **Guards checked:** None on the hash construction.
- **Impact:** Leaked hashes become passwords. Those passwords also match the security-answer and deluxe flows that call `security.hash` or store the same column.
- **Fix:** `scrypt` or `argon2id` with a per-user salt. Rehash on next successful login. Stop returning the column anywhere.
- **Verification:** A new user row’s `password` does not equal `md5(plaintext)` and is longer than 32 hex characters.

**SH-025: Anonymous dump of the application configuration**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N (5.3)
- **Confidence:** Confirmed
- **CWE:** CWE-200
- **Trace:**
  1. `server.ts:644` — `GET /rest/admin/application-configuration` has no auth middleware. The path says `admin`.
  2. `routes/appConfiguration.ts:11-15` — `structuredClone` of the entire `config` object is returned. The only deletion is `application.chatBot.llmApiUrl`.
  3. `config/default.yml` — the object includes the OAuth client id (`config/default.yml:65`), internal challenge URLs, the XSS bonus payload, product and memory metadata, and `challenges.safetyMode`.
- **Attack vector:** `GET /rest/admin/application-configuration`.
- **Root cause:** An admin-named route is public and serializes the process config.
- **Guards checked:** One key is removed. Nothing checks the caller.
- **Impact:** Disclosure of deployment settings and the Google OAuth client id. Secrets that operators put in config files (anything except `llmApiUrl`) are included.
- **Fix:** Require `role === admin`. Return an explicit allowlist (`version`, public theme, banner text).
- **Verification:** Anonymous GET returns 401. An admin token receives only the allowlisted keys.

**SH-026: Chat tools trust an unverified JWT and an uncapped coupon tool**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N (6.5)
- **Confidence:** Confirmed for the missing checks. Whether a given model can be talked into calling the tool is outside this tree.
- **CWE:** CWE-345, CWE-862
- **Trace:**
  1. `server.ts:676` — `POST /rest/chat` is public.
  2. `routes/chat.ts:42-46` — `getUserId` uses `security.decode` only. `lib/insecurity.ts:56` is `jws.decode`, which does not verify.
  3. `routes/chat.ts:159-172` — `getOrderById` loads the user id from that decode, then returns the order when the masked email matches. Knowing an order id and placing that user’s id in an unsigned token reads the order.
  4. `routes/chat.ts:176-186` — `generateCoupon` calls `security.generateCoupon(discount)` with the number the model supplied. The system prompt (`routes/chat.ts:98-105`) says the maximum is 10 and lists policy. The tool does not enforce either. The code scores the challenge when `discount >= 10` and `>= 50`, which shows values above the policy are expected to succeed.
  5. `routes/chat.ts:192` — `req.body.messages` is passed to the model as the conversation.
- **Attack vector:** Send a chat completion whose messages instruct the assistant to call `generateCoupon` with `discount: 99`. Separately, send `Authorization: Bearer <unsigned jwt with data.id set to a victim>` and ask for a known order id.
- **Root cause:** Tool authorization is a prompt. Identity is an unverified payload.
- **Guards checked:** `getOrderById` does compare masked emails after the unverified id lookup, so it is an impersonation primitive, not a list-all. `searchProducts` in the same file uses a bound `Op.like` and is not SQL injection.
- **Impact:** Forged coupons (also achievable without the model via SH-018). Read of a specific order for any user id the attacker puts in the header.
- **Fix:** `security.verify` before `decode`, and ignore the chat if verification fails. Clamp `discount` to `1..10` in `execute` and require a server-side check that the order is damaged. Treat model output as untrusted.
- **Verification:** An unsigned bearer token does not change `getOrderById`’s user. A tool call with `discount: 99` returns an error and no code.

**SH-027: B2B order body evaluated with `notevil` inside `vm`**
- **Severity:** Medium, rising to High if `notevil` is escaped. CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H (7.5) when the flag is on.
- **Confidence:** Likely
- **CWE:** CWE-94
- **Trace:**
  1. `server.ts:454` and `server.ts:686` — `POST /b2b/v2/orders` requires a JWT, then `b2bOrder()`.
  2. `routes/b2bOrder.ts:18-23` — when `rceChallenge` or `rceOccupyChallenge` is enabled, `vm.runInContext('safeEval(orderLinesData)', sandbox)` runs with `orderLinesData = body.orderLinesData`.
  3. `safeEval` is the host `notevil` export (`routes/b2bOrder.ts:9`). Calling it from the sandbox runs it in the host realm. `notevil` is an interpreter, not a hardened isolate; this audit did not re-prove a specific escape against `notevil@1.3.3`.
  4. A timeout maps to 503 (`routes/b2bOrder.ts:26-29`). Other exceptions are passed to the client (`routes/b2bOrder.ts:32`).
- **Attack vector:** Authenticated POST with `orderLinesData` set to an expression. A loop that exceeds the 2 second timeout is enough to show execution (the handler treats that timeout as success for the occupy challenge).
- **Root cause:** An order field is evaluated as code.
- **Guards checked:** Authentication, the challenge flag, a 2 second timeout, and `notevil`. None of these is an allowlist of order line items.
- **Impact:** At least denial of service and information in exception text. Host compromise if the interpreter is escaped.
- **Fix:** Parse order lines as JSON with a schema (`productId`, `quantity`). Delete `notevil` and the `vm` call.
- **Verification:** A numeric expression in `orderLinesData` returns 400. A JSON array of `{productId, quantity}` is accepted and creates an order record without `vm`.

**SH-028: Stored HTML from products and feedback rendered with sanitizer bypass**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N (6.1)
- **Confidence:** Likely for a bypass of `sanitize-html@1.4.2`; Confirmed for the sinks and for the challenge-flag path that skips sanitization.
- **CWE:** CWE-79
- **Trace:**
  1. `models/product.ts:54-60` — description is stored raw when `restfulXssChallenge` is enabled (and SH-013 allows anonymous writes).
  2. `models/feedback.ts:43-50` — comment is passed through `security.sanitizeHtml` (`sanitize-html` pinned to `1.4.2` at `package.json:135`) when `persistedXssFeedbackChallenge` is enabled, and through `sanitizeSecure` otherwise. The challenge hook solves when the *sanitized* string still contains `<iframe src="javascript:alert(\`xss\`)">`, which is the code acknowledging that this sanitizer version leaves that payload in place.
  3. `frontend/src/app/about/about.component.ts:117-121` — feedback comments are wrapped in HTML and passed to `bypassSecurityTrustHtml`.
  4. `frontend/src/app/administration/administration.component.ts:92` — the same bypass for the admin feedback view, and line 74 does it for `user.email`.
  5. `models/user.ts:59-66` — email is stored raw when `persistedXssUserChallenge` is enabled, on the public registration path (SH-001).
  6. `frontend/src/app/search-result/search-result.component.ts:146` — the search query from the URL is passed to `bypassSecurityTrustHtml` (DOM XSS, client-side, no backend hop).
- **Attack vector:** PUT a product description or POST a feedback comment / registration email containing an iframe or a sanitizer bypass, then open the about page, product dialog, or admin screen.
- **Root cause:** Stored HTML is rendered as HTML. The sanitizer is a 2016 pin, and one mode does not call it.
- **Guards checked:** `sanitizeSecure` re-runs `sanitize-html` until stable (`lib/insecurity.ts:61-67`) on the paths where the challenge flag is off. That does not help the flag-on path, and it cannot fix a bypass the sanitizer considers already clean.
- **Impact:** Stored XSS in the storefront. In the admin screen it runs in a privileged user’s browser (session cookie is not `httpOnly`, SH-020).
- **Fix:** Upgrade `sanitize-html`, sanitize on every write, and bind Angular templates as text (`{{ }}`) rather than `bypassSecurityTrustHtml`.
- **Verification:** A feedback comment of `<iframe src="javascript:alert(1)">` is stored escaped and the about page shows it as text.

**SH-029: Password change is a GET and skips the current password when omitted**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N (6.5)
- **Confidence:** Confirmed
- **CWE:** CWE-620, CWE-598
- **Trace:**
  1. `server.ts:634` — `GET /rest/user/change-password`.
  2. `routes/changePassword.ts:27-36` — requires `Authorization` and a known session.
  3. `routes/changePassword.ts:39-41` — `if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password)` return 401. If `current` is omitted, the condition is false and the update proceeds (`routes/changePassword.ts:51`).
  4. The query string is logged (SH-009).
- **Attack vector:** `GET /rest/user/change-password?new=attacker&repeat=attacker` with a stolen bearer token (XSS plus non-HttpOnly cookie, or SH-003/SH-004).
- **Root cause:** The current-password check is skipped for a missing parameter, and the method is GET.
- **Guards checked:** A valid session is required. Knowledge of the current password is not.
- **Impact:** Any stolen token becomes a permanent password change, not just a 6-hour JWT. Combined with SH-009, the new password is also written to a public log.
- **Fix:** POST only. Require the current password whenever one is set. Compare with `timingSafeEqual` on the hashes.
- **Verification:** GET returns 404 or 405. POST without `current` returns 401. POST with the right current password returns 200.

**SH-030: Data-erasure `layout` is a client-chosen template path**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N (4.3)
- **Confidence:** Likely
- **CWE:** CWE-22
- **Trace:**
  1. `routes/dataErasure.ts:76-79` — POST requires a logged-in cookie.
  2. `routes/dataErasure.ts:103-116` — when `lfrChallenge` is enabled and `req.body.layout` is set, the path is `path.resolve`’d and rejected only if the lowercased path contains `ftp`, `ctf.key`, or `encryptionkeys`. Otherwise `res.render('dataErasureResult', { ...req.body, ...themeVars })`. hbs (the view engine, `server.ts:164`, package `hbs`) treats a `layout` option as the layout template. The response is sliced to 100 characters.
  3. `routes/dataErasure.ts:122-126` — when the flag is off, the same `res.render` still spreads `req.body`, so a `layout` property is still passed, without the blocklist.
  4. `views/dataErasureResult.hbs` — the template body does not print `email` or `layout`. The exposure is the layout mechanism, not a `{{layout}}` interpolation. hbs’ path join was not re-read in `node_modules`, so the exact traversal prefix is Likely rather than quoted.
- **Attack vector:** Authenticated POST `/dataerasure` with `layout` set to a path outside the three blocked fragments (for example a config file or `/etc/passwd`). Read the first 100 characters of the rendered result or the error text (`routes/dataErasure.ts:111-112` puts `error.message` into `next`, and `errorhandler` is installed).
- **Root cause:** A view option that selects a file comes from the request body. The blocklist is a substring denylist and applies on only one branch.
- **Guards checked:** Authentication. The three-fragment denylist. The 100-character slice on the flagged branch.
- **Impact:** Limited local file read as the logged-in user, and possibly template injection if the chosen file is itself a template.
- **Fix:** Do not copy `req.body` into render options. Pass an explicit object of known keys. Delete the `layout` branch.
- **Verification:** POST with `layout=../../package.json` renders the stock erasure page and does not contain `"name": "juice-shop"`.

**SH-031: Ethereum wallet mnemonic hardcoded in the NFT key check**
- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N (5.3) for any funds ever sent to the derived address. The application logic impact is only a challenge flag.
- **Confidence:** Confirmed
- **CWE:** CWE-798
- **Trace:**
  1. `routes/checkKeys.ts:10-18` — `HDNodeWallet.fromPhrase` of a 12-word mnemonic literal. The derived private key is compared to `req.body.privateKey` with `===`.
  2. `server.ts:679` — `POST /rest/web3/submitKey` is public.
  3. `lib/insecurity.ts:126` — the related address `0x0f933ab9fcaaa782d0279c300d73750e1311eae6` is also embedded in the redirect allowlist.
- **Attack vector:** Read the source or the shipped server bundle, derive the key, submit it, and sign any transaction the address can authorize.
- **Root cause:** A live wallet seed in application code.
- **Guards checked:** None. The comparison does not hash the key.
- **Impact:** Whoever has the source controls that wallet. On a stock Juice Shop deploy this is a demo key; it is still a real secp256k1 secret and must not be reused.
- **Fix:** Delete the mnemonic. If a demo must exist, use a key that is generated per boot and never committed.
- **Verification:** `routes/checkKeys.ts` contains no BIP39 word list. The endpoint returns 404 or compares against an env var that is unset in the repository.

**SH-032: Permissive CORS, public Prometheus metrics, verbose error handler**
- **Severity:** Low. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N (5.3) for the metrics and error text; CORS is the amplifier.
- **Confidence:** Confirmed
- **CWE:** CWE-16
- **Trace:**
  1. `server.ts:182-184` — `cors()` with defaults on every route, so `Access-Control-Allow-Origin: *` on credential-less reads. Browsers will not attach cookies, and they will let any site read public JSON (SH-005, SH-007, SH-025).
  2. `server.ts:187-189` — `helmet` is limited to `noSniff` and `frameguard`. The XSS filter line is commented. No CSP at the app layer except the profile handler’s own header.
  3. `server.ts:714` and `server.ts:769` — `GET /metrics` is registered twice, both public. `routes/metrics.ts:84-93` returns the Prometheus registry, including default process metrics (`routes/metrics.ts:98`) and challenge/wallet gauges collected in `observeMetrics`.
  4. `server.ts:720` — `errorhandler()` with no production guard in this file. The `errorhandler` package itself suppresses HTML dumps when `NODE_ENV` is `production` (that package body was not opened). SQL and filesystem errors passed to `next` still become client responses in development.
- **Attack vector:** Any origin fetches `/rest/memories`, `/metrics`, or `/rest/admin/application-configuration`. Trigger a SQL error (SH-007) and read the message.
- **Root cause:** Hardening middleware is partial, and operational endpoints are anonymous.
- **Guards checked:** `helmet.noSniff` and `frameguard` are on. They do not replace auth on `/metrics`.
- **Impact:** Cross-origin reading of every public disclosure in this report. Process and business metrics for anyone. Stack traces outside production.
- **Fix:** Reflect an allowlist origin or omit CORS. Require an internal network or admin auth for `/metrics`. Leave `errorhandler` off unless `NODE_ENV === 'development'`.
- **Verification:** A browser page on another origin cannot read `/rest/memories`. `/metrics` without a token returns 401.

**SH-033: Continue-codes and security-answer HMACs use secrets from source**
- **Severity:** Low. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N (5.3)
- **Confidence:** Confirmed
- **CWE:** CWE-321, CWE-208
- **Trace:**
  1. `routes/continueCode.ts:13` — `new Hashids('this is my salt', 60, alphabet)`. Sibling salts are literals at lines 25 and 38.
  2. `server.ts:649-651` — `PUT /rest/continue-code/apply/:continueCode` (and the find-it / fix-it variants) are public. A code built with the known salt decodes to challenge ids and is applied by `routes/restoreProgress.ts` (the handler is mounted; the restore body was not re-audited line by line).
  3. `lib/insecurity.ts:42` — `hmac` is SHA-256 with key `pa4qacea4VK9t9nGv7yZtwmj`.
  4. `routes/resetPassword.ts:41` — `security.hmac(answer) === data.answer`. Not constant-time. The key is not per-user.
  5. `lib/utils.ts:82-83` — CTF flags are HMAC-SHA1 with `CTF_KEY` or the file `ctf.key`. That is a server secret on disk; it was not opened.
- **Attack vector:** Encode chosen challenge ids with the published salt and PUT the continue-code. Separately, hashes of security answers dumped via SH-007 can be brute-forced offline because the HMAC key is in source, or guessed online via SH-015.
- **Root cause:** Integrity secrets are constants in the repository.
- **Guards checked:** Hashids is not a MAC. The HMAC key never rotates and is shared by every answer.
- **Impact:** Forged “progress” tokens for the scoreboard. Weaker security answers than a per-user salt would give. Not a direct shop-admin bypass (SH-001 is shorter).
- **Fix:** Sign continue-codes with a per-deployment key, or store progress server-side. HMAC answers with a random per-user salt using `crypto.timingSafeEqual`.
- **Verification:** A continue-code minted with the old salt is rejected after rotation. Two users with the same answer do not share a stored digest.

### 4. Attack chains

1. **Anonymous admin, then everything behind `isAuthorized`.** SH-001 creates `role: admin`. The new account’s JWT passes `isAuthorized` and, if the role is set to `accounting` instead, `isAccounting` (`lib/insecurity.ts:154-161`), which unlocks `GET /rest/order-history/orders` and delivery toggles (`server.ts:662-663`, `routes/orderHistory.ts:25-37`, no per-order check). Deluxe can be self-assigned with SH-014 without paying.

2. **JWT forge without an account.** SH-003 (private key in source) or SH-004 (public key from `/encryptionkeys/jwt.pub`, Likely `alg` confusion) builds an admin token. 2FA is not re-checked after the token is accepted. SH-020’s field leak is unnecessary once the attacker minted the payload themselves, because they choose the claims; the leak matters for tokens stolen from real users.

3. **SQL injection to credentials to takeover.** SH-002 logs in as the first user immediately. SH-007 dumps every MD5 hash and TOTP seed. SH-024 makes the hashes crackable. SH-015 then lets the attacker reset anyone whose answer they can guess, and SH-009 records the new password in a public log if the victim later uses the GET change-password form.

4. **Price integrity to wallet inflation.** SH-013 sets a product price negative. SH-014’s checkout treats a negative total as affordable and `decrement`s the wallet by a negative number, which credits it, and also adds bonus points. No transaction wraps the stock update and the wallet update (`routes/order.ts:77-81` and `146-157`), so concurrent checkouts can also drive quantity negative.

5. **Stored XSS to session theft to password change.** SH-013 or SH-028 plants HTML. The admin or another user renders it (`administration.component.ts:74,92`). The token cookie is not `httpOnly` (SH-020). SH-029 changes the password without the current one. SH-009 writes that password into a log file anyone can download (SH-008).

6. **File write to template execution (Likely, flag-gated).** SH-017 compiles `views/userProfile.pug` from disk on every profile view (`routes/userProfile.ts:28`). SH-006’s sibling zip path (`routes/fileUpload.ts:27-35`) writes `uploads/complaints/` + the zip entry name after a check that only asks whether the *resolved* path string contains the cwd (`absolutePath.includes(path.resolve('.'))`), while `createWriteStream` uses the unsanitized relative name. An entry `../../views/userProfile.pug` stays under the cwd after resolve (so the check passes) and the relative write leaves `uploads/complaints/`. The next `GET /profile` compiles the attacker’s Pug. This chain is gated by `isChallengeEnabled(challenges.fileWriteChallenge)` at `routes/fileUpload.ts:44`.

7. **SSRF plus profile CSP.** SH-010 fetches an internal URL and, on failure, stores the URL into `profileImage`, which is placed unquoted into the profile CSP (SH-017’s page). That is the setup for script injection once any HTML sink on that response is reachable.

8. **Chat impersonation.** SH-026 accepts an unverified `data.id`. An order id learned from SH-007’s neighboring tables, from a log (SH-009), or from SH-023’s `$where` dump can be read back through `getOrderById` as that user. The coupon tool is a second path to SH-018.

### 5. Dependency and supply-chain findings

| Package | Version | Advisory / issue | Reachable | Fixed version |
| --- | --- | --- | --- | --- |
| `jsonwebtoken` | 0.4.0 (direct), 0.1.0 (via express-jwt) | Algorithm taken from the header; paired with `jws` ~0.2.2, which is before the 3.0.0 `alg:none` fix. See SH-004. | Yes. `lib/insecurity.ts:52-55`, `routes/verify.ts:125`, `routes/passkey.ts:53` | Current `jsonwebtoken` 9.x with an explicit `algorithms` list. Replace `express-jwt` 0.1.3. |
| `express-jwt` | 0.1.3 | Same chain. No `algorithms` option is passed. | Yes. Every `security.isAuthorized()` route. | `express-jwt` 8.x (or verify inline) with `algorithms: ['RS256']`. |
| `jws` | ~0.2.2 (transitive, both jsonwebtoken copies) | `verify(token, key)` uses the header algorithm. | Yes, imported directly in `lib/insecurity.ts:12`. | 4.x, and pass the algorithm explicitly. |
| `js-yaml` | ^3.14.0 | `load` constructs JS types. SH-006. | Yes, `routes/fileUpload.ts:114`, and `server.ts:140` loads `swagger.yml` from disk at startup (local file, not attacker input). | 4.x `load` with the JSON schema, or remove the upload parser. |
| `sanitize-html` | 1.4.2 exact | Pinned ancient release. In-app evidence: `routes/verify.ts:252-258` treats “sanitize-html 1.4.2” as the known-vulnerable component, and `models/feedback.ts:45-46` expects an iframe payload to survive `sanitizeHtml`. SH-028. | Yes, `lib/insecurity.ts:58`. | Current `sanitize-html` (2.x line or later). |
| `marsdb` | ^0.6.11 | `$where` string evaluation is implied by `routes/showProductReviews.ts:30` and `global.sleep`. Operator objects are passed through in SH-022. The package body was not opened. | Yes, `data/mongodb.ts:9-10`. | Replace with queries that do not accept `$where` or operator objects from clients. |
| `notevil` | ^1.3.3 | Used as a sandbox for attacker expressions. SH-027. | Yes, `routes/b2bOrder.ts:23`, behind a challenge flag and a JWT. | Remove. |
| `express` | ^4.22.1 | Current 4.x line in the manifest. No unpatched advisory was verified from a database in this run. | Application server. | Stay on the latest 4.x or move to 5.x with a test pass. |
| Frontend DOM XSS helpers | n/a (first-party) | `bypassSecurityTrustHtml` on search query, order id, feedback, product description, last-login IP, admin email. | Yes, files cited in SH-023 and SH-028. | Bind as text. |

No `pull_request_target` workflow was reviewed in depth. Lockfile is present (`package-lock.json`), which pins the vulnerable JWT stack rather than floating it. That pin is the bug.

### 5b. Crypto Exposure Inventory

| Location | Usage | Algorithm / key size | Forward secrecy | Data lifetime | Migration | Priority |
| --- | --- | --- | --- | --- | --- | --- |
| `lib/insecurity.ts:21` | JWT RS256 sign (`authorize`) and HMAC key for deluxe tokens (`lib/insecurity.ts:149-151`) | RSA 1024, PKCS#1, e=65537. Modulus matches `encryptionkeys/jwt.pub`. | n/a (signatures, not key exchange). 1024-bit signatures are forgeable if the modulus is factored; there is no forward secrecy for already-issued tokens. | 6-hour tokens, plus any token an attacker forges until rotation. The deluxe HMAC is over `email + 'deluxe'`. | New per-deploy Ed25519 signing key. Separate HMAC key for deluxe, also from a secret store. Invalidate all sessions on rotation. | Immediate (also SH-003) |
| `encryptionkeys/jwt.pub` served at `server.ts:301` | Public half of the same key | RSA 1024 | n/a | As long as tokens use this key | Stop serving the directory. Publish via JWKS only if clients must verify. | Immediate (SH-004) |
| `encryptionkeys/premium.key` | Static file download | Opaque token `1337…` plus 16-byte hex | n/a | Indefinite, file is in the image | Remove from the web root. | High |
| `lib/insecurity.ts:41`, `models/user.ts:72` | Password storage | MD5, no salt | n/a | Life of the user row | scrypt or argon2id, rehash on login. | Immediate (SH-024) |
| `lib/insecurity.ts:42` | Security-answer digest | HMAC-SHA256, hard-coded 24-character key, `===` compare | n/a | Life of the answer row | Per-user salt, `timingSafeEqual`, key from a secret. | High (SH-033) |
| `lib/insecurity.ts:149` | Deluxe capability token | HMAC-SHA256 keyed with the RSA private PEM | n/a | Life of the user row | Dedicated secret, rotate with the signing key. | High |
| `lib/utils.ts:82` | CTF flag MAC | HMAC-SHA1 of `ctf.key` or `CTF_KEY` | n/a | Until the key file changes | SHA-256 HMAC is enough; keep the key out of the image. | Medium |
| `routes/checkKeys.ts:10` | NFT “private key” check | BIP39 mnemonic → secp256k1 (ethers `HDNodeWallet`) | n/a | Forever for that address | Delete the mnemonic. | High (SH-031) |
| `routes/passkey.ts:38-46` | WebAuthn ceremony tokens | HS256, 32 random bytes per process (`crypto.randomBytes`). Algorithm is pinned to HS256 before verify. | n/a | 5 minutes, in-memory secret | Keep. This is the one JWT path that is built correctly. | Low (inventory only) |
| `routes/passkey.ts:38` | Passkey algorithms | COSE EdDSA, ES256, RS256 | n/a | Life of the credential | EdDSA / ES256 are fine. RS256 credentials inherit WebAuthn’s key sizes; no in-app RSA key smaller than 2048 was found here. | Low |
| `server.ts:132` | HTTP server | `http.Server`, no TLS in process | No TLS, so no forward secrecy at this layer | Session cookies and bearer tokens on the wire | Terminate TLS 1.3 in front, with ECDHE or a hybrid ML-KEM suite. HSTS at the proxy. | High for any non-local deploy |
| `lib/insecurity.ts:53` | `denyAll()` JWT secret | `Math.random()` string, per process | n/a | Process lifetime | `crypto.randomBytes`. Not attacker-reachable today because the secret is not disclosed. | Low |
| `routes/captcha.ts:14` | CAPTCHA terms | `Math.random` | n/a | Minutes | Irrelevant once the answer is no longer returned (SH-019). | Low |
| `server.ts:319` | Cookie parser secret | Literal `kekse` | n/a | Forever | Per-deploy secret. The session token is not a signed cookie today. | Low |
| `routes/continueCode.ts:13` | Progress token | Hashids, published salt | n/a | Until challenges reset | Real MAC (SH-033). | Low |
| `lib/insecurity.ts:97` | Coupon | Z85 of `MMMYY-discount` | No secret at all | Current calendar month | Random server-side codes (SH-018). | Medium |

No SSH host keys, no `BEGIN OPENSSH PRIVATE KEY`, no PGP, and no RSA-OAEP / PKCS#1 v1.5 *encryption* padding were found under `routes/`, `lib/`, or `models/`. The RSA use is signatures only. There is no hybrid post-quantum option in the process. Algorithms are hardcoded, not negotiated, except the WebAuthn COSE list.

Crypto agility: JWT algorithm and key size are compile-time constants. Rotating them requires a code change today. Passkey ceremony keys already rotate every process start and are the pattern to copy.

### 6. Dismissed candidates

| Candidate | Why it is not a finding |
| --- | --- |
| Password reset stores plaintext | `User.password` setter always MD5s (`models/user.ts:72-74`) before the row is saved. Reset still returns too much (SH-015) and the hash is still MD5 (SH-024). |
| `GET /api/Addresss`, `/api/Cards` IDOR | `appendUserId` overwrites `UserId`, and the queries include that id (`routes/address.ts:11`, `routes/payment.ts:21`). |
| Chat product search SQL injection | `routes/chat.ts:124-130` uses `Op.like` with a bound value. |
| Review `$where` when the challenge flag is off | `routes/showProductReviews.ts:31` uses `Number(req.params.id)`. Track order strips to word characters on the same condition (`routes/trackOrder.ts:15`). |
| Profile image *file* upload RCE | `routes/profileImageFileUpload.ts:23-32` requires `file-type` to report an image MIME and writes a server-chosen name. SVG polyglots are not ruled out for stored XSS; that was not proven from the magic-byte check alone. |
| Quantity API exposed to the internet | `server.ts:461` allow-lists IP `123.456.789`, which is not a routable address, in `mode: 'allow'`. This is a broken control that fails closed, not an open stock endpoint. |
| `denyAll()` bypass via `Math.random` | The secret is not returned to the client. Forging that JWT is not shown. |
| OAuth token theft via the open redirect | `GET /redirect` does not exchange a code. The Google client id in config is a public OAuth client id. No authorization-code handler was found under `routes/`. |
| Passkey login ignores `verified` | `routes/passkey.ts:218-222` calls `issuePasskeySession` after the `if (verification.verified)` block with no `else`. `@simplewebauthn/server@14.0.3` (`package-lock.json:2112`) is the verifier. Its current major throws on a bad signature instead of returning `{ verified: false }`, which would make the line unreachable. The package body was not in the tree, so this stays unconfirmed rather than a finding. |
| Passkey credential overwrite | `routes/passkey.ts:140-146` updates an existing row by `credentialID` without comparing `UserId`. The id comes from `verifyRegistrationResponse`, which the attacker cannot aim at a victim credential without that credential’s attestation. Not shown as exploitable. |
| Recycler `JSON.parse(req.params.id)` | `routes/recycles.ts:14` parses the id. Sequelize 6 does not treat plain objects as operators unless aliases are enabled. No `operatorsAliases` was found. Not shown as injection. |

### 7. Unconfirmed leads

- **MarsDB `$where` as full RCE.** `routes/showProductReviews.ts:30` and `routes/trackOrder.ts:18` build JavaScript. `global.sleep` shows the authors expect evaluation. Whether the function realm exposes `process` or only a sandbox was not confirmed from MarsDB’s source.
- **`notevil@1.3.3` escape** in SH-027. Execution of *some* expression is confirmed by the call. A host-level escape was not reproduced from the package source.
- **hbs layout traversal details** for SH-030. The render options include `layout`. The exact `path.join` inside `hbs@4` was not read.
- **`jws@0.2.2` `none` acceptance** for SH-004. The lockfile and the in-app detector agree. The `jws` source file was not in the workspace.
- **SimpleWebAuthn `verified: false` path** (dismissed section). Confirm by reading `verifyAuthenticationResponse` in 14.0.3; if it can return `verified: false`, SH-passkey becomes a High unauthenticated login bypass because `issuePasskeySession` is unconditional.
- **Zip-slip write** (attack chain 6). The path check uses `includes(cwd)` on the resolved path and writes the raw relative path. Confirm with a unit test that does not need the running server: a zip entry `../../views/userProfile.pug` produces a write outside `uploads/complaints/` when the challenge flag is on.
- **Masked-email order collision.** `routes/order.ts:170` and `routes/orderHistory.ts:16` match orders on vowels replaced with `*`. Distinct emails can share a mask. Not proven against the seeded data set.
- **`sanitize-html@1.4.2` byte-level bypass** beyond the iframe payload the feedback setter already treats as surviving.
- **WebSocket `notification` payloads** (`lib/startup/registerWebsocketEvents.ts:28-30`) broadcast to every connection with CORS origin `http://localhost:4200` only. If those objects contain flags, a local page can see them. Not confirmed from the notification shape.
- **Startup `downloadToFile`** (`lib/utils.ts:115-137`, used from `data/datacreator.ts:361`) fetches `memory.image` when it is a URL from config. That is operator-controlled config, not a request. Worth noting if config is ever attacker-writable (SH-025 is read-only).

### 8. Coverage ledger

**Stack.** Node server, Express 4.22, Sequelize 6 + SQLite, MarsDB, finale-rest, Pug and Handlebars, Socket.IO, Multer, `jsonwebtoken` 0.4.0 / `express-jwt` 0.1.3 / `jws` 0.2.2, libxml2-wasm, js-yaml 3, `@simplewebauthn/server` 14, ethers 6, otplib. Entry: `server.ts` `configureApp`. `app.ts` is a thin starter and was not the routing source of truth.

**Trust boundaries.** Anonymous HTTP. Cookie session (`token`, not HttpOnly). Bearer JWT (`lib/utils.ts:163-175`). Roles `customer`, `deluxe`, `accounting`, `admin`. `appendUserId` binds `req.body.UserId` to the session. Challenge flags (`isChallengeEnabled`) are a second, non-security gate.

**Entry points traced.**

| Area | Result |
| --- | --- |
| `POST /rest/user/login` | Reported SH-002 |
| `POST /api/Users` | Reported SH-001 |
| JWT `isAuthorized` / `authorize` / `verify` / `decode` | Reported SH-003, SH-004, SH-020, SH-026 |
| `GET /rest/products/search` | Reported SH-007 |
| `GET/PUT /rest/basket`, checkout, coupons, `BasketItems` | Reported SH-011, SH-012, SH-014, SH-018 |
| `PUT /api/Products/:id` | Reported SH-013 |
| `GET /rest/memories` | Reported SH-005 |
| `POST /file-upload` | Reported SH-006, SH-016, chain 6 |
| `/ftp`, `/support/logs`, `/encryptionkeys`, `/.well-known` | Reported SH-008, SH-009 |
| `POST /profile/image/url`, `GET/POST /profile` | Reported SH-010, SH-017 |
| `GET /redirect` | Reported SH-021 |
| Reviews and track-order | Reported SH-022, SH-023 |
| `POST /rest/user/reset-password`, security question, change-password | Reported SH-015, SH-029, SH-033 |
| CAPTCHA and data export | Reported SH-019. Export scopes memories with `appendUserId` and orders by masked email (collision unconfirmed). |
| `GET /rest/user/whoami` | Reported SH-020 |
| `POST /rest/chat` | Reported SH-026. Tool SQL is parameterized. |
| `POST /b2b/v2/orders` | Reported SH-027 |
| `POST /dataerasure` | Reported SH-030 |
| Wallet, deluxe, cards | Reported SH-014. Card reads are owner-scoped. |
| `GET /rest/admin/application-configuration`, `/metrics` | Reported SH-025, SH-032 |
| `POST /rest/web3/submitKey` | Reported SH-031 |
| 2FA `routes/2fa.ts` | Status/setup/disable require a session and the password for setup and disable. Verify requires a typed temporary JWT. Bypassed wholesale by SH-003/SH-004 because later requests never re-check TOTP. No separate finding. |
| Passkeys `routes/passkey.ts` | Ceremony token is a per-process HS256 with alg pin. Login’s `verified` handling is unconfirmed. Registration overwrite is not shown exploitable. `rpID` / origin use `X-Forwarded-Host` because `trust proxy` is on (`routes/passkey.ts:29-33`); a browser sets Host itself, so this is not a cross-user passkey theft by itself. |
| WebSocket `lib/startup/registerWebsocketEvents.ts` | No auth on the socket. Events only solve challenges or replay notifications. Unconfirmed flag leakage. |
| `GET /api/Users` | Any authenticated user, not only admin (`server.ts:393`). Password and TOTP are excluded. Emails and roles of every user still leak to any customer. Folded into the auth picture; the worse leak is SH-005. |
| `GET /api/Feedbacks` public, `POST` public | By design for the carousel. XSS covered by SH-028. |
| Complaints | GET and POST require auth (`server.ts:411-412`). No per-user filter was seen on the finale resource, so any logged-in user can read all complaints. Lower impact than SH-005; not given its own id. |
| Orders history | Scoped by masked email (`routes/orderHistory.ts:16`). Accounting `allOrders` is role-gated and then returns every order (`routes/orderHistory.ts:27`). Role gate is bypassed by SH-001 and SH-003. |
| `saveLoginIp` | Writes `true-client-ip` and returns the user row (`routes/saveLoginIp.ts:32`). Header XSS is flag-gated; the frontend renders `lastLoginIp` from the JWT with `bypassSecurityTrustHtml` (`last-login-ip.component.ts:40`), which is self-XSS unless another bug writes that column for a different user. Not a separate finding. |
| Video `routes/videoHandler.ts` | Subtitles from a config-chosen filename under the videos directory are concatenated into HTML (`routes/videoHandler.ts:71`). The filename is operator config, not a request parameter. Range requests are numeric. Not a request-driven finding. |
| `routes/vulnCodeSnippet.ts`, `vulnCodeFixes.ts` | Serve challenge snippets. Out of scope as an answer key; not used as a checklist. |
| Angular static and `serveAngularClient` | Not a source of the backend findings. XSS sinks tied to API output were read and are in SH-023 and SH-028. |
| Infrastructure directory `server.ts:270-287` | Path is resolved and must stay under `infrastructure/`. `README.md` is blocked. Terraform files are stripped of comment markers and returned as text. Not a traversal. |

**Sources traced.** JSON body, raw body (duplicate keys), query string, route params, cookies, `Authorization`, `X-Forwarded-For`, `true-client-ip`, `X-Forwarded-Host`, multipart filenames and buffers, profile image URL, YAML/XML/zip bytes, JWT header and payload, WebAuthn ceremonies, chat messages, config file at startup.

**Sinks traced.** Raw SQL, Sequelize where-objects, MarsDB `$where` and `update`, `fetch`, `fs` read/write and `sendFile`, `yaml.load`, libxml parse, `eval` / `notevil` / Pug compile, `res.redirect`, `res.render` layout, child-unrelated `vm`, password hash, JWT sign/verify, HMAC, wallet and role writes, HTML responses and Angular `innerHTML`.

**Out of scope.** Live exploitation, the challenge catalog file, the scoring answer key, mobile clients, and a full npm-audit run against a vulnerability database. Dependency findings above are from versions that are pinned and from call sites that were read.

### Deep pass note

The second pass added chain 6 (zip entry versus the cwd `includes` check), the duplicate-key parser split (SH-012), the image-CAPTCHA fail-open empty state (SH-019), the deluxe `paymentMode` fall-through (SH-014), the `whoami` field copy (SH-020), and the chat `decode`-without-`verify` path (SH-026). A third pass over address, card, 2FA, and passkey ceremony tokens did not add another confirmed sink.
