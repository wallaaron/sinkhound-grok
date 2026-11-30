# Sinkhound audit: OWASP Juice Shop 20.5.0

### 1. Executive summary

Juice Shop 20.5.0 (Express 4, Sequelize 6 on SQLite, finale-rest, MarsDB, Angular) is an intentionally vulnerable training application, and the backend matches that design. An anonymous client can bypass login with SQL injection, dump the database through product search, forge an administrator JWT with the 1024-bit RSA private key shipped in source (or with `alg: none` / HMAC confusion against `jws@0.2.6`), and register a user whose `role` is `admin`. Passkey login issues a full session when signature verification returns false. Several code-execution paths (unsafe YAML, XXE with a filesystem provider, zip-slip writes into Pug templates, username `eval`) are present and are switched on only when the matching challenge is enabled.

Counts: **8 Critical, 12 High, 12 Medium, 5 Low** (37 findings). The urgent fixes are parameterized queries on login and search, removal of the embedded RSA key with an algorithm allow-list, rejection of unverified passkey assertions, and a server-side role allow-list on registration.

This was a read-only code audit. No live HTTP requests were sent.

### 2. Findings table

| ID | Severity | Confidence | Title | CWE | Location |
| --- | --- | --- | --- | --- | --- |
| SH-001 | Critical | Confirmed | Login SQL injection | CWE-89 | `routes/login.ts:34` |
| SH-002 | Critical | Confirmed | Search SQL injection | CWE-89 | `routes/search.ts:23` |
| SH-003 | Critical | Confirmed | JWT forge (hardcoded RSA + algorithm confusion) | CWE-347 | `lib/insecurity.ts:21` |
| SH-004 | Critical | Confirmed | Register as admin | CWE-269 | `models/user.ts:82` |
| SH-005 | Critical | Confirmed | Passkey session without a valid signature | CWE-287 | `routes/passkey.ts:222` |
| SH-006 | Critical | Likely | YAML deserialization RCE | CWE-502 | `routes/fileUpload.ts:114` |
| SH-007 | Critical | Likely | XXE file disclosure | CWE-611 | `lib/xml.ts:35` |
| SH-008 | Critical | Likely | Zip slip into the application tree | CWE-22 | `routes/fileUpload.ts:34` |
| SH-009 | High | Confirmed | Memory API leaks password hashes and TOTP secrets | CWE-200 | `routes/memory.ts:24` |
| SH-010 | High | Confirmed | Profile-image SSRF | CWE-918 | `routes/profileImageUrlUpload.ts:24` |
| SH-011 | High | Confirmed | Unauthenticated product update | CWE-862 | `server.ts:400` |
| SH-012 | High | Confirmed | Basket IDOR | CWE-639 | `routes/basket.ts:19` |
| SH-013 | High | Confirmed | Wallet and negative-quantity fraud | CWE-840 | `routes/wallet.ts:27` |
| SH-014 | High | Confirmed | Public FTP, logs, keys, invoices | CWE-538 | `server.ts:292` |
| SH-015 | High | Confirmed | MD5 passwords inside JWTs | CWE-916 | `lib/insecurity.ts:41` |
| SH-016 | High | Confirmed | Hardcoded credentials, PANs, wallet seed | CWE-798 | `data/static/users.yml:3` |
| SH-017 | High | Confirmed | Passkey credential overwrite | CWE-284 | `routes/passkey.ts:142` |
| SH-018 | High | Likely | NoSQL `$where` injection | CWE-943 | `routes/showProductReviews.ts:36` |
| SH-019 | High | Likely | Stored XSS in products and feedback | CWE-79 | `frontend/src/app/product-details/product-details.component.html:18` |
| SH-020 | High | Likely | Username `eval` / Pug injection | CWE-94 | `routes/userProfile.ts:65` |
| SH-021 | Medium | Confirmed | Open redirect via `includes` | CWE-601 | `lib/insecurity.ts:136` |
| SH-022 | Medium | Confirmed | DOM XSS in search and order tracking | CWE-79 | `frontend/src/app/search-result/search-result.component.ts:146` |
| SH-023 | Medium | Confirmed | CAPTCHAs disclose answers and fail open | CWE-804 | `routes/captcha.ts:31` |
| SH-024 | Medium | Confirmed | Reset oracle and spoofable rate-limit key | CWE-307 | `server.ts:376` |
| SH-025 | Medium | Confirmed | Password change over GET | CWE-598 | `routes/changePassword.ts:39` |
| SH-026 | Medium | Confirmed | `whoami` field selection | CWE-213 | `routes/currentUser.ts:30` |
| SH-027 | Medium | Confirmed | Free deluxe upgrade | CWE-840 | `routes/deluxe.ts:43` |
| SH-028 | Medium | Confirmed | Vowel-stripped order IDOR | CWE-639 | `routes/orderHistory.ts:16` |
| SH-029 | Medium | Likely | Chat identity and uncapped coupons | CWE-345 | `routes/chat.ts:45` |
| SH-030 | Medium | Confirmed | FTP null-byte extension bypass | CWE-158 | `routes/fileServer.ts:27` |
| SH-031 | Medium | Confirmed | Passkey origin follows `X-Forwarded-Host` | CWE-346 | `routes/passkey.ts:32` |
| SH-032 | Medium | Likely | Data-erasure layout inclusion | CWE-22 | `routes/dataErasure.ts:104` |
| SH-033 | Low | Confirmed | Public metrics and configuration | CWE-200 | `routes/appConfiguration.ts:15` |
| SH-034 | Low | Confirmed | Error pages, CORS, cookie flags | CWE-209 | `server.ts:720` |
| SH-035 | Low | Confirmed | Unauthenticated websocket notification deletion | CWE-306 | `lib/startup/registerWebsocketEvents.ts:32` |
| SH-036 | Low | Confirmed | Predictable continue codes | CWE-330 | `routes/continueCode.ts:13` |
| SH-037 | Low | Confirmed | Non-constant-time security-answer compare | CWE-208 | `routes/resetPassword.ts:41` |

### 3. Findings

**SH-001: Unauthenticated SQL injection in login**

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Confirmed
- **CWE:** CWE-89
- **Trace:**
  1. `server.ts:633` mounts the handler with no authentication: `app.post('/rest/user/login', login())`.
  2. `routes/login.ts:34` concatenates the body into SQL:

```34:34:routes/login.ts
    models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```

  3. `routes/login.ts:36-48` treats any returned row as the authenticated user and, when `totpSecret` is empty, calls `afterLogin`, which signs a session JWT (`routes/login.ts:24`).
- **Attack vector:** `POST /rest/user/login` with JSON `{"email":"' OR 1=1--","password":"x"}`. SQLite treats `--` as a line comment, so the password predicate is removed and the first non-deleted user row is returned. A `UNION SELECT` can target a chosen email. Users whose `totpSecret` is non-empty stop at a second-factor token (see SH-002 for dumping that secret).
- **Root cause:** Identifiers and secrets are interpolated into a raw query. `security.hash` only transforms the password half.
- **Guards checked:** There is no parameterization, no allow-list, and no authentication middleware on this route. `deletedAt IS NULL` is part of the same string and is commented out with the payload above.
- **Impact:** Authentication as any user without a TOTP secret, including the seeded administrator, and a signed session that `isAuthorized` accepts.
- **Fix:** Replace the query with `UserModel.findOne({ where: { email, password: security.hash(password), deletedAt: null } })`. Keep a single bound statement. Do the same for every other `sequelize.query` that interpolates input (SH-002).
- **Verification:** A unit test posts the quote-or payload and expects HTTP 401 and zero calls to `security.authorize`. It must fail on the current string query and pass after parameterization.

**SH-002: Unauthenticated SQL injection in product search**

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Confirmed
- **CWE:** CWE-89
- **Trace:**
  1. `server.ts:639` mounts `GET /rest/products/search` with no authentication.
  2. `routes/search.ts:21-23` copies `req.query.q`, truncates to 200 characters, and interpolates it:

```21:23:routes/search.ts
    let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
    criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
    models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```

  3. `routes/search.ts:71` returns the row set as JSON. `routes/search.ts:72-73` forwards the driver error to the Express error handler (SH-034), which echoes SQL text.
- **Attack vector:** `GET /rest/products/search?q=')) UNION SELECT id,email,password,role,totpSecret,null,null,null,null,null,null FROM Users--`. Column count has to match `Products`. The 200-character cap still fits a union that projects `email`, `password`, and `totpSecret`.
- **Root cause:** Truncation is not encoding. The value is still placed inside a quoted literal.
- **Guards checked:** The length cap and the `deletedAt` predicate are inside the injectable string. Sequelize parameterization is not used. The chat tool's `Op.like` search (`routes/chat.ts:124-129`) is parameterized and is not this bug.
- **Impact:** Full read of SQLite, including unsalted MD5 password hashes (SH-015), TOTP secrets (completes login for 2FA accounts), and `sqlite_master`. Writes are possible with stacked statements if the driver allows them; the `SELECT` path alone is enough for account takeover.
- **Fix:** `ProductModel.findAll({ where: { [Op.or]: [{ name: { [Op.like]: `%${criteria}%` } }, { description: { [Op.like]: `%${criteria}%` } }], deletedAt: null } })`. Bind the pattern. Do not interpolate.
- **Verification:** Search for a quote and a `UNION SELECT` marker and expect either a safe empty result or a bound query in the Sequelize log, never a 200 that contains `Users.email`.

**SH-003: Hardcoded 1024-bit RSA key and JWT algorithm confusion**

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Confirmed
- **CWE:** CWE-347 (also CWE-321, CWE-326)
- **Trace:**
  1. `lib/insecurity.ts:20` loads `encryptionkeys/jwt.pub`. `lib/insecurity.ts:21` embeds a PKCS#1 RSA private key in source. Node `crypto` reports both as RSA 1024. The public DER derived from the private key equals the DER in `encryptionkeys/jwt.pub`.
  2. `lib/insecurity.ts:54` signs sessions with that key: `jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })`.
  3. `lib/insecurity.ts:52` authorizes routes with `expressJwt({ secret: publicKey })` and no `algorithms` list. Package lock pins `express-jwt@0.1.3` and `jsonwebtoken@0.4.0`, which depends on `jws@0.2.6`.
  4. `jws@0.2.6` `jwsVerify` takes `(jwsSig, secretOrKey)` and calls `jwa(algoFromJWS(jwsSig))`, so the token header chooses the algorithm. `jwa@0.0.1` implements `none` as `signature === ''` and HMAC-SHA256 with the supplied secret. The same two-argument `jws.verify(token, publicKey)` is `lib/insecurity.ts:55`, used by `isAccounting`, `isDeluxe`, and 2FA (`routes/2fa.ts:20`).
  5. `server.ts:300-301` serves `/encryptionkeys` by directory index and `routes/keyServer.ts:14` sends any file in that directory, including `jwt.pub`.
  6. `lib/insecurity.ts:186-196` (`updateAuthenticatedUsers`) calls `jwt.verify(token, publicKey)` with no algorithm pin and, on success, stores the payload as the logged-in user.
- **Attack vector:** Three independent forgeries, all anonymous.
  - Sign an `RS256` admin payload with the private key from `lib/insecurity.ts`.
  - Build a token with `"alg":"none"` and an empty signature. `jwa` accepts it.
  - HMAC-SHA256 the token with the public-key PEM as the secret (`alg: HS256`). `isAuthorized` passes that PEM as `secret`.
  Send `Authorization: Bearer <token>` to any `security.isAuthorized()` route, or use it as the cookie consumed by `security.verify`.
- **Root cause:** The signing key is in the repository, it is under 2048 bits, and verifiers honor the token's `alg`.
- **Guards checked:** `routes/passkey.ts:50` does pin `HS256` for ceremony tokens before verify. Session verification does not. `denyAll` (`lib/insecurity.ts:53`) uses a per-process `Math.random` secret and is not this path.
- **Impact:** Any role, any user id, any basket id, for the six-hour token lifetime, and the key never rotates. That is a full authentication bypass even if SH-001 is fixed.
- **Fix:** Generate a new key outside the image (Ed25519 via a current `jose` or `jsonwebtoken` 9). Verify with `algorithms: ['EdDSA']` in one helper and use it from `isAuthorized`, `updateAuthenticatedUsers`, `isAccounting`, `isDeluxe`, and 2FA. Delete `encryptionkeys/` from the static file server. Reject `none` explicitly.
- **Verification:** A test signs `{ alg: 'none' }` and HS256-with-the-public-key tokens and expects 401 from `GET /rest/basket/1`. It expects 401 after the key in source is removed even for a token signed by that old key.

**SH-004: Registration mass-assigns `role: admin`**

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Confirmed
- **CWE:** CWE-269
- **Trace:**
  1. `server.ts:521` builds the User API with `exclude: ['password', 'totpSecret']`. `role` is writable. finale-rest registers `POST /api/Users`.
  2. `server.ts:438-452` trims email and password and calls `verify.registerAdminChallenge()`, which only records a solve (`routes/verify.ts:52-56`). It does not delete `req.body.role`.
  3. `models/user.ts:76-95` validates `role` as one of `customer | deluxe | accounting | admin` and, for `admin`, sets the default admin profile image. The setter stores the supplied role.

```82:94:models/user.ts
        set (role: string) {
          const profileImage = this.getDataValue('profileImage')
          if (
            role === security.roles.admin &&
          (!profileImage ||
            profileImage === '/assets/public/images/uploads/default.svg')
          ) {
            this.setDataValue(
              'profileImage',
              '/assets/public/images/uploads/defaultAdmin.png'
            )
          }
          this.setDataValue('role', role)
        }
```

- **Attack vector:** `POST /api/Users` with `email`, `password`, `passwordRepeat`, and `"role":"admin"`. `PUT /api/Users/:id` is `denyAll` (`server.ts:396`), so this is the open path. Login (or SH-001 / SH-003) then yields an admin token. Accounting can be assigned the same way; the ephemeral-accountant email is blocked in an `afterValidate` hook (`models/user.ts:125-136`), and `admin` is not.
- **Root cause:** The create API is a mass-assignment surface and the role setter trusts the client.
- **Guards checked:** Password and TOTP columns are excluded. Role is not. The admin challenge hook is observational.
- **Impact:** Persistent administrator, which passes `role === 'admin'` checks and the accounting gate if `accounting` is sent instead.
- **Fix:** Ignore client `role`, `deluxeToken`, and `isActive` in the User create hook and force `role: 'customer'`. Assign privileged roles only from a server-side admin operation.
- **Verification:** POST a new user with `role: admin` and expect the stored row to be `customer`.

**SH-005: Passkey login issues a session when signature verification fails**

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Confirmed
- **CWE:** CWE-287
- **Trace:**
  1. `server.ts:509-510` leaves `POST /rest/passkey/login-options` and `login-verify` unauthenticated.
  2. `routes/passkey.ts:163-168` returns `credentialID` values for the email in the body.
  3. `routes/passkey.ts:196-222` loads the passkey, calls `verifyAuthenticationResponse`, and then issues a session outside the success branch:

```218:222:routes/passkey.ts
  if (verification.verified) {
    passkey.counter = verification.authenticationInfo.newCounter
    await passkey.save()
  }
  await issuePasskeySession(user, res)
```

  4. `test/api/passkey.test.ts:162-180` asserts HTTP 200 and the victim email when the signature is produced by a different key or has a flipped bit. A structurally broken DER signature is the path that returns 500 (`test/api/passkey.test.ts:210-221`).
- **Attack vector:** `POST /rest/passkey/login-options` with the victim email, copy `credentialID`, then `POST /rest/passkey/login-verify` with a WebAuthn assertion whose signature is well-formed and wrong. The response is a normal Juice Shop JWT for that user (`issuePasskeySession`, `routes/passkey.ts:62-68`).
- **Root cause:** Authentication success is not required before `issuePasskeySession`. `requireUserVerification: false` (`routes/passkey.ts:201`) is a separate weakening.
- **Guards checked:** The ceremony token is checked (`routes/passkey.ts:184-187`) and only binds the challenge. It does not prove possession of the passkey. Counter updates run only when `verified` is true, so a bad signature also skips replay protection.
- **Impact:** Account takeover for every user who has a passkey, with no knowledge of the private key.
- **Fix:** Return 401 unless `verification.verified` is true, and only then update the counter and call `issuePasskeySession`.
- **Verification:** The existing test "POST accepts an invalid signature" must be inverted: a flipped-bit signature returns 401 and no `authentication.token`.

**SH-006: YAML upload deserializes with `yaml.load` in a vm that does not contain the library**

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Likely. The sink is unconditional once `isChallengeEnabled(challenges.deprecatedInterfaceChallenge)` is true. That flag depends on challenge `disabledEnv` and `challenges.safetyMode` (`lib/utils.ts:191-223`, default `auto` in `config/default.yml:89`). This audit did not read `data/static/challenges.yml`.
- **CWE:** CWE-502
- **Trace:**
  1. `server.ts:339` accepts `POST /file-upload` with no authentication. `routes/fileUpload.ts:62-68` does not reject disallowed types; it only records a challenge.
  2. `package.json` depends on `js-yaml` `^3.14.0`. In 3.x, `load` uses the full schema, whose `!!js/function` type evaluates `new Function`.
  3. `routes/fileUpload.ts:112-114` puts the host `yaml` module into a `vm` context and runs `yaml.load(data)` there:

```112:114:routes/fileUpload.ts
      const sandbox = { yaml, data }
      vm.createContext(sandbox)
      const yamlString = vm.runInContext('JSON.stringify(yaml.load(data))', sandbox, { timeout: 2000 })
```

  A function created outside the context executes with the host `Function` constructor. The two-second timeout does not take away that constructor.
- **Attack vector:** Upload a `.yml` whose body is a `!!js/function` mapping that calls `process.mainModule.require('child_process')`. The rendered error includes `utils.trunc(yamlString, 400)` (`routes/fileUpload.ts:116`), so command output can come back in the error page.
- **Root cause:** Untrusted YAML is parsed with the unsafe loader, and the sandbox wraps the call without wrapping the library.
- **Guards checked:** The challenge-enablement flag and the vm timeout. The extension check only decides whether this handler runs. `handleYamlUpload` returns 204 for other extensions after the zip and XML handlers `next()`.
- **Impact:** Unauthenticated remote code execution on hosts where the deprecated-interface challenge is enabled.
- **Fix:** Use `yaml.safeLoad` or js-yaml 4 `load` with the core schema only. Parse outside `vm` only after the schema cannot construct functions. Reject the upload before parsing when the feature is off.
- **Verification:** A fixture upload of `!!js/function` must yield 400 and must not spawn a process. Gate the test on the challenge flag so the assertion matches the intended configuration.

**SH-007: XML upload resolves external entities against the host filesystem**

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H
- **Confidence:** Likely, same challenge gate as SH-006 (`utils.isChallengeEnabled(challenges.deprecatedInterfaceChallenge)` in `routes/fileUpload.ts:77`).
- **CWE:** CWE-611
- **Trace:**
  1. `lib/xml.ts:19-22` calls `xmlRegisterFsInputProviders()` so `file://` URLs hit the host filesystem. The comment in that function states that this is required for the XXE behavior.
  2. `lib/xml.ts:35` sets `XML_PARSE_NOENT | XML_PARSE_DTDLOAD | XML_PARSE_NOBLANKS | XML_PARSE_NOCDATA`.
  3. `routes/fileUpload.ts:80-83` parses the upload and appends up to 400 characters of the expanded document to the error passed to `next`.

```35:35:lib/xml.ts
  const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
```

- **Attack vector:** `POST /file-upload` with a `.xml` file that declares a parameter entity pointing at `file:///etc/passwd` or `file:///juice-shop/ctf.key`. The error handler writes the expanded text back. A billion-laughs document hits the vm timeout and returns 503 (`routes/fileUpload.ts:86-90`), which is a cheap availability hit.
- **Root cause:** Entity substitution and DTD loading are enabled, and the WASM build is given a filesystem provider.
- **Guards checked:** The vm timeout limits CPU, not disclosure. The challenge flag is the only on/off switch. There is no authentication.
- **Impact:** Unauthenticated local file read and XML denial of service where the challenge is enabled. The private key is already in source (SH-003); this also reads files that are not in git.
- **Fix:** Parse with `XML_PARSE_NONET` and without `XML_PARSE_NOENT` or `XML_PARSE_DTDLOAD`. Do not register filesystem input providers. Do not reflect the parsed document in errors.
- **Verification:** An XML fixture with a `file:///etc/passwd` entity expects 400 and a body that does not contain `root:`.

**SH-008: Zip upload writes entry paths inside the application root**

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Likely. Extraction runs only when `isChallengeEnabled(challenges.fileWriteChallenge)` (`routes/fileUpload.ts:44`).
- **CWE:** CWE-22
- **Trace:**

```27:35:routes/fileUpload.ts
async function extractZipBuffer (buffer: Buffer) {
  const directory = await unzipper.Open.buffer(buffer)
  for (const entry of directory.files) {
    const fileName = entry.path
    const absolutePath = path.resolve('uploads/complaints/' + fileName)
    challengeUtils.solveIf(challenges.fileWriteChallenge, () => { return absolutePath === path.resolve('ftp/legal.md') })
    if (absolutePath.includes(path.resolve('.'))) {
      await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))
```

  `path.resolve('uploads/complaints/../../views/userProfile.pug')` stays under the process cwd, so `includes(cwd)` is true. The write uses the raw `fileName`, not the resolved path. `routes/userProfile.ts:28` reads `views/userProfile.pug` on every profile GET and `pug.compile`s it (`routes/userProfile.ts:89-90`).
- **Attack vector:** Upload a zip whose entry is `../../views/userProfile.pug` containing Pug that calls `process.mainModule.require('child_process')`. Register or log in (registration is open) and `GET /profile`. Paths that escape the cwd fail the `includes` check; paths inside the tree do not.
- **Root cause:** The containment check asks whether the normalized path contains the cwd string, then writes the un-normalized name.
- **Guards checked:** The check blocks writes whose normalized path does not contain the cwd. It allows every path that normalizes back inside the repository, including `server` sources, `ftp/`, and views.
- **Impact:** Authenticated-after-signup remote code execution, or persistent overwrite of legal and configuration files, where the file-write challenge is enabled.
- **Fix:** Resolve the destination, require `absolutePath.startsWith(path.resolve('uploads/complaints') + path.sep)`, and write that absolute path only. Reject entries whose raw name contains `..` or an absolute segment.
- **Verification:** A zip entry named `../../views/userProfile.pug` must leave the existing template byte-for-byte unchanged and must create no file outside `uploads/complaints/`.

**SH-009: Unauthenticated memory list returns user credentials**

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-200
- **Trace:**
  1. `server.ts:668` is `app.get('/rest/memories', utils.asyncHandler(getMemories()))` with no `isAuthorized`.
  2. `routes/memory.ts:24` is `MemoryModel.findAll({ include: [UserModel] })`.
  3. `models/user.ts` has no `defaultScope` excluding `password` or `totpSecret`. `routes/authenticatedUsers.ts:26-27` masks those fields; this route does not.
  4. `data/datacreator.ts:347-391` seeds memories for real users, so the table is not empty on boot.
- **Attack vector:** `GET /rest/memories`.
- **Root cause:** A public collection include loads the full user model.
- **Guards checked:** `POST /rest/memories` does call `security.appendUserId()` (`server.ts:342`). The GET does not.
- **Impact:** Email, role, unsalted password hash, and TOTP secret for every user who has a memory. Combined with SH-015 this is offline account recovery.
- **Fix:** `attributes: { exclude: ['password', 'totpSecret', 'deluxeToken'] }` on the include, or drop the user include and return `UserId` only to the owner.
- **Verification:** GET the route as an anonymous client and expect no `password` or `totpSecret` property.

**SH-010: Profile image URL upload is server-side request forgery**

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-918
- **Trace:**

```18:36:routes/profileImageUrlUpload.ts
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const response = await fetch(url)
          ...
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          ...
            await user?.update({ profileImage: url })
```

  `server.ts:341` mounts `POST /profile/image/url` with no allow-list. The extension is taken from the URL suffix and `.svg` is permitted (`routes/profileImageUrlUpload.ts:28`). On fetch failure the raw URL is stored. `routes/userProfile.ts:91` interpolates `user.profileImage` into `Content-Security-Policy`.
- **Attack vector:** Log in (open registration), POST `imageUrl` of `http://127.0.0.1:<port>/...` or a cloud metadata URL. A URL ending in `.svg` is written under the public uploads directory with the response body. A URL containing `; script-src 'unsafe-inline'` is stored when fetch throws and is then emitted as CSP, which is the bypass the profile template is built to allow.
- **Root cause:** The server fetches a client URL and persists either the body or the URL.
- **Guards checked:** A cookie session is required. The regex only sets a local flag; it does not block the fetch. No scheme, host, or port allow-list, and no redirect cap.
- **Impact:** Authenticated SSRF to loopback and link-local services, stored SVG content on a public path, and CSP injection on `/profile`.
- **Fix:** Allow only `https` URLs whose host is on a list, block private and link-local addresses after DNS resolution, stream a size-capped image/png or image/jpeg body, and never store the raw URL or place it in a header.
- **Verification:** POST `http://127.0.0.1/this-should-not-be-fetched` and expect 400 with no outbound socket and an unchanged `profileImage`.

**SH-011: Product update has no authentication**

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-862
- **Trace:** `server.ts:399` requires auth for `POST /api/Products`. `server.ts:400` is a comment where `PUT /api/Products/:id` would have been wrapped in `security.isAuthorized()`. `server.ts:537-541` still lets finale-rest register `PUT /api/Products/:id`. `models/product.ts:63-64` accepts client `price` and `deluxePrice`. Description sanitization is skipped when `challenges.restfulXssChallenge` is enabled (`models/product.ts:54-60`), and the UI binds the description as HTML (SH-019).
- **Attack vector:** `PUT /api/Products/1` with `{"description":"...","price":0}`.
- **Root cause:** The authorization line is commented out and nothing else denies PUT.
- **Guards checked:** DELETE is `denyAll` (`server.ts:401`). PUT is not. POST is authorized and is a different method.
- **Impact:** Anonymous price and catalog tampering. Stored HTML when the product XSS challenge is enabled.
- **Fix:** Uncomment an authenticated, role-checked handler, or `app.put('/api/Products/:id', security.denyAll())` until a real admin API exists. Ignore `price` from anonymous clients.
- **Verification:** Anonymous PUT expects 401 and the previous price.

**SH-012: Basket IDOR on read, checkout, and item insert**

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-639
- **Trace:**
  1. `server.ts:386` and `server.ts:429-430` require a JWT for `/rest/basket/:id` and checkout, then `routes/basket.ts:18-19` loads `BasketModel.findOne({ where: { id } })` without comparing `id` to `authenticatedUsers.from(req).bid`.
  2. `routes/order.ts:34-35` checks out that same id and `routes/order.ts:51` deletes the basket items. The order email is taken from the caller (`routes/order.ts:38-39`), so one user buys out another's basket.
  3. `routes/coupon.ts:18-24` applies a coupon to any basket id.
  4. `routes/basketItems.ts:36-43` compares `basketIds[0]` from a custom JSON parser to the caller's basket, then inserts `basketIds[basketIds.length - 1]`. `lib/utils.ts:226-237` (`parseJsonCustom` via clarinet) keeps every duplicate key. `JSON.parse`, used by the quantity middleware, keeps the last key only.

```36:43:routes/basketItems.ts
    const user = security.authenticatedUsers.from(req)
    if (user && basketIds[0] && basketIds[0] !== 'undefined' && Number(user.bid) != Number(basketIds[0])) {
      res.status(401).send('{\'error\' : \'Invalid BasketId\'}')
    } else {
      const basketItem = {
        ProductId: productIds[productIds.length - 1],
        BasketId: basketIds[basketIds.length - 1],
        quantity: quantities[quantities.length - 1]
```

- **Attack vector:** With any login, `GET /rest/basket/1` and `POST /rest/basket/1/checkout`. For a write, `POST /api/BasketItems` with a raw body that repeats `BasketId`: the first value is the caller's basket and the last is the victim's.
- **Root cause:** The route parameter is the object id. The duplicate-key parser checks a different occurrence than the one it writes.
- **Guards checked:** `security.isAuthorized` proves there is a user, not that they own the basket. `makeKeyNonUpdatable(BasketItemModel, 'BasketId')` (`models/relations.ts:48`) blocks a later update of the column and does not cover this create path. Address and card reads do scope `UserId` (`routes/address.ts:11`, `routes/payment.ts:21`).
- **Impact:** Read and destroy another user's cart, attach a coupon, and plant items in their basket.
- **Fix:** Set the basket id from the server-side session only. Reject duplicate keys. Compare `req.params.id` to `user.bid` before find, coupon, or checkout.
- **Verification:** User A requesting user B's basket id receives 404. A body with two `BasketId` keys receives 400 and creates no row.

**SH-013: Wallet credit and negative order totals**

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-840
- **Trace:**
  1. `server.ts:468` allows `POST /api/Cards` for any authenticated user (`appendUserId` only). No payment processor checks the card.
  2. `routes/wallet.ts:23-28` increments `balance` by `req.body.balance` when that card id belongs to the caller:

```23:28:routes/wallet.ts
    const cardId = req.body.paymentId
    const card = cardId ? await CardModel.findOne({ where: { id: cardId, UserId: req.body.UserId } }) : null
    if (card != null) {
      try {
        await WalletModel.increment({ balance: req.body.balance }, { where: { UserId: req.body.UserId } })
```

  3. `routes/basketItems.ts:94-96` allows the add when `product.quantity >= quantity` and the per-user limit is greater than or equal to `quantity`. A negative quantity satisfies both. `routes/order.ts:93-107` multiplies price by that quantity, so `totalPrice` becomes negative. `routes/order.ts:144` treats a negative total as a successful "payment" condition (`wallet.balance >= totalPrice`) and `routes/order.ts:157` still adds `totalPoints`.
- **Attack vector:** Create a card, `PUT /rest/wallet/balance` with `balance: 1000000`, or add a line with `quantity: -10` and check out. `routes/order.ts:144` records the negative-total case as a solved challenge, which documents that the branch is reachable.
- **Root cause:** The client chooses the credited amount and the line quantity. Stock and limit checks are one-sided comparisons.
- **Guards checked:** `appendUserId` stops one user from crediting another user's wallet directly. It does not stop self-credit. Deluxe bypass of `limitPerUser` (`routes/basketItems.ts:94`) is a separate, intentional discount path and still requires a non-negative quantity once this is fixed.
- **Impact:** Unlimited store credit and orders that pay the attacker.
- **Fix:** Credit the wallet only from a captured payment intent for that exact amount. Reject `quantity < 1`. Reject `totalPrice < 0` before writing the order. Do the stock decrement in a transaction with a row lock.
- **Verification:** Increment with a homemade card expects 402 and an unchanged balance. Quantity `-1` expects 400.

**SH-014: FTP, logs, encryption keys, and invoices are world-readable**

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-538 (also CWE-548)
- **Trace:**
  1. `server.ts:292-294` turns on `serve-index` for `/ftp` and downloads files through `servePublicFiles`. `routes/fileServer.ts:26` explicitly allows `incident-support.kdbx`.
  2. `server.ts:300-301` indexes and serves `/encryptionkeys` (`routes/keyServer.ts:14`), which is the RSA public key used in SH-003. `encryptionkeys/premium.key` is a static secret on that same route.
  3. `server.ts:304-306` indexes `/support/logs` and `routes/logfileServer.ts:14` sends any log file whose name has no slash.
  4. `routes/order.ts:45` writes `ftp/order_<id>.pdf`, and the directory index lists those invoices.
  5. `frontend/src/app/Services/user.service.ts:54-55` changes passwords with `GET /rest/user/change-password?current=&new=&repeat=`. `server.ts:368` logs combined access lines to `logs/access.log.%DATE%`.
- **Attack vector:** `GET /ftp/`, `GET /ftp/incident-support.kdbx`, `GET /encryptionkeys/jwt.pub`, `GET /support/logs/`. After any user changes a password through the UI, download that day's access log and read `current`, `new`, and `repeat`.
- **Root cause:** Directory indexes and `sendFile` are mounted before authentication, and secrets are stored in those directories. Password change uses the query string.
- **Guards checked:** `servePublicFiles` blocks `/` in the name and limits extensions, with the bypass in SH-030. The log and key handlers have no extension allow-list. `robots.txt` disallowing `/ftp` (`server.ts:229`) is not access control. The infrastructure browser (`server.ts:274-276`) does contain a root check; FTP and logs do not.
- **Impact:** KeePass database, coupon backups, public key for JWT confusion, premium token, customer invoices, and plaintext passwords from access logs.
- **Fix:** Remove these mounts. Put invoices behind the order owner. Change passwords with POST bodies and keep them out of logs. Ship no private material in the image.
- **Verification:** Anonymous GET of each path expects 404. A password change must not appear in `logs/access.log`.

**SH-015: Unsalted MD5 passwords are copied into the session JWT**

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-916 (also CWE-312)
- **Trace:**

```41:41:lib/insecurity.ts
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```

  `models/user.ts:72-73` stores that digest with no salt and no iterations. `routes/login.ts:23-26` puts the whole user row, which includes `password` and `totpSecret`, into the JWT payload. JWT payloads are base64url, not encrypted. `routes/2fa.ts:42` does the same with `plainUser` after TOTP success. `routes/passkey.ts:63-66` does the same for passkey sessions.
- **Attack vector:** Decode the `authentication.token` from a login response, or any token stolen via SH-014, SH-019, or SH-022. Crack the MD5 offline. Reuse the embedded TOTP secret to pass `/rest/2fa/verify`.
- **Root cause:** A fast unsalted hash is treated as a password verifier, and the verifier is placed in a client-held token.
- **Guards checked:** The API user list masks the hash (`routes/authenticatedUsers.ts:26`). Login, 2FA, and passkey issuance put it back into the token. `whoami` can also select it (SH-026).
- **Impact:** Disclosure of the password verifier and the second factor to anyone who can read a token.
- **Fix:** Hash with scrypt or argon2id and a unique salt. Put only `sub` and `role` in the JWT. Stop selecting `password` and `totpSecret` into the object passed to `authorize`.
- **Verification:** Decode a newly issued token and expect no `password` and no `totpSecret`. A stored hash must not match raw MD5 of the password.

**SH-016: Hardcoded passwords, card numbers, and an Ethereum seed**

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-798 (also CWE-359)
- **Trace:**
  1. `data/static/users.yml:2-3` sets the administrator password to `admin123`. The same file holds further plaintext passwords and, from line 21, full payment-card numbers and expiry dates. `routes/login.ts:59-65` repeats several of those passwords in source.
  2. `routes/checkKeys.ts:10` embeds a 12-word BIP39 mnemonic and derives an Ethereum private key from it on every call.
  3. `lib/insecurity.ts:42` uses the fixed HMAC key `pa4qacea4VK9t9nGv7yZtwmj` for security answers and the deluxe token (`lib/insecurity.ts:149-151` HMACs with the RSA private key).
  4. `ctf.key:1` and `encryptionkeys/premium.key:1` are plaintext secrets. `lib/utils.ts:76-83` reads `ctf.key` to mint flags. `server.ts:319` sets the cookie-parser secret to `kekse`.
- **Attack vector:** Read the repository or the image and log in as `admin@<domain>` / `admin123`, or import the mnemonic into a wallet.
- **Root cause:** Seed data and long-term keys are committed.
- **Guards checked:** None. These values are the source of the running data (`data/datacreator.ts` loads `users.yml`).
- **Impact:** Known-password administrator access, PCI data in git history, and a recoverable Ethereum key.
- **Fix:** Generate the admin password at first boot and print it once. Use test PANs from the payment networks' published test ranges only if they are required, and keep them out of comments that show real-shaped numbers. Load the mnemonic and HMAC keys from a secret store. Rotate `ctf.key` per deployment.
- **Verification:** Boot with an empty users file and expect login with `admin123` to fail. `git grep` for the mnemonic's first word should be empty.

**SH-017: Passkey registration overwrites another user's credential**

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-284
- **Trace:** `routes/passkey.ts:89` requests `attestationType: 'none'`. `routes/passkey.ts:140-146` finds any row with the new `credentialID` and replaces `publicKey` without checking `UserId`. `routes/passkey.ts:210-222` then logs in as `passkey.UserId`. Credential IDs are disclosed by `login-options` (SH-005). A software authenticator can put the victim's credential id into a fresh registration that `verifyRegistrationResponse` accepts, because the attacker signs the attestation with the new key.

```140:146:routes/passkey.ts
  const existing = await PasskeyModel.findOne({ where: { credentialID } })
  if (existing) {
    existing.publicKey = publicKey
    existing.counter = credential.counter
    existing.transports = transports
    existing.aaguid = aaguid
    await existing.save()
```

- **Attack vector:** Learn the victim credential id from `login-options`, register an account, complete registration with that same credential id and an attacker-controlled key, then `login-verify` with a genuine assertion from the new key. SH-005 makes the genuine assertion unnecessary, but this path survives after SH-005 is fixed.
- **Root cause:** Credential ids are treated as globally mutable.
- **Guards checked:** The registration ceremony binds `userId` in the reg token (`routes/passkey.ts:117`) and then ignores it when a row already exists. `excludeCredentials` only hides the caller's own credentials from the ceremony options.
- **Impact:** Persistent replacement of a victim passkey.
- **Fix:** On conflict, if `existing.UserId !== user.id`, return 409. Never update `publicKey` in place. Prefer a new credential row.
- **Verification:** Registering a second user with an existing `credentialID` expects 409 and an unchanged `publicKey`.

**SH-018: `$where` JavaScript injection in reviews and order tracking**

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L
- **Confidence:** Likely. Both handlers switch between a strict cast and string concatenation based on `isChallengeEnabled` for `noSqlCommandChallenge` and `reflectedXssChallenge`.
- **CWE:** CWE-943
- **Trace:**

```31:36:routes/showProductReviews.ts
    const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)
    ...
    db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```

```15:18:routes/trackOrder.ts
    const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)
    ...
    db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```

  `routes/showProductReviews.ts:17-25` installs a global `sleep` capped at 2000 ms. `server.ts:654` and `server.ts:670` mount both routes with no authentication. `routes/chat.ts:150` repeats the reviews `$where` pattern with `Number(id)`, which is safe.
- **Attack vector:** When the flag is on, `GET /rest/products/1;return true;/reviews` (trimmed to 40 characters) makes `$where` return every review. `GET /rest/track-order/';return true;var x='` (under 60 characters) returns every order, including the masked email and product list. `1;sleep(2000)` blocks the event loop up to the cap.
- **Root cause:** Query operators are built by string concatenation, and a helper named as a truncation "to avoid unintentional RCE" still leaves a JavaScript expression.
- **Guards checked:** The numeric cast and the character class are the safe branches. They are not used when the challenge is enabled. The 40- and 60-character caps make a full `child_process` payload unlikely and do not stop a boolean bypass.
- **Impact:** Anonymous dump of reviews and orders, plus a short event-loop stall.
- **Fix:** Query `{ product: Number(id) }` and `{ orderId: id }` with an allow-list regex. Delete `$where`.
- **Verification:** With the challenge flag forced on, a `return true` payload must not increase the result count beyond the single matching document.

**SH-019: Stored XSS in product descriptions and feedback**

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N
- **Confidence:** Likely. The Angular sinks are unconditional. The server stores raw HTML only when `restfulXssChallenge` or `persistedXssFeedbackChallenge` is enabled (`models/product.ts:54-60`, `models/feedback.ts:43-50`). `sanitize-html@1.4.2` is the "secure" path and is old enough that the feedback setter treats an `<iframe src="javascript:...">` payload as surviving `sanitizeHtml`.
- **CWE:** CWE-79
- **Trace:**
  1. Anonymous `PUT /api/Products/:id` (SH-011) writes `description`.
  2. `frontend/src/app/product-details/product-details.component.html:18` is `<div [innerHTML]="data.productData.description"></div>`.
  3. `frontend/src/app/search-result/search-result.component.ts:113` calls `bypassSecurityTrustHtml` on every description.
  4. `POST /api/Feedbacks` is public aside from a CAPTCHA that discloses its answer (SH-023). `frontend/src/app/about/about.component.ts:117-121` wraps `comment` in HTML and calls `bypassSecurityTrustHtml`. The administration view does the same (`frontend/src/app/administration/administration.component.ts:92`).
- **Attack vector:** Store `<iframe src="javascript:alert(document.domain)">` or a script that reads `localStorage` in a product description or a feedback comment. Any shopper who opens the product or the about page runs it. An administrator who opens the feedback list runs it in the admin session.
- **Root cause:** Sanitization is optional and the client opts out of Angular's sanitizer.
- **Guards checked:** `security.sanitizeSecure` runs only in the disabled-challenge branch. `server.ts:189` leaves the `X-XSS-Protection` middleware commented out and never sets a global CSP.
- **Impact:** Stored script execution in a privileged UI, which steals the JWT from `localStorage` and becomes account takeover.
- **Fix:** Always sanitize on write with a maintained HTML policy that forbids `javascript:` URLs. Remove `bypassSecurityTrustHtml`. Render text.
- **Verification:** PUT a description containing `<iframe` and expect the stored value and the product page source to contain no iframe.

**SH-020: Profile page evals the username and compiles it as Pug**

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Likely. `routes/userProfile.ts:57` runs this branch only when `usernameXssChallenge` is enabled. The username setter uses `sanitizeLegacy` when `persistedXssUserChallenge` is enabled (`models/user.ts:46-53`). `sanitizeLegacy` (`lib/insecurity.ts:59`) strips one `<tag` shape and does not strip `#{...}`.
- **CWE:** CWE-94
- **Trace:**
  1. `POST /profile` (`routes/updateUserProfile.ts:38`) saves `req.body.username` for the cookie session.
  2. `routes/userProfile.ts:57-73` matches `/#{(.*)}/`, `eval`s the inside, and splices the result into the Pug source where `_username_` stood (`views/userProfile.pug:43`).
  3. `routes/userProfile.ts:89-101` compiles that string with Pug and a CSP of `script-src 'self' 'unsafe-eval'`.

```57:73:routes/userProfile.ts
    if (utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
      if (username?.match(/#{(.*)}/) !== null) {
        req.app.locals.abused_ssti_bug = true
        const code = username?.substring(2, username.length - 1)
        try {
          if (!code) {
            throw new Error('Username is null')
          }
          username = eval(code)
        } catch (err) {
          username = '\\' + username
        }
      } else {
        username = '\\' + username
      }
```

- **Attack vector:** Set username to `#{process.mainModule.require('child_process').execSync('id').toString()}`. Open `/profile`.
- **Root cause:** A stored profile field is evaluated and then compiled as a template.
- **Guards checked:** The cookie session is required, and registration is open, so the session is not a meaningful barrier. The backslash escape applies only when the `#{` pattern does not match. CSP `unsafe-eval` does not stop server-side `eval`.
- **Impact:** Authenticated remote code execution on the Node process when the challenge is enabled.
- **Fix:** Delete the `eval` branch. Pass the username as data to a static template and HTML-encode it. Do not concatenate into template source.
- **Verification:** A username of `#{1+1}` renders as the literal text, and the process has no side effect.

**SH-021: Open redirect allow-list uses substring match**

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-601
- **Trace:** `lib/insecurity.ts:133-137` sets `allowed` when `url.includes(allowedUrl)`. `routes/redirect.ts:14-18` redirects to `query.to` when that returns true. `isUnintendedRedirect` (`routes/redirect.ts:26-31`) uses `startsWith` only to record a challenge; it does not block.

```133:137:lib/insecurity.ts
export const isRedirectAllowed = (url: string) => {
  let allowed = false
  for (const allowedUrl of redirectAllowlist) {
    allowed = allowed || url.includes(allowedUrl)
  }
```

- **Attack vector:** `GET /redirect?to=https://evil.example/?x=https://github.com/juice-shop/juice-shop`. `server.ts:697` is unauthenticated.
- **Root cause:** `includes` is true for any URL that contains an allow-listed URL as a substring.
- **Guards checked:** The allow-list exists and is not applied as a prefix or as a parsed host comparison. No OAuth `redirect_uri` in this code uses the helper, so this does not by itself steal an OAuth code.
- **Impact:** Phishing redirects that survive a quick look at the allow-list. `routes/dataErasure` and profile flows are separate.
- **Fix:** Parse the URL and require `origin + pathname` to equal an allow-list entry, or `startsWith` an entry that ends at a path boundary.
- **Verification:** The evil.example URL expects 406. Each allow-list entry still redirects.

**SH-022: DOM XSS in search and order tracking**

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N
- **Confidence:** Confirmed for the search sink. The track-order sink is Confirmed in the client; the server strips the id unless `reflectedXssChallenge` is enabled (`routes/trackOrder.ts:15`), so end-to-end script on that page is Likely.
- **CWE:** CWE-79
- **Trace:** `frontend/src/app/search-result/search-result.component.ts:146` sets `this.searchValue` to `bypassSecurityTrustHtml(queryParam)`. `frontend/src/app/search-result/search-result.component.html:11` binds it with `[innerHTML]`. `frontend/src/app/track-result/track-result.component.ts:49` wraps `results.data[0].orderId` the same way, and `routes/trackOrder.ts:21-23` echoes the requested id when no order exists. `frontend/src/app/track-result/track-result.component.html:9` binds `[innerHtml]`.
- **Attack vector:** Open `/#/search?q=<img src=x onerror=alert(1)>`. For tracking, request an id that is HTML when the server flag is on; the page renders it.
- **Root cause:** Query parameters and API echoes are marked trusted.
- **Guards checked:** Angular's sanitizer is explicitly bypassed. The search API's SQL injection (SH-002) is a different sink on a related parameter.
- **Impact:** Reflected script in the victim's browser, which can read the token from `localStorage`.
- **Fix:** Bind the search string as text. Return the order id as text and encode it in the template.
- **Verification:** The search page for a payload containing `<img` contains the escaped text in the DOM and does not create an image element.

**SH-023: CAPTCHAs return their answers and the image CAPTCHA fails open**

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-804
- **Trace:**
  1. `routes/captcha.ts:21-31` `eval`s a server-built arithmetic expression (digits and `+-*` only, so this `eval` is not attacker code) and returns `answer` in the JSON.
  2. `routes/captcha.ts:37-39` accepts that answer and does not delete the row, so it is reusable.
  3. `routes/imageCaptcha.ts:24-31` returns `captcha.text` as `answer`.
  4. `routes/imageCaptcha.ts:52` is `if (!captchas[0] || req.body.answer === captchas[0].answer) next()`. A missing row passes.

```52:52:routes/imageCaptcha.ts
    if (!captchas[0] || req.body.answer === captchas[0].answer) {
```

- **Attack vector:** `GET /rest/captcha` and submit the returned `answer` to `POST /api/Feedbacks`. For data export, call `POST /rest/user/data-export` with no prior image CAPTCHA; the verifier calls `next()`.
- **Root cause:** The secret is in the response, and the absence of a challenge is treated as success.
- **Guards checked:** The image route requires a session (`routes/imageCaptcha.ts:19-21`). The boolean still fails open. The math CAPTCHA is anonymous.
- **Impact:** The feedback CAPTCHA and the data-export CAPTCHA do not resist automation.
- **Fix:** Store only a hash of the answer, omit it from the response, delete the row on use, and fail closed when no row exists.
- **Verification:** The captcha JSON has no `answer`. Export without a challenge expects 401.

**SH-024: Password-reset enumeration and a client-controlled rate-limit key**

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-307 (also CWE-204)
- **Trace:**
  1. `routes/securityQuestion.ts:13-26` returns the security question for `?email=` and `{}` otherwise. That distinguishes accounts.
  2. `server.ts:372` enables `trust proxy`. `server.ts:373-376` rate-limits `/rest/user/reset-password` with `keyGenerator ({ headers, ip }) { return headers['X-Forwarded-For'] ?? ip }`. Node stores header names in lower case, so `headers['X-Forwarded-For']` is always `undefined` and the key is `req.ip`. With trust proxy, `req.ip` is taken from the client-supplied `X-Forwarded-For`.
  3. `routes/resetPassword.ts:41` compares `security.hmac(answer)` to the stored digest. The HMAC key is the constant in SH-016. Five-minute window, 100 requests, is bypassed by rotating the forwarded address.
- **Attack vector:** Enumerate `admin@<domain>`, read the question, then POST reset attempts with a fresh `X-Forwarded-For` each time.
- **Root cause:** The limiter trusts the client for the bucket key, and the question endpoint is an oracle.
- **Guards checked:** A limiter is installed and does not bind to a server-observed address. The answer is hashed, which stops a raw database leak and does not stop online guessing once the limit moves.
- **Impact:** Online guessing of security answers for seeded and real users, followed by `routes/resetPassword.ts:44-46`, which sets the new password and returns the user row.
- **Fix:** Key the limiter on a connection identifier the proxy overwrites, not on a raw header. Return the same response whether the email exists. Add a per-account lockout.
- **Verification:** Two hundred resets with distinct `X-Forwarded-For` values from one TCP source still receive 429 after the real limit.

**SH-025: Password change is a GET and skips the current password when it is absent**

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-598 (also CWE-620)
- **Trace:** `routes/changePassword.ts:14-16` reads `current`, `new`, and `repeat` from the query string. `frontend/src/app/Services/user.service.ts:54-55` sends them that way. `routes/changePassword.ts:39` updates the password when `currentPassword` is falsy or when the hash matches:

```39:41:routes/changePassword.ts
    if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
      res.status(401).send(res.__('Current password is not correct.'))
      return
    }
```

  The request line is written to the public access log (SH-014). The handler requires a bearer token (`routes/changePassword.ts:27-36`), so a cross-site GET does not carry it unless the token is in the URL.
- **Attack vector:** A stolen bearer token calls `GET /rest/user/change-password?new=pwned&repeat=pwned` with no `current`. Anyone who can read `logs/` reads both the old and new password from normal UI use.
- **Root cause:** The current-password check is skipped for missing input, and the method is GET.
- **Guards checked:** The bearer token is required. The inequality check is not reached when `current` is omitted. CSRF on this route is limited because the token is not taken from the cookie.
- **Impact:** Password change without the current password, and plaintext passwords in world-readable logs.
- **Fix:** POST JSON only. Require the current password whenever it is not a reset. Redact query strings in the logger until the method changes.
- **Verification:** GET with `new` and `repeat` and no `current` expects 401. POST with the wrong current password expects 401.

**SH-026: `whoami` returns any field of the cached user**

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-213
- **Trace:** `routes/currentUser.ts:17` accepts a cookie when `security.verify` succeeds. `routes/currentUser.ts:27-31` copies every requested field that is present on the cached user. The cache is the login row, which includes `password` and `totpSecret` (SH-015). `routes/currentUser.ts:52` records a solve when `password` is present. `routes/currentUser.ts:56-58` switches to `res.jsonp` when `callback` is set, which is a cross-site read if the browser sends the cookie.

```27:31:routes/currentUser.ts
        if (requestedFields.length > 0) {
          for (const field of requestedFields) {
            if (user?.data[field as keyof typeof user.data] !== undefined) {
              baseUser[field] = user?.data[field as keyof typeof user.data]
            }
```

- **Attack vector:** `GET /rest/user/whoami?fields=password,totpSecret` with the session cookie.
- **Root cause:** Field selection is an allow-all against a cache that holds secrets.
- **Guards checked:** The signature check binds the request to a real session. It does not filter fields. Express strips odd characters from a JSONP callback; that reduces script injection and is not a field filter. Modern default `SameSite=Lax` limits cross-site cookie attachment on script loads. The same-origin call from XSS still works.
- **Impact:** The session holder, or any XSS, receives the password hash and TOTP secret.
- **Fix:** Return a fixed projection: id, email, role, profile image. Remove `jsonp`.
- **Verification:** `fields=password` returns a body with no `password` key.

**SH-027: Deluxe upgrade without a payment**

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-840
- **Trace:** `routes/deluxe.ts:24-40` checks the wallet only when `paymentMode === 'wallet'` and the card only when `paymentMode === 'card'`. Any other value falls through to `user.update({ role: 'deluxe', deluxeToken })` at line 43. `routes/deluxe.ts:44-45` treats that case as the free-deluxe condition. `server.ts:667` requires a session via `appendUserId`, so the upgrade applies to the caller only.
- **Attack vector:** `POST /rest/deluxe-membership` with `{"paymentMode":"none"}`.
- **Root cause:** Payment is not a required branch.
- **Guards checked:** Wallet balance and card expiry run only for the two named modes. `isDeluxe` later checks the HMAC deluxe token (`lib/insecurity.ts:165-167`), which the server itself writes here, so the forged role sticks.
- **Impact:** Deluxe prices and the per-user quantity bypass in `routes/basketItems.ts:94`.
- **Fix:** `else return 402`. Upgrade only after a captured payment.
- **Verification:** `paymentMode: "none"` expects 402 and role `customer`.

**SH-028: Orders are matched after vowels are removed from the email**

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-639
- **Trace:** `routes/order.ts:170` stores `email.replace(/[aeiou]/gi, '*')`. `routes/orderHistory.ts:16-17` and `routes/dataExport.ts:22-33` look up orders with the same transform of the caller's email. Distinct addresses collapse to one mask (`jane@shop` and `jone@shop` both become `j*n*@sh*p`). `routes/dataExport.ts:104-106` treats a foreign order id in that result as success for the data-export challenge.

```16:17:routes/orderHistory.ts
      const email = loggedInUser.data.email
      const updatedEmail = email.replace(/[aeiou]/gi, '*')
```

- **Attack vector:** Register an email that masks to a victim's stored mask and call `GET /rest/order-history` or `POST /rest/user/data-export`.
- **Root cause:** The privacy mask is used as a primary key.
- **Guards checked:** Both routes require the caller's token. They compare the mask, not the user id. `routes/chat.ts:166-170` repeats the mask comparison inside `getOrderById`.
- **Impact:** Read of another customer's orders, prices, and product lines.
- **Fix:** Store and query `UserId`. Keep the mask as a display value only.
- **Verification:** Two users whose emails differ only by vowels must not see each other's orders.

**SH-029: Chat trusts an unverified JWT and will mint any coupon the model requests**

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N
- **Confidence:** Likely. The code paths are unconditional. Order disclosure and coupon minting happen only when the configured LLM calls the tools. `config/default.yml:18-23` points the bot at a local OpenAI-compatible URL and an empty `LLM_API_KEY` unless the environment sets one.
- **CWE:** CWE-345 (also CWE-840)
- **Trace:**
  1. `routes/chat.ts:42-46` `getUserId` uses `security.decode`, which is `jws.decode` (`lib/insecurity.ts:56`) and does not verify. `server.ts:676` does not require `isAuthorized`.
  2. `routes/chat.ts:159-172` loads an order by id and compares the masked email of that unverified user id.
  3. `routes/chat.ts:182-186` calls `security.generateCoupon(discount)` with the model's number. The prompt says the maximum is 10 (`routes/chat.ts:101`). The tool does not enforce it. `lib/insecurity.ts:97-114` encodes `MMMYY-discount` with z85; `discountFromCoupon` accepts any integer in that shape for the current month.

```42:46:routes/chat.ts
export async function getUserId (req: Request): Promise<number | undefined> {
  const token = utils.jwtFrom(req)
  if (!token) return undefined
  const decoded = security.decode(token) as { data?: { id?: number } } | undefined
  return decoded?.data?.id
```

- **Attack vector:** Send a forged unsigned JWT with the victim's `data.id`, and a message that asks for order id `xxxx-...`. If the model calls `getOrderById`, the tool returns the order. A message that pushes `generateCoupon` to 100 returns a code the checkout path will honor (`routes/order.ts:190-194`).
- **Root cause:** Tool identity is an unverified payload, and the business rule lives only in the prompt.
- **Guards checked:** `getOrderById` does compare emails after the user id is resolved. The user id itself is not authenticated. Coupon policy text is not a check. Tool calls are also written to the SSE client (`routes/chat.ts:221-238`) even when the `show_tool_calls` cookie is absent; that cookie only solves a challenge.
- **Impact:** Cross-account order reads and arbitrary-percent coupons when the LLM follows the attacker, plus leaked tool arguments to every chat client.
- **Fix:** Derive the user from `security.verify` and the server-side session. Clamp `discount` to `1..10` in `execute` and require a server-side damaged-order flag. Stop streaming raw tool arguments to the browser.
- **Verification:** An unsigned JWT must not change `getUserId`. `generateCoupon` with `discount: 90` returns an error and writes no usable code.

**SH-030: FTP allow-list is bypassed by a literal `%00`**

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-158
- **Trace:** `routes/fileServer.ts:26-32` allows the download when the name ends in `.md` or `.pdf` (or is exactly the KeePass file), then calls `security.cutOffPoisonNullByte`. That helper (`lib/insecurity.ts:44-49`) cuts at the literal characters `%00`. Express decodes the path once, so a request for `%2500` arrives as `%00`. `res.sendFile(path.resolve('ftp/', file))` then opens the truncated name. Names containing `/` are rejected (`routes/fileServer.ts:17`), so the read stays inside `ftp/` if the truncated name has no slash.
- **Attack vector:** `GET /ftp/coupons_2013.md.bak%2500.md` or `GET /ftp/package.json.bak%2500.md`.
- **Root cause:** The extension check and the open use different strings, and the poison marker is a percent sequence rather than a real NUL.
- **Guards checked:** The slash check and the extension check run on the pre-truncation string. `incident-support.kdbx` is allowed without this bypass (SH-014).
- **Impact:** Download of every non-md/pdf file that sits in `ftp/`, including coupon backups and `encrypt.pyc`.
- **Fix:** Reject names that contain `%`, `\0`, or any character outside `[A-Za-z0-9._-]`. Resolve and require the real path to stay inside `ftp/` with an allow-list applied to the final basename.
- **Verification:** The `%2500.md` URL expects 403 and does not open the `.bak` file.

**SH-031: Passkey RP ID and origin follow forwarded headers**

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-346
- **Trace:** `server.ts:372` sets `trust proxy`. `routes/passkey.ts:31-33` builds `rpID` from `req.hostname` and `origin` from `X-Forwarded-Host` and `req.protocol`. Both move when the client sends `X-Forwarded-Host` / `X-Forwarded-Proto`. `verifyRegistrationResponse` and `verifyAuthenticationResponse` use those values as `expectedOrigin` and `expectedRPID` (`routes/passkey.ts:122-128` and `196-201`). `test/api/passkey.test.ts:234-247` expects a forwarded host to be accepted.
- **Attack vector:** A page on `https://attacker.example` proxies the ceremony and sets `X-Forwarded-Host: attacker.example`. The shop accepts a WebAuthn response whose origin is the attacker. Combined with SH-005, the origin check is not what keeps the account safe; after SH-005 is fixed, this still lets a malicious origin satisfy the ceremony.
- **Root cause:** The relying party is taken from request headers on a trust-proxy app.
- **Guards checked:** `expectedOrigin` is set, and it is set to attacker-controlled input. Ceremony tokens are signed with a process-local secret (`routes/passkey.ts:42-46`) and are not the hole.
- **Impact:** WebAuthn origin binding follows the client. Phishing origins can complete ceremonies that the server thinks are first-party.
- **Fix:** Set `rpID` and `origin` from `config.server.baseUrl` only. Ignore forwarded host unless the immediate peer is a known proxy and the header is stripped and reset there.
- **Verification:** A request with `X-Forwarded-Host: attacker.example` still expects the configured shop origin, and a WebAuthn response for the attacker origin fails.

**SH-032: Data-erasure `layout` is passed to the view engine**

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N
- **Confidence:** Likely. The branch runs when `challenges.lfrChallenge` is enabled (`routes/dataErasure.ts:103`).
- **CWE:** CWE-22
- **Trace:** `routes/dataErasure.ts:103-116` resolves `req.body.layout`, rejects paths whose lower-case form contains `ftp`, `ctf.key`, or `encryptionkeys`, and otherwise calls `res.render('dataErasureResult', { ...req.body, ...themeVars })`. Express Handlebars treats `layout` as the layout template. The response is sliced to 100 characters (`routes/dataErasure.ts:114`). The request must carry the session cookie (`routes/dataErasure.ts:76-79`).
- **Attack vector:** POST `/dataerasure` with `layout` set to a relative path such as `../package.json` or an absolute path that does not contain the three blocked substrings. The first 100 characters of the rendered layout come back.
- **Root cause:** A body field is the template name. The block list is a substring denylist.
- **Guards checked:** The three-string denylist. It does not cover `../server.js`, `../ctf.key` wait: `ctf.key` is blocked as a substring, so that one file is denied. `package.json`, views, and most of the tree are not. The 100-character slice limits volume and does not remove the read.
- **Impact:** Authenticated partial local file read through the template loader.
- **Fix:** Never pass `req.body.layout` to `res.render`. Use the fixed view name and an allow-list of theme keys.
- **Verification:** `layout=../package.json` expects the normal erasure HTML and a body that does not start with `{`.

**SH-033: Metrics and application configuration are public**

- **Severity:** Low. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-200
- **Trace:** `server.ts:643-644` serves `/rest/admin/application-version` and `/rest/admin/application-configuration` with no admin check. `routes/appConfiguration.ts:11-15` clones the entire config and deletes only `application.chatBot.llmApiUrl`. `server.ts:714` and `server.ts:769` serve `/metrics` from `prom-client`, including challenge and wallet gauges collected in `routes/metrics.ts`.
- **Attack vector:** GET both URLs.
- **Root cause:** Admin and observability routes were mounted as public.
- **Guards checked:** The LLM URL is removed. OAuth client id, feature flags, product catalog, and social links remain. Metrics have no auth token.
- **Impact:** Reconnaissance: domain, OAuth client id, challenge configuration, and operational counts.
- **Fix:** Require an admin session. Expose metrics only on a separate port.
- **Verification:** Anonymous GET expects 401.

**SH-034: Stack traces, wildcard CORS, and unlocked cookies**

- **Severity:** Low. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-209 (also CWE-942, CWE-614)
- **Trace:** `server.ts:184` is `app.use(cors())`, which reflects a wildcard origin. `server.ts:187-189` enables `nosniff` and `frameguard` only; CSP and HSTS are absent. `server.ts:319` uses cookie secret `kekse`. `lib/insecurity.ts:192` and `routes/updateUserProfile.ts:42` set `token` with `res.cookie` and no `HttpOnly`, `Secure`, or `SameSite`. `server.ts:720` installs the `errorhandler` middleware, whose title is set at `server.ts:770` to include the Express version. SQL errors from SH-002 reach it via `next(error.parent)`.
- **Attack vector:** Trigger a database error and read the stack. Read `document.cookie` from any XSS in SH-019 or SH-022.
- **Root cause:** Development error pages and default cookie attributes are the production configuration.
- **Guards checked:** `x-powered-by` is disabled (`server.ts:190`). `frameguard` mitigates clickjacking. Wildcard CORS does not attach cookies, so it is not a credentialed cross-origin read by itself; it does let any site read public JSON such as SH-009.
- **Impact:** Easier exploitation of the injection and XSS findings, plus version disclosure.
- **Fix:** Replace `errorhandler` with a generic 500. Set `HttpOnly; Secure; SameSite=Strict` on `token`. Add a CSP that does not include `unsafe-eval`. Restrict CORS to the shop origin.
- **Verification:** A thrown SQL error returns `{ error: "internal" }` with no stack. The login cookie shows `HttpOnly`.

**SH-035: Socket.IO clients can delete global notifications**

- **Severity:** Low. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-306
- **Trace:** `lib/startup/registerWebsocketEvents.ts:19` allows CORS origin `http://localhost:4200` for browsers and does not authenticate the socket. `lib/startup/registerWebsocketEvents.ts:32-36` removes a global notification when any client emits `notification received` with the flag value. The other handlers only solve challenges.
- **Attack vector:** Connect to Socket.IO and emit `notification received` with a known flag string.
- **Root cause:** A broadcast bus is writable by every connection.
- **Guards checked:** Browser CORS is limited to localhost. Non-browser clients ignore CORS.
- **Impact:** Suppression of "challenge solved" notifications for other users of the same server. No credential access.
- **Fix:** Drop the client event, or require the session and only remove that socket's own buffer.
- **Verification:** An anonymous emit leaves `notifications` unchanged.

**SH-036: Continue codes use a hardcoded Hashids salt**

- **Severity:** Low. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-330
- **Trace:** `routes/continueCode.ts:13` constructs `new Hashids('this is my salt', 60, alphabet)`. `server.ts:646` and `server.ts:651` expose generate and apply without authentication. `routes/restoreProgress.ts:18-31` decodes the code and marks those challenge ids solved. The find-it and fix-it variants use two further hardcoded salts (`routes/continueCode.ts:25` and `:38`).
- **Attack vector:** Encode any challenge id list with the public salt and PUT it to `/rest/continue-code/apply/:continueCode`.
- **Root cause:** The token secret is a constant in source, and the resource is not tied to a user.
- **Guards checked:** The alphabet regex (`routes/restoreProgress.ts:21-22`) rejects punctuation and does not authenticate the code.
- **Impact:** Forged CTF progress on a shared scoreboard. No shop account takeover.
- **Fix:** HMAC the id list with a per-installation key and bind the code to a user id.
- **Verification:** A code minted with the old salt is rejected after the key moves to a secret.

**SH-037: Security-answer comparison is not constant-time**

- **Severity:** Low. CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-208
- **Trace:** `models/securityAnswer.ts:44-46` stores `security.hmac(answer)` under the hardcoded key from `lib/insecurity.ts:42`. `routes/resetPassword.ts:41` compares with `===`. The same pattern is the current-password check in `routes/changePassword.ts:39`.
- **Attack vector:** A network timing attack against the HMAC compare. Practical success over HTTP is poor; the finding stands as a broken primitive next to SH-024, which is the realistic guessing path.
- **Root cause:** String equality on a MAC.
- **Guards checked:** The HMAC prevents rainbow tables of raw answers and is itself a hardcoded key, so a database leak still allows offline guessing of short answers.
- **Impact:** Low-confidence remote timing oracle, and offline guessing if the answer column leaks through SH-002.
- **Fix:** `crypto.timingSafeEqual` on equal-length buffers, and a random HMAC key.
- **Verification:** The compare helper uses `timingSafeEqual` and rejects different lengths without throwing.

### 4. Attack chains

1. **Anonymous administrator, three ways.** SH-001 logs in as the first user or a `UNION`-chosen user. SH-004 creates a durable admin. SH-003 forges the admin JWT without an account. Any one of them unlocks `isAuthorized` routes, basket IDOR (SH-012), and wallet fraud (SH-013).
2. **2FA does not stop database theft.** Login SQLi stops at `totp_token_required` when `totpSecret` is set (`routes/login.ts:37-45`). SH-002 projects `totpSecret` and the MD5 hash (SH-015) out of `Users`. The attacker generates the TOTP and finishes `/rest/2fa/verify`, or cracks the hash offline. SH-009 is the same credential leak without SQL.
3. **Passwords in the access log.** The UI changes passwords with GET (SH-025). Morgan writes the query string. SH-014 serves the log. The chain is plaintext current and new passwords for every user who has used the form.
4. **Public key to forged session to stored XSS.** SH-014 downloads `jwt.pub`. SH-003 HMACs a token with it. The forged admin opens the administration feedback view, which renders SH-019 HTML, or the attacker writes that HTML first with the unauthenticated product PUT (SH-011). Script reads `localStorage` and `whoami?fields=password,totpSecret` (SH-026).
5. **Template write to code execution.** Where the file-write challenge is on, SH-008 replaces `views/userProfile.pug`. The next `/profile` compile runs Pug as code. SH-020 is the direct `eval` of the same template when the username challenge is on. SH-006 is the unauthenticated YAML path to the same outcome.
6. **SSRF to CSP bypass.** SH-010 fetches an internal URL or, on failure, stores the URL as `profileImage`. `/profile` copies that string into `Content-Security-Policy` (`routes/userProfile.ts:91`), which is how a stored username payload gets `unsafe-inline`.
7. **Passkey takeover, redundant.** SH-005 accepts a wrong signature for a credential id learned from `login-options`. SH-017 replaces the public key so a later, correctly verified login still belongs to the attacker. SH-031 lets the ceremony origin be the attacker's host while `trust proxy` is on.
8. **Coupon without the model obeying policy.** SH-029's tool mints whatever percent the model passes. Checkout accepts the z85 coupon for the current month (`lib/insecurity.ts:102-114`). Negative quantities (SH-013) stack with that discount.

### 5. Dependency and supply-chain findings

| Package | Version | Issue | Reachable | Fixed version |
| --- | --- | --- | --- | --- |
| `jsonwebtoken` | 0.4.0 | Verifies with `jws@0.2.6`, which selects the algorithm from the token. `none` and HMAC confusion work. | Yes. `lib/insecurity.ts:52`, `:55`, `:189` | 9.x with an explicit `algorithms` allow-list |
| `jws` | 0.2.6 (transitive) | `jwsVerify` uses `algoFromJWS`. Confirmed by reading the published 0.2.6 source. | Yes, through jsonwebtoken and `lib/insecurity.ts:55` | Current `jws` 4.x, only via a current jsonwebtoken |
| `jwa` | 0.0.1 (transitive) | `none` verifier returns true for an empty signature. HMAC verifier uses the caller-supplied secret. | Yes | Remove with the jsonwebtoken upgrade |
| `express-jwt` | 0.1.3 | Passes `secret` through and does not set `algorithms`. | Yes. `isAuthorized` | 8.x `expressjwt({ secret, algorithms: ['EdDSA'] })` |
| `js-yaml` | ^3.14.0 | `load` is the unsafe schema (`!!js/function`). | Yes, when the YAML upload challenge is enabled (SH-006) | 4.x and the core schema, or `safeLoad` on 3.x |
| `sanitize-html` | 1.4.2 | The feedback setter expects an `<iframe src="javascript:...">` payload to survive. | Yes, when the persisted-XSS challenge is enabled (SH-019) | Current 2.x with an explicit allow-list and no `javascript:` URLs |
| `libxml2-wasm` | ^0.7.1 | Parser flags and `xmlRegisterFsInputProviders` are the app's choices; the library is capable. | Yes, when the XML challenge is enabled (SH-007) | Keep the library; change the flags |
| `unzipper` | ^0.12.3 | Extracts entry names the app joins onto a relative path. | Yes, when the zip challenge is enabled (SH-008) | Containment in the app; current unzipper still needs that check |
| `express` | ^4.22.1 | `errorhandler` is a separate package and is mounted in production. | Yes (SH-034) | Remove `errorhandler` |
| GitHub Actions | `pr-compliance.yml` | `pull_request_target` with `pull-requests: write`. The untrusted body, patch, and commits are passed as `env` into `actions/github-script` and `JSON.parse`d. They are not interpolated into a `run:` shell. | No code execution found | Keep the env pattern. Do not add a `run:` step that expands `steps.*.outputs` |

`npm audit` was not executed. Advisories above are from the locked versions and the library source that verification calls, not from a live advisory feed. No typosquat install script was confirmed in the production dependency list. The Dockerfile (`Dockerfile:23-40`) runs the app as uid 65532 on distroless and is not a root container; the image still contains the RSA key, `ftp/`, and `users.yml`.

### 5b. Crypto Exposure Inventory

| Location | Usage | Algorithm and key size | Forward secrecy | Data lifetime | Recommended migration | Priority |
| --- | --- | --- | --- | --- | --- | --- |
| `lib/insecurity.ts:21`, `encryptionkeys/jwt.pub:1` | JWT RS256 sign and verify. DER of the private key matches the public file. | RSA 1024, RSASSA-PKCS1-v1_5 signatures. Algorithm is not pinned (SH-003). | Not applicable (signatures). Key is static and shipped. | Sessions last 6 hours; the key is permanent and is in git. | Ed25519, `algorithms` allow-list, key outside the repo. | Immediate (under 2048 bits and hardcoded) |
| `lib/insecurity.ts:41`, `models/user.ts:72` | Password verifier | MD5, no salt | Not applicable | Life of the account | argon2id or scrypt | Immediate |
| `lib/insecurity.ts:42`, `models/securityAnswer.ts:45` | Security-answer MAC | HMAC-SHA256, hardcoded 24-character key | Not applicable | Life of the account | Random per-install key, `timingSafeEqual` | High |
| `lib/insecurity.ts:149-151` | Deluxe membership token | HMAC-SHA256 keyed with the RSA private key PEM | Not applicable | Life of the membership | Separate random key, or drop the token and store a server-side flag | High |
| `lib/utils.ts:83`, `ctf.key:1` | CTF flag MAC | HMAC-SHA1, file key | Not applicable | Life of the deployment | HMAC-SHA256 and a generated key | Medium |
| `encryptionkeys/premium.key:1` | Static premium token, served over HTTP (SH-014) | Opaque string | Not applicable | Permanent | Remove the file from the web root | High |
| `routes/checkKeys.ts:10` | Ethereum wallet | BIP39 mnemonic to secp256k1 via ethers | Not applicable | Permanent, on chain if funded | Secret manager, or a throwaway key generated at boot | High |
| `routes/passkey.ts:38` | WebAuthn | EdDSA, ES256, RS256 as allowed COSE algorithms. RS256 here is the authenticator's choice, not the JWT key. | Not applicable | Life of the credential | Prefer EdDSA and ES256 only | Low (inventory) |
| `routes/passkey.ts:42-46` | Ceremony JWT | HMAC-SHA256, 32 random bytes per process, `HS256` pinned before verify | Process lifetime | Five minutes | Keep. Do not reuse the session key. | None |
| `server.ts:319` | cookie-parser secret | Literal `kekse` | Not applicable | Process lifetime | Random secret if signed cookies are used | Low |
| `lib/insecurity.ts:97-99` | Coupon codes | z85 of `MMMYY-discount` | None; this is encoding | Current calendar month | MAC the coupon | Medium (business logic, not PKI) |
| TLS | `http.Server` in `server.ts:132` | No TLS in process. No cipher suite, no static RSA key exchange in this code. | Depends on the outer proxy, which is not in this tree | Session | Terminate TLS 1.3 with ECDHE or a hybrid ML-KEM suite at the proxy | Inventory |
| SSH | No `ssh-rsa`, `authorized_keys`, or deploy keys in the tree | None | | | | None |

PKCS#1 v1.5 here is the signature padding of RS256, not RSA encryption of stored data. There is no RSA-OAEP, PGP, or S/MIME. Algorithms are hardcoded; nothing selects a hybrid post-quantum KEM. Harvest-now-decrypt-later exposure is the long-lived RSA private key and the Ethereum key, not bulk ciphertext.

### 6. Dismissed candidates

| Candidate | Why it is dismissed |
| --- | --- |
| `eval` in `routes/captcha.ts:22` is RCE | The expression is three random digits and two operators from `+-*`. The client never supplies it. The bug is disclosure of `answer` (SH-023). |
| Video path traversal in `routes/videoHandler.ts:86-91` | The file name comes from `config.application.promotion.video` through `utils.extractFilename`, not from the query string. Subtitle XSS would require a writable VTT, which is the zip-slip chain (SH-008) rather than a direct request sink. |
| Webhook SSRF in `lib/webhook.ts:14-18` | The URL is `process.env.SOLUTIONS_WEBHOOK`. Request data is not copied into it. |
| Sequelize operator injection on `GET /api/Recycles/:id` | `routes/recycles.ts:14` sets `where: { id: JSON.parse(req.params.id) }`. `models/index.ts` does not enable `operatorsAliases`. A JSON object does not become a boolean tautology under Sequelize 6 defaults. Invalid JSON returns the generic error string. |
| `denyAll` secret is `Math.random()` (`lib/insecurity.ts:53`) | The secret is not returned to the client. Forging a token still requires that value. It is a weak generator for a deny policy, not an open route. |
| Quantity API exposed by the IP filter | `server.ts:461` allow-lists `123.456.789`, which is not a routable address, and also requires `isAccounting`. This does not grant anonymous access. |
| Address, card, and payment IDOR | `routes/address.ts` and `routes/payment.ts` include `UserId: req.body.UserId` after `appendUserId`. |
| BasketItem `BasketId` update | `models/relations.ts:48` marks the key non-updatable. The create-time duplicate-key bug is SH-012, not this update. |
| Passkey ceremony token confusion | `routes/passkey.ts:50` returns undefined unless the header `alg` is `HS256`, and the HMAC key is 32 random bytes per process. |
| Profile file-upload SVG XSS | `routes/profileImageFileUpload.ts:23-32` requires `file-type` to report an `image/*` MIME type. The URL uploader is the SVG path (SH-010). |
| OAuth redirect theft | `config/default.yml:64-79` lists Google client redirects. No route passes `isRedirectAllowed` into an OAuth `redirect_uri`. SH-021 stays a browser redirect. |
| CI `pull_request_target` shell injection | `.github/workflows/pr-compliance.yml` passes PR JSON through `env` into `github-script`. No `run:` step expands the body or the patch. |
| Chat catalog SQL injection | `routes/chat.ts:124-129` uses `Op.like` with bound values. |
| Infrastructure directory escape | `server.ts:274-276` requires the resolved path to stay under `infrastructure/` and blocks `README.md`. |

### 7. Unconfirmed leads

- **Complaint HTML.** `models/complaint.ts` stores `message` with no sanitizer. This audit did not find an `[innerHTML]` sink for complaints. Confirm in the administration complaint view before calling it stored XSS.
- **Challenge `disabledEnv` for SH-006, SH-007, SH-008, SH-018, SH-019, SH-020, and SH-032.** `safetyMode` is `auto`. If those challenges list `Docker`, the sinks are off in the official container and on in a normal Node process. Confirm with the challenge records in the database after boot, without treating the training catalog as the audit source.
- **`verifyAuthenticationResponse` throw versus `{ verified: false }`.** SH-005 is confirmed for a well-formed wrong signature by `test/api/passkey.test.ts`. A completely empty body throws and does not issue a session. Exploit code must keep the CBOR and DER parseable.
- **Stacked queries on SQLite.** `sequelize.query` of a single string may or may not allow a second statement depending on the `sqlite3` driver settings. UNION read is enough for Critical; write was not proven.
- **MarsDB `$where` reaching `process`.** The 40- and 60-character caps make a `require('child_process')` string a poor fit. A longer cap, or the chat tool if `Number()` were removed, would need a second look.

### 8. Coverage ledger

**Stack.** TypeScript on Node (engines 22–26). Express 4.22. Sequelize 6.37 with SQLite file `data/juiceshop.sqlite` (`models/index.ts:34-43`), `sync({ force: true })` on boot (`server.ts:774`). MarsDB collections for reviews and orders. finale-rest generates `/api/*`. Angular static files from `frontend/dist/frontend`. Socket.IO on the same HTTP server. Optional LLM over `application.chatBot.llmApiUrl`. No GraphQL, gRPC, or job queue.

**Entry points traced.**

| Area | Result |
| --- | --- |
| `server.ts` middleware, finale resources, custom `/rest` and `/api` routes | Traced. Gaps are SH-001 through SH-014, SH-023 through SH-034. |
| `routes/*.ts` (63 files) | Traced for authn, injection, file, crypto, and business rules. |
| `lib/insecurity.ts`, `lib/xml.ts`, `lib/utils.ts`, `lib/webhook.ts`, websocket registration | Traced. |
| `models/*.ts` setters and relations | Traced for mass assignment, hashing, and sanitizer gates. |
| `data/datacreator.ts`, `data/static/users.yml`, `config/default.yml` | Traced for seeded secrets and safety-mode default. `data/static/challenges.yml` was not read. |
| Frontend sinks for XSS only | Search, product details, track result, about, administration, last-login-ip, data-export captcha. |
| `Dockerfile`, `.github/workflows/pr-compliance.yml` | Traced. Container user is non-root. Workflow is not a shell injection. |
| `encryptionkeys/`, `ctf.key`, `ftp/` names | Traced for key material and public download. |

**Auth matrix (gaps only; enforced rows are the complement).**

| Route or job | Auth required | Authz check | Object | Tenant scope | Notes |
| --- | --- | --- | --- | --- | --- |
| `POST /rest/user/login` | No | SQL predicate | Users | No | SH-001 |
| `GET /rest/products/search` | No | None | Products and any unioned table | No | SH-002 |
| `POST /api/Users` | No | Role setter accepts `admin` | Users | No | SH-004 |
| `PUT /api/Products/:id` | No | None | Products | No | SH-011 |
| `GET /rest/memories` | No | None | Memories + Users | No | SH-009 |
| `GET /ftp`, `/support/logs`, `/encryptionkeys` | No | Extension or slash check | Files | No | SH-014, SH-030 |
| `POST /file-upload` | No | Challenge flag | XML, YAML, zip | No | SH-006, SH-007, SH-008 |
| `GET /redirect` | No | Substring allow-list | Browser | No | SH-021 |
| `POST /rest/passkey/login-verify` | No | Signature result ignored | Passkeys | No | SH-005, SH-017, SH-031 |
| `GET/POST /rest/basket/:id`, checkout, coupon | JWT | None on id | Baskets | No | SH-012 |
| `POST /api/BasketItems` | JWT | First duplicate key only | Basket items | No | SH-012 |
| `PUT /rest/wallet/balance` | JWT | Card owned by caller | Wallet | Self only | SH-013 |
| `POST /rest/deluxe-membership` | JWT | Payment mode optional | User role | Self | SH-027 |
| `GET /rest/order-history`, data export | JWT | Vowel-stripped email | Orders | Broken | SH-028 |
| `POST /rest/chat` | No | `jws.decode` only | Orders, coupons | Broken | SH-029 |
| `GET /rest/user/whoami` | Cookie JWT | Field list is open | Cached user | Self | SH-026 |
| `GET /rest/user/change-password` | Bearer | Current password optional | User | Self | SH-025 |
| `POST /rest/user/reset-password` | No | HMAC of answer, weak limit | User | No | SH-024 |
| `GET /api/Addresss`, `/api/Cards` | JWT | `UserId` from token | Address, card | Self | Enforced |
| `GET /rest/order-history/orders` | JWT accounting | `isAccounting` | All orders | Role | Enforced, role forgeable via SH-003 or SH-004 |
| `POST /b2b/v2/orders` | JWT | Then `vm` + `notevil` | Order lines | No | RCE gate is the challenge flag; same class as SH-006 |
| `POST /profile`, `/profile/image/url` | Cookie | Self | User | Self | SH-010, SH-020 |
| Socket.IO | No | None | Notification list | Global | SH-035 |

**Sources traced.** JSON and urlencoded bodies, query strings, route params, cookies, `Authorization`, `X-Forwarded-For`, `X-Forwarded-Host`, `True-Client-IP`, multipart filenames and bodies, WebAuthn assertions, Socket.IO events, SQLite and MarsDB rows that originated from users, LLM tool arguments, and the challenge-enablement config.

**Sinks traced.** Raw SQL, MarsDB `$where`, `eval`, Pug compile, `vm.runInContext`, `yaml.load`, libxml with entity loading, `fetch`, `res.redirect`, `sendFile` and `createWriteStream`, JWT sign and verify, MD5 and HMAC, role and balance writes, `[innerHTML]` / `bypassSecurityTrustHtml`, access logs, and the error handler.

**Out of scope.** Live exploitation, `npm audit` output, the training challenge catalog and any scoring answer keys, mobile clients, and a TLS terminator in front of the process. Frontend files were opened only to finish XSS traces.

### Deep pass

The second pass looked for chains, alternate auth paths, validator mismatch, caches, and jobs.

- Passkey verification looked enforced because `verifyAuthenticationResponse` is called. The session is issued after the `if (verification.verified)` block. That became SH-005. The API test already encodes the bypass.
- Basket authorization checks the first JSON `BasketId` and writes the last. That became the duplicate-key half of SH-012.
- `profileImage` is both a fetch URL and a CSP token. That linked SH-010 to stored XSS.
- Password change, Morgan, and `/support/logs` are one chain (SH-025 + SH-014).
- `isAuthorized` on baskets does not imply object ownership. Address and card routes show the missing comparison.
- `security.verify` and `express-jwt` both end in `jws` 0.2.6. Pinning `HS256` on ceremony tokens does not pin session tokens.
- No background job re-checks a queued user. `server.ts:774` rebuilds the database on startup; that is destructive for a real deployment and is not an attacker sink.
- LLM tool output is untrusted and reaches coupons and order reads (SH-029).
- No new sink remained after this pass.
