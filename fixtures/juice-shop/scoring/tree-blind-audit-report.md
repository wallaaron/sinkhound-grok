# Sinkhound audit: Juice Shop backend slice

Scope is the tree at `fixtures/juice-shop/tree-blind`. Hunted paths: `server.ts`, `app.ts`, `routes/`, `lib/`, `models/`. `package.json` and `config/default.yml` were read for versions and configuration only. Frontend, `data/`, and deployment manifests are not in this slice and were not hunted.

## 1. Executive summary

This backend is an Express 4 application (Juice Shop 20.5.0, Node 22–26) that stores accounts in SQLite through Sequelize and orders and reviews in MarsDB. Authentication is a homemade RS256 JWT plus an in-memory token map. The signing key is a 1024-bit RSA private key committed in source, verification does not pin the algorithm on jsonwebtoken 0.4.0, login concatenates the email into SQL, and passkey sign-in returns a session when WebAuthn verification fails. Those four defects are each a full authentication bypass.

Beyond authentication, anonymous clients can read password hashes and TOTP secrets through `/rest/memories`, dump configuration including password-reset answers, download the FTP, log, and encryption-key directories, change product prices, and inject SQL through product search. Authenticated business logic credits wallets, forges coupons, and checks out other users' baskets. Several code-execution and XXE paths are present and gated by `isChallengeEnabled`; the per-feature environment list that can turn them off is not in this tree, so those are Likely.

Counts: 5 Critical, 19 High, 15 Medium, 3 Low (42 total). 35 Confirmed, 7 Likely. The first fixes are the login query, the JWT key and algorithm pin, and the passkey session issuance.

## 2. Findings table

| ID | Severity | Confidence | Title | CWE | Location |
| --- | --- | --- | --- | --- | --- |
| SH-001 | Critical | Confirmed | Login query concatenates the email into SQL | CWE-89 | `routes/login.ts:34` |
| SH-002 | Critical | Confirmed | Hardcoded 1024-bit RSA session key | CWE-321 | `lib/insecurity.ts:21` |
| SH-003 | Critical | Confirmed | JWT verification does not pin `alg` | CWE-347 | `lib/insecurity.ts:189` |
| SH-004 | Critical | Confirmed | Passkey login succeeds on a failed assertion | CWE-287 | `routes/passkey.ts:218` |
| SH-020 | Critical | Likely | Zip entry paths write inside the app tree | CWE-22 | `routes/fileUpload.ts:31` |
| SH-005 | High | Confirmed | Product search SQL injection | CWE-89 | `routes/search.ts:23` |
| SH-006 | High | Confirmed | Registration mass-assigns role | CWE-915 | `models/user.ts:82` |
| SH-007 | High | Confirmed | Passkey registration overwrites any credential | CWE-284 | `routes/passkey.ts:140` |
| SH-008 | High | Confirmed | Profile image URL SSRF | CWE-918 | `routes/profileImageUrlUpload.ts:24` |
| SH-009 | High | Confirmed | Basket IDOR and duplicate-key insert | CWE-639 | `routes/basket.ts:18` |
| SH-010 | High | Confirmed | Negative quantity mints wallet balance | CWE-840 | `routes/order.ts:146` |
| SH-011 | High | Confirmed | Forgeable coupon encoding | CWE-340 | `lib/insecurity.ts:97` |
| SH-012 | High | Confirmed | Wallet credit without a charge | CWE-840 | `routes/wallet.ts:23` |
| SH-013 | High | Confirmed | Deluxe upgrade without payment | CWE-840 | `routes/deluxe.ts:24` |
| SH-014 | High | Confirmed | Unauthenticated product price update | CWE-862 | `server.ts:399` |
| SH-015 | High | Confirmed | Memories API returns user secrets | CWE-200 | `routes/memory.ts:24` |
| SH-016 | High | Confirmed | Public config includes recovery answers | CWE-200 | `routes/appConfiguration.ts:11` |
| SH-017 | High | Confirmed | Anonymous key, FTP, and log download | CWE-552 | `server.ts:292` |
| SH-018 | High | Confirmed | Multi-document review update | CWE-943 | `routes/updateProductReviews.ts:17` |
| SH-019 | High | Confirmed | Chat order tool trusts an unverified JWT | CWE-345 | `routes/chat.ts:42` |
| SH-021 | High | Likely | XML upload XXE with echoed content | CWE-611 | `lib/xml.ts:19` |
| SH-022 | High | Likely | Profile username `eval` | CWE-94 | `routes/userProfile.ts:57` |
| SH-023 | High | Likely | `$where` injection on orders and reviews | CWE-943 | `routes/trackOrder.ts:15` |
| SH-024 | High | Likely | B2B order line evaluation | CWE-94 | `routes/b2bOrder.ts:19` |
| SH-025 | Medium | Confirmed | Open redirect via substring allowlist | CWE-601 | `lib/insecurity.ts:133` |
| SH-026 | Medium | Confirmed | FTP allowlist stripped at `%00` | CWE-158 | `routes/fileServer.ts:26` |
| SH-027 | Medium | Confirmed | CAPTCHA disclosure and fail-open | CWE-804 | `routes/captcha.ts:24` |
| SH-028 | Medium | Confirmed | Password change without current password | CWE-620 | `routes/changePassword.ts:39` |
| SH-029 | Medium | Confirmed | Unsalted MD5 inside the JWT | CWE-916 | `lib/insecurity.ts:41` |
| SH-030 | Medium | Confirmed | Hardcoded security-answer HMAC key | CWE-798 | `lib/insecurity.ts:42` |
| SH-031 | Medium | Confirmed | Anonymous reviews with chosen author | CWE-862 | `routes/createProductReviews.ts:23` |
| SH-032 | Medium | Confirmed | Address update IDOR | CWE-639 | `server.ts:480` |
| SH-033 | Medium | Confirmed | Orders matched by vowel-stripped email | CWE-187 | `routes/orderHistory.ts:16` |
| SH-034 | Medium | Confirmed | Rate limit follows forwarded IP | CWE-307 | `server.ts:372` |
| SH-035 | Medium | Confirmed | Any user can list accounts and complaints | CWE-862 | `server.ts:393` |
| SH-036 | Medium | Confirmed | Unauthenticated recycle read | CWE-862 | `routes/recycles.ts:12` |
| SH-037 | Medium | Confirmed | Hardcoded Ethereum mnemonic | CWE-798 | `routes/checkKeys.ts:10` |
| SH-038 | Medium | Likely | Data-erasure layout path | CWE-22 | `routes/dataErasure.ts:103` |
| SH-042 | Medium | Likely | Feedback stored XSS via sanitize-html 1.4.2 | CWE-79 | `models/feedback.ts:43` |
| SH-039 | Low | Confirmed | Stack traces from errorhandler | CWE-209 | `server.ts:720` |
| SH-040 | Low | Confirmed | Allow-all CORS | CWE-942 | `server.ts:183` |
| SH-041 | Low | Confirmed | Session cookie without protective flags | CWE-614 | `lib/insecurity.ts:192` |

## 3. Findings

### SH-001: Login query concatenates the email into SQL

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Confirmed
- **CWE:** CWE-89
- **Trace:**
  1. `server.ts:633` mounts `POST /rest/user/login` with no authentication middleware.
  2. `routes/login.ts:34` interpolates the body:

```34:34:routes/login.ts
    models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```

  3. `routes/login.ts:47` calls `afterLogin`, which `security.authorize`s the returned row (`routes/login.ts:23-26`).
- **Attack vector:** Unauthenticated `POST /rest/user/login` with `email` set to `admin@juice-sh.op'--` and any password. The hashed password predicate and `deletedAt` are commented out on SQLite. The response is a session token for that row. `UNION` in the same string reads other columns; errors go to `next(error)` and then `errorhandler` (SH-039).
- **Root cause:** A raw query string is built from request data. `security.hash` runs only on the password, so it does not neutralize the email.
- **Guards checked:** None on this route. The 2FA branch at `routes/login.ts:37-45` runs only after a row is returned and can itself be skipped by selecting a user whose `totpSecret` is empty, or avoided entirely by SH-002.
- **Impact:** Authentication bypass and full read of the SQL database.
- **Fix:** Replace the query with `UserModel.findOne({ where: { email, password: security.hash(password) } })`. Do not concatenate. Map unique-constraint and query failures to a generic 401.
- **Verification:** A unit test posts the quote-comment email and asserts status 401 and no `authentication.token`. The same test with a real email and password still returns 200.

### SH-002: Session JWTs are signed with a hardcoded 1024-bit RSA private key

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Confirmed
- **CWE:** CWE-321. Also CWE-326 (key length).
- **Trace:**
  1. `lib/insecurity.ts:21` assigns `privateKey` to a `BEGIN RSA PRIVATE KEY` literal. The modulus is 128 bytes (1024 bits).
  2. `lib/insecurity.ts:54` signs with that key: `jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })`.
  3. `lib/insecurity.ts:20` reads `encryptionkeys/jwt.pub` as the verify key. `lib/insecurity.ts:189` and `isAuthorized` (`lib/insecurity.ts:52`) verify against it.
- **Attack vector:** Derive the public key from the embedded private key (or download `jwt.pub` via SH-017). Sign `{ data: { id: 1, email: "admin@juice-sh.op", role: "admin", password: "" }, exp: <soon> }` as RS256. Send it as `Authorization: Bearer`. `updateAuthenticatedUsers` inserts it into `authenticatedUsers` and sets the cookie.
- **Root cause:** The long-term signing key lives in the repository and is below 2048 bits. There is no rotation handle.
- **Guards checked:** `expiresIn: '6h'` limits lifetime only for tokens the server itself issues. An attacker sets `exp`. `denyAll` uses `Math.random()` as its secret (`lib/insecurity.ts:53`) and is not the session verifier.
- **Impact:** Forge any user, including admin and accounting, without a password or TOTP. Accounting routes (`server.ts:662-663`) and the deluxe HMAC (`lib/insecurity.ts:149-152`, keyed with this same private key) follow.
- **Fix:** Load the private key from a secret store at process start. Generate a new 2048-bit or larger key, or switch session tokens to Ed25519. Reject tokens whose `kid` is unknown. Do not commit either PEM.
- **Verification:** Assert `authorize` throws when the signing PEM is not configured, and that a token signed by the old literal fails `jwt.verify` against the new public key.

### SH-003: JWT verification does not pin the algorithm

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Confirmed
- **CWE:** CWE-347
- **Trace:**
  1. `package.json:109` and `package.json:122` pin `express-jwt` 0.1.3 and `jsonwebtoken` 0.4.0.
  2. `lib/insecurity.ts:189` calls `jwt.verify(token, publicKey, callback)` with no `algorithms` option. On success it stores `decoded` and sets the cookie (`lib/insecurity.ts:190-193`).
  3. `routes/verify.ts:86-92` and `routes/verify.ts:125-129` call the same `jwt.verify(token, security.publicKey)` and treat `err === null` together with header `alg` of `none` or `HS256` as a successful verification. That is in-application evidence that this pin accepts those algorithms.
  4. `lib/insecurity.ts:52` wraps the same public key in `expressJwt`, which on 0.1.3 delegates to this jsonwebtoken.
- **Attack vector:** Build a token whose payload is `{ "data": { "id": 1, "role": "admin", "email": "admin@juice-sh.op" } }` and whose header is `{ "alg": "none", "typ": "JWT" }` with an empty signature segment, or HMAC-SHA256 the signing input with the contents of `jwt.pub` and set `alg` to `HS256`. Present it as a bearer token.
- **Root cause:** The verifier takes the algorithm from the untrusted header. The public key is also a valid HMAC secret.
- **Guards checked:** `routes/passkey.ts:50` does pin `alg` to `HS256` for ceremony tokens, and those tokens use a per-process random secret (`routes/passkey.ts:42`). That guard is not applied to session tokens. `security.verify` (`lib/insecurity.ts:55`) calls `jws.verify` with the public key in the algorithm position, so it fails closed; it is not the middleware that populates the session map.
- **Impact:** Same as SH-002, without needing the private key: anonymous admin session, including on routes that only call `express-jwt`.
- **Fix:** Upgrade jsonwebtoken and express-jwt. Call `jwt.verify(token, publicKey, { algorithms: ['RS256'] })`. Reject `none`. Use a distinct HMAC secret never equal to the PEM if any HS256 tokens remain.
- **Verification:** A test that sends an `alg: none` admin token to `GET /api/Users` must receive 401. A genuine RS256 token from `authorize` must still pass.

### SH-004: Passkey sign-in issues a session when verification fails

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Confirmed
- **CWE:** CWE-287
- **Trace:**
  1. `server.ts:509-510` leaves login-options and login-verify unauthenticated.
  2. `routes/passkey.ts:163-168` returns `credentialID` values for the posted email.
  3. `routes/passkey.ts:190-208` loads the passkey and verifies the assertion.
  4. `routes/passkey.ts:218-222` updates the counter only when `verification.verified`, then always calls `issuePasskeySession`, which signs a normal session JWT (`routes/passkey.ts:62-68`).
- **Attack vector:** `POST /rest/passkey/login-options` with the victim email. Copy `options.allowCredentials[0].id` and `authToken`. `POST /rest/passkey/login-verify` with that `authToken` and an `assertion` whose `id` is the credential ID and whose authenticator data is not a valid signature. The response is `authentication.token` for `passkey.UserId`.
- **Root cause:** The session is issued outside the `verification.verified` branch.
- **Guards checked:** `verifyCeremonyToken` (`routes/passkey.ts:49-54`) checks the short-lived auth token and does not prove possession of the authenticator. `requireUserVerification: false` (`routes/passkey.ts:201`) weakens the ceremony but is not required for this bypass.
- **Impact:** Account takeover of every user who has a passkey, given their email.
- **Fix:** Return 401 when `verification.verified` is not true, before any session is created. Move `issuePasskeySession` inside that branch.
- **Verification:** Login-verify with a mismatched signature returns 401 and does not call `authorize`. A valid assertion still returns a token.

### SH-005: Product search interpolates the query string into SQL

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L
- **Confidence:** Confirmed
- **CWE:** CWE-89
- **Trace:** `server.ts:639` mounts `GET /rest/products/search`. `routes/search.ts:21-23` copies `req.query.q`, caps it at 200 characters, and interpolates it into `LIKE '%${criteria}%'`.
- **Attack vector:** `GET /rest/products/search?q=')) UNION SELECT id,email,password,role,null,null,null,null,null,null FROM Users--`. Column count must match `Products`. The 200-character cap still fits a `UNION` against `Users` or `sqlite_master`.
- **Root cause:** String-built SQL. The length cap is not encoding.
- **Guards checked:** No authentication and no bind parameters.
- **Impact:** Anonymous read and write of the SQLite file, including password hashes (SH-029).
- **Fix:** `ProductModel.findAll` with `Op.like` bindings, or `replacements` / `bind`. Never interpolate `q`.
- **Verification:** A quote in `q` returns 200 and an empty or filtered product list, and a query log shows a bound parameter.

### SH-006: User registration accepts a privileged role

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-915
- **Trace:**
  1. `server.ts:393-397` authorizes `GET /api/Users/:id` and denies `PUT` and `DELETE`. `POST /api/Users` is only trimmed and passed on (`server.ts:438-452`).
  2. `server.ts:521-524` registers the User resource and excludes `password` and `totpSecret` from output, not from assignment.
  3. `models/user.ts:76-95` accepts `admin`, `accounting`, `deluxe`, and `customer`, and writes `role`.
- **Attack vector:** `POST /api/Users` with `email`, `password`, `passwordRepeat`, and `"role": "admin"`. Then `POST /rest/user/login`. The JWT `data.role` is `admin`. `isAccounting` (`lib/insecurity.ts:154-162`) then allows `GET /rest/order-history/orders`.
- **Root cause:** The role column is client-writable on create. The allow-list includes the privileged values.
- **Guards checked:** The `afterValidate` hook (`models/user.ts:125-137`) rejects one specific accountant email. It does not reject `role`.
- **Impact:** Unauthenticated administrator and accounting registration.
- **Fix:** Force `role: 'customer'` in a create hook. Ignore `role`, `deluxeToken`, `totpSecret`, and `isActive` from the body.
- **Verification:** A create with `role: admin` persists `customer`. A direct `UserModel` update from an admin-only route can still set role.

### SH-007: Passkey registration overwrites any existing credential ID

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-284
- **Trace:** `server.ts:508` requires a session for register-verify. `routes/passkey.ts:140-149` finds `credentialID` globally and, on a hit, replaces `publicKey` and `counter` without comparing `UserId`.
- **Attack vector:** Obtain the victim credential ID from login-options (SH-004 step 1). From an attacker account, complete a WebAuthn registration whose authenticator chooses that credential ID (`attestationType: 'none'` at `routes/passkey.ts:88`). The existing row now trusts the attacker's public key. login-verify as the victim then succeeds cryptographically.
- **Root cause:** Credential IDs are treated as globally mutable and are disclosed before authentication.
- **Guards checked:** `verification.verified` must be true to reach the write (`routes/passkey.ts:130`). That proves the attacker holds the new key, not that they hold the previous one.
- **Impact:** Authenticated account takeover of passkey users. SH-004 makes the same takeover unauthenticated; this path remains if SH-004 is fixed and credential IDs stay public.
- **Fix:** On conflict, update only when `existing.UserId === user.id`. Otherwise return 409. Do not return raw credential IDs to anonymous login-options callers beyond what WebAuthn requires for that user's ceremony, and bind the ceremony to a previously authenticated user if usernameless login is not required.
- **Verification:** Registering a credential ID owned by another user returns 409 and leaves `publicKey` unchanged.

### SH-008: Profile image URL is fetched server-side and published

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-918
- **Trace:** `server.ts:341` mounts `POST /profile/image/url`. `routes/profileImageUrlUpload.ts:18-32` reads `req.body.imageUrl`, requires a cookie token in `authenticatedUsers`, `fetch`es the URL, and writes the body to `frontend/dist/frontend/assets/public/images/uploads/<id>.<ext>`. Static files are served at `server.ts:318`.
- **Attack vector:** Log in. `POST /profile/image/url` with `imageUrl=http://169.254.169.254/latest/meta-data/iam/security-credentials/`. Fetch `/assets/public/images/uploads/<id>.jpg`. A URL that fails still stores the raw string as `profileImage` (`routes/profileImageUrlUpload.ts:36`), and `routes/userProfile.ts:91` interpolates that string into `Content-Security-Policy`.
- **Root cause:** User URLs are fetched with the server's network position and stored on a public path. `utils.isUrl` is not used. Redirects are the platform default.
- **Guards checked:** The caller must be logged in. There is no allow-list, no block of link-local or loopback, and no content-type check on this route (the file upload route does check type).
- **Impact:** Read of internal HTTP services and cloud metadata, plus CSP injection on the attacker's own profile page.
- **Fix:** Remove URL fetch, or allow only `https` hosts on an explicit list, deny private and link-local addresses after each redirect, and store only a generated filename. Build CSP from a fixed token, not from `profileImage`.
- **Verification:** A test URL pointing at `127.0.0.1` is rejected and no file is written.

### SH-009: Basket read, coupon, checkout, and item insert ignore ownership

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-639
- **Trace:**
  1. `server.ts:386` requires a JWT for `/rest/basket` and stamps `UserId`, but does not compare `:id` to the token's `bid`.
  2. `routes/basket.ts:18-19` loads `where: { id }` only.
  3. `routes/coupon.ts:13-24` updates that basket's coupon.
  4. `routes/order.ts:35-36` checks out that basket. Wallet effects use the attacker's `UserId` (`routes/order.ts:146-157`) while the line items come from the victim basket.
  5. `routes/basketItems.ts:26-44` collects every JSON `BasketId`. The ownership test uses `basketIds[0]`. The inserted row uses `basketIds[basketIds.length - 1]`. `makeKeyNonUpdatable` (`lib/noUpdate.ts:21`) does not apply to `isNewRecord`.
- **Attack vector:** Log in as A. `GET /rest/basket/1` reads another cart. `POST /api/BasketItems` with a raw body that repeats `BasketId`, first A's basket and then the victim's, adds a line to the victim. `POST /rest/basket/<victim>/checkout` places the order.
- **Root cause:** Object ids in the URL and in a hand-rolled JSON scan are not bound to the session basket. The scanner is a parser differential: the first duplicate key is checked and the last is stored.
- **Guards checked:** `isAuthorized` proves the caller has some account. `routes/basket.ts:21-25` records a mismatched id and does not block it.
- **Impact:** Read and modify other customers' carts and place orders for them.
- **Fix:** Set `where: { id: user.bid }` for read, coupon, and checkout. Reject a body whose `BasketId` is not `user.bid`. Parse JSON with a parser that rejects duplicate keys, and compare the parsed value.
- **Verification:** User A's token receives 404 for basket B. A duplicate-key body returns 401 and inserts nothing.

### SH-010: Negative quantities pass stock checks and credit the wallet

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-840
- **Trace:** `routes/basketItems.ts:94-96` allows the add when `product.quantity >= quantity`. A negative quantity passes. `routes/order.ts:80-81` subtracts that quantity from stock. `routes/order.ts:93` computes `itemPrice * quantity`. `routes/order.ts:147-150` decrements the wallet by `totalPrice`. Decrement of a negative number increases the balance.
- **Attack vector:** Add a basket item with `quantity: -10` for a product priced at 10. Checkout with `paymentId: "wallet"`. Wallet balance increases by about 100, and stock increases by 10.
- **Root cause:** Quantity is not constrained to a positive integer. Monetary total is not constrained to be non-negative before it touches the wallet.
- **Guards checked:** The per-user limit comparison also passes for negatives. Deluxe users skip the limit entirely (`routes/basketItems.ts:94`).
- **Impact:** Unbounded store credit and inventory inflation.
- **Fix:** Reject quantity `< 1` in both basket handlers. Refuse to place an order when `totalPrice < 0`. Use a transaction around stock, wallet, and order insert.
- **Verification:** `quantity: -1` returns 400. A normal quantity still decrements stock by that amount.

### SH-011: Coupon codes are an encoding of month and discount with no MAC

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L
- **Confidence:** Confirmed
- **CWE:** CWE-340
- **Trace:** `lib/insecurity.ts:97-99` builds `MMMYY-discount` and Z85-encodes it. `lib/insecurity.ts:102-114` decodes, checks the month against today, and `parseInt`s the two-digit discount. `routes/coupon.ts:15-24` stores any code that decodes. `routes/order.ts:190-194` applies that percent. `routes/chat.ts:182-186` calls `generateCoupon(discount)` with the model's number and no upper bound. `routes/order.ts:195-204` also accepts a base64 `couponData` blob of a campaign code plus a timestamp compared with `==`.
- **Attack vector:** Z85-encode `NOV26-99` (month follows `utils.toMMMYY`). `PUT /rest/basket/<own>/coupon/<encoded>` as any logged-in user. Checkout charges 1 percent of the total. Alternatively ask the public chat endpoint to call `generateCoupon` with 99; the tool returns a code the same decoder accepts.
- **Root cause:** The code is the secret. Z85 is reversible. The chat tool trusts the model for the discount.
- **Guards checked:** The month must be current, and the discount must be two digits (`lib/insecurity.ts:118`). That caps the discount at 99 percent. It does not prove the server issued the code.
- **Impact:** Near-free orders for every customer.
- **Fix:** HMAC the payload with a server secret, or store coupons server-side and mark them single-use. Clamp `generateCoupon` to the policy maximum and do not let the model choose the percent.
- **Verification:** A hand-encoded `MMMYY-99` is rejected. A code just issued by the server for 10 percent still applies once.

### SH-012: Wallet top-up adds a client-chosen amount after a card-id lookup

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-840
- **Trace:** `server.ts:468` allows `POST /api/Cards` with `appendUserId`. `models/card.ts:38-60` checks digit shape and an expiry year between 2080 and 2099. `routes/wallet.ts:23-28` finds that card and `increment`s `balance` by `req.body.balance`.
- **Attack vector:** Create a card with any 16-digit number and `expYear: 2099`. `PUT /rest/wallet/balance` with `{ "paymentId": <id>, "balance": 100000 }`. `GET /rest/wallet/balance` shows the credit. No charge is attempted.
- **Root cause:** Possession of a row in `Cards` is treated as payment authorization. The amount is client-supplied.
- **Guards checked:** The card must belong to `req.body.UserId`, which `appendUserId` overwrites (`lib/insecurity.ts:178`). That stops spending another user's card and does not stop self-issued credit.
- **Impact:** Arbitrary wallet balance, which pays for orders and deluxe membership.
- **Fix:** Integrate a payment capture and credit only the captured amount. Reject non-positive and non-finite amounts.
- **Verification:** A top-up with a local card row leaves the balance unchanged until a captured payment id is presented.

### SH-013: Deluxe upgrade completes without payment

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-840
- **Trace:** `routes/deluxe.ts:24-40` handles `paymentMode === 'wallet'` and `=== 'card'`. `routes/deluxe.ts:43` then sets `role` to deluxe and stores `deluxeToken(email)` for every remaining mode, and returns a new JWT.
- **Attack vector:** As a customer, `POST /rest/deluxe-membership` with `{ "paymentMode": "none" }` or with the field omitted. The response token's role is deluxe. Later checkout uses `deluxePrice` (`routes/order.ts:88-91`).
- **Root cause:** Payment is not the condition of the role change. The two payment branches are optional side effects.
- **Guards checked:** The user must currently be `customer` (`routes/deluxe.ts:19`). Wallet and card branches do check funds or expiry, but only when that mode is selected.
- **Impact:** Permanent deluxe pricing without paying 49.
- **Fix:** Default to deny. Set the role only after a wallet decrement or a captured card payment, in one transaction.
- **Verification:** Omitting `paymentMode` returns 402 and leaves `role` as `customer`.

### SH-014: Product updates are unauthenticated, including price

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-862
- **Trace:** `server.ts:399` requires auth for `POST /api/Products`. `server.ts:400` comments out the PUT guard. `server.ts:538-541` still registers `PUT /api/Products/:id` through finale. `models/product.ts:63-64` maps `price` and `deluxePrice` with no setter. `models/product.ts:54-60` skips description sanitization when the weak-text flag is on.
- **Attack vector:** Anonymous `PUT /api/Products/1` with `{ "price": 0, "deluxePrice": 0 }`. Subsequent checkouts of product 1 bill zero.
- **Root cause:** The authorization line was disabled and the generated route remained.
- **Guards checked:** `DELETE` is `denyAll` (`server.ts:401`). PUT was left open.
- **Impact:** Catalog integrity, free goods, and stored HTML in descriptions when the weak setter is on.
- **Fix:** Restore `security.isAuthorized()` plus an admin-role check on PUT and POST. Ignore `price` unless the caller is a catalog admin. Always sanitize description.
- **Verification:** Anonymous PUT returns 401. An admin PUT changes price.

### SH-015: Public memories listing embeds full User rows

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-200
- **Trace:** `server.ts:668` mounts `GET /rest/memories` with no auth. `routes/memory.ts:24-25` is `MemoryModel.findAll({ include: [UserModel] })`. `models/user.ts:70-112` defines `password` and `totpSecret` with no `defaultScope`. `routes/memory.ts:11-18` shows create does require `appendUserId`; read does not.
- **Attack vector:** `GET /rest/memories`. Read `data[].User.password` and `data[].User.totpSecret`.
- **Root cause:** The association include uses every column, and the route is public.
- **Guards checked:** The authenticated user list at `routes/authenticatedUsers.ts:26-27` masks password and TOTP. This route does not.
- **Impact:** Offline cracking of MD5 passwords (SH-029) and disclosure of TOTP seeds for users who posted a memory.
- **Fix:** `attributes: ['id', 'username', 'profileImage']` on the include, or a public DTO. Require authentication if captions are private.
- **Verification:** The JSON from `GET /rest/memories` has no `password` or `totpSecret` keys.

### SH-016: Application configuration is public and contains recovery answers

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-200
- **Trace:** `server.ts:644` mounts `GET /rest/admin/application-configuration` with no auth and no admin check. `routes/appConfiguration.ts:11-15` clones the whole config and deletes only `application.chatBot.llmApiUrl`. `config/default.yml:1052-1058` contains `geoStalkingMetaSecurityAnswer: 'Daniel Boone National Forest'` and `geoStalkingVisualSecurityAnswer: 'ITsec'`. `routes/resetPassword.ts:41` accepts a reset when `security.hmac(answer)` equals the stored digest.
- **Attack vector:** GET the configuration. Ask `/rest/user/security-question?email=` (`routes/securityQuestion.ts:13-25`) until the question matches. `POST /rest/user/reset-password` with that answer and a new password.
- **Root cause:** An admin-named route is unauthenticated, and secrets are stored in the same document as public product text. The response filter drops one URL.
- **Guards checked:** None. The reset route's rate limit is bypassable (SH-034).
- **Impact:** Disclosure of recovery secrets and a direct path to reset the accounts that use them. The rest of the config (OAuth client id, product catalog, feature flags) is disclosed with them.
- **Fix:** Remove the route or require an admin token and return an explicit public subset. Move recovery answers out of packaged config.
- **Verification:** Anonymous GET returns 401. The public subset fixture contains no `SecurityAnswer` field.

### SH-017: Encryption keys, FTP files, logs, and infrastructure are anonymous downloads

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-552
- **Trace:** `server.ts:292-306` mounts `serve-index` and the download handlers on `/ftp`, `/ftp/quarantine/:file`, `/encryptionkeys/:file`, and `/support/logs/:file` before any auth middleware. `routes/keyServer.ts:13-14`, `routes/logfileServer.ts:13-14`, and `routes/quarantineServer.ts:13-14` `sendFile` any single segment. `routes/order.ts:41-45` writes `ftp/order_<id>.pdf`. `server.ts:270-287` similarly serves `/infrastructure`, with a prefix check that blocks leaving that directory (`server.ts:274-276`).
- **Attack vector:** `GET /ftp/` lists files. `GET /ftp/order_<id>.pdf` returns a customer order PDF (the extension is allowlisted). `GET /encryptionkeys/jwt.pub` returns the JWT verify key. `GET /support/logs/access.log.<date>` returns combined access logs.
- **Root cause:** Directory publication was mounted on sensitive folders with no authentication. `robots.txt` disallows `/ftp` (`server.ts:229`) and does not enforce it.
- **Guards checked:** `routes/fileServer.ts:17-21` rejects a segment containing `/`, which blocks `../` inside one Express parameter. That is not an authorization check. SH-026 bypasses the extension allowlist inside `ftp/`.
- **Impact:** Customer order data, server logs, and key material. The private key is already in source (SH-002); the public key download completes algorithm-confusion attacks that need the PEM bytes (SH-003).
- **Fix:** Remove public mounts for `encryptionkeys`, `logs`, and `ftp`. Serve order PDFs through an authenticated handler that checks the order email. Keep infrastructure files out of the web root.
- **Verification:** Anonymous `GET /encryptionkeys/jwt.pub` and `GET /ftp/` return 401. An authenticated owner can still download their own order PDF.

### SH-018: Review updates take the document selector from the client and set multi

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-943
- **Trace:** `server.ts:672` requires a JWT. `routes/updateProductReviews.ts:17-21` calls `update({ _id: req.body.id }, { $set: { message: req.body.message } }, { multi: true })`. Author is not compared. The modified count is returned to the client.
- **Attack vector:** `PATCH /rest/products/reviews` with `{ "id": { "$ne": null }, "message": "replaced" }`. `multi: true` applies `$set` to every match. A plain id updates that one review even when another customer wrote it.
- **Root cause:** The query document is attacker-controlled and multi-update is on. MarsDB evaluates Mongo-style operators.
- **Guards checked:** `isAuthorized` only. `routes/likeProductReviews.ts:25` does look up one review first; the update route does not.
- **Impact:** Any logged-in user can rewrite every product review.
- **Fix:** Load one review by a string id, check `author === user.email`, and update that id only. Reject non-string ids.
- **Verification:** A body whose `id` is an object returns 400. A string id owned by someone else returns 403.

### SH-019: Chat order lookup authenticates with an unverified JWT payload

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-345
- **Trace:** `server.ts:676` mounts `POST /rest/chat` with no auth. `routes/chat.ts:42-46` sets the user id from `security.decode` (`lib/insecurity.ts:56`, `jws.decode` without verify). `routes/chat.ts:159-172` loads that user and returns the order when `order.email` equals the vowel-masked email. `routes/chat.ts:91-92` tells the model it must call `getOrderById` when the customer names an order. `routes/chat.ts:192` passes `req.body.messages` through as the conversation.
- **Attack vector:** Send `Authorization: Bearer <base64 header>.<base64 {"data":{"id":1}}>.x` and a message asking for a known order id. The tool runs as user 1 and returns that user's orders. No signature is required.
- **Root cause:** Identity for a tool that reads orders is the decoded payload, not a verified session.
- **Guards checked:** The order email must match the forged user's mask (SH-033). There is no signature check and no login requirement.
- **Impact:** Read of other customers' orders. The same request can ask the model to call `generateCoupon` (SH-011); the coupon bug does not need the model, because the encoding is public.
- **Fix:** Resolve the user with `jwt.verify` and the RS256 allow-list, or ignore orders unless `authenticatedUsers.from(req)` is set. Cap `generateCoupon` in the tool.
- **Verification:** A token with a broken signature yields no order body. A valid session still returns only that user's order.

### SH-020: Zip upload writes entry paths that resolve inside the application tree

- **Severity:** Critical. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Likely. Extraction is inside `utils.isChallengeEnabled` (`routes/fileUpload.ts:44`). `lib/utils.ts:198-219` enables a feature unless it lists the current environment. That list is not in this tree. `config/default.yml:89` sets `challenges.safetyMode: auto`, which does not globally disable features.
- **CWE:** CWE-22
- **Trace:** `server.ts:339` accepts anonymous uploads up to 200000 bytes (`server.ts:732`). `routes/fileUpload.ts:31-34` computes `path.resolve('uploads/complaints/' + fileName)` and continues when that string contains `path.resolve('.')`, then `createWriteStream('uploads/complaints/' + fileName)`.
- **Attack vector:** Upload a zip whose entry name is `../../views/userProfile.pug` and whose body is a Pug template that runs code. `routes/userProfile.ts:28` and `routes/userProfile.ts:90` read and `pug.compile` that file on the next profile view. The cwd check passes because the resolved path is still under the project root. The write uses the unsanitized name, so the check and the sink differ.
- **Root cause:** A containment check using `String.prototype.includes` on a resolved path, followed by a write of the original relative path.
- **Guards checked:** The feature flag. The includes-check blocks paths that resolve outside the cwd and allows every path inside it, including `views/`, `ftp/`, `routes/`, and `lib/`.
- **Impact:** Unauthenticated file write leading to code execution on the next profile render, if the flag is on.
- **Fix:** Resolve the destination, require `path.relative(complaintsRoot, destination)` not to start with `..`, and write that resolved path only. Reject entries with `..` or absolute names. Do not compile Pug from a writable directory.
- **Verification:** A zip entry `../../views/userProfile.pug` is rejected and the template mtime is unchanged.

### SH-021: XML complaint upload resolves external entities and echoes the result

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L
- **Confidence:** Likely, same feature-flag dependency as SH-020 (`routes/fileUpload.ts:77`).
- **CWE:** CWE-611
- **Trace:** `lib/xml.ts:19-22` calls `xmlRegisterFsInputProviders()`. `lib/xml.ts:35` sets `XML_PARSE_NOENT | XML_PARSE_DTDLOAD | XML_PARSE_NOBLANKS | XML_PARSE_NOCDATA`. `lib/xml.ts:38` parses the attacker string. `routes/fileUpload.ts:80-83` returns the expanded text, truncated to 400 characters, in the error.
- **Attack vector:** `POST /file-upload` with a `.xml` file whose DOCTYPE defines an external entity pointing at `file:///etc/passwd`, and a body that expands it. The 410 error contains the file prefix. A quadratic entity expansion hits the 2 second vm timeout (`lib/xml.ts:33`) and returns 503 (`routes/fileUpload.ts:86-90`).
- **Root cause:** External entities and filesystem providers are explicitly enabled.
- **Guards checked:** The feature flag and a timeout. The timeout limits a billion-laughs hang and does not stop a single file read. The 400-character truncation limits how much of the file comes back per request; repeated entities can target different offsets only if the file is referenced in slices, which this parser does not prevent for files under 400 characters.
- **Impact:** Local file read as an anonymous user, plus a short CPU stall.
- **Fix:** Parse with `XML_PARSE_NOENT` and `XML_PARSE_DTDLOAD` off, and do not register filesystem providers. Return a fixed error string.
- **Verification:** An XML file with a `file:///etc/passwd` entity yields an error that does not contain `root:`.

### SH-022: Profile rendering evaluates a username wrapped in `#{ }`

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Likely. The `eval` runs only when `isChallengeEnabled` is true (`routes/userProfile.ts:57`).
- **CWE:** CWE-94
- **Trace:** `routes/updateUserProfile.ts:38` saves `req.body.username`. The User setter either applies a weak regex or `sanitizeSecure`, depending on a different flag (`models/user.ts:46-53`). `routes/userProfile.ts:57-73` then, on the template flag, `eval`s the interior of `#{...}` and splices the result into the Pug source before `pug.compile` (`routes/userProfile.ts:90`).
- **Attack vector:** Set username to `#{process.mainModule.require('child_process').execSync('id').toString()}`. Open `GET /profile` with the session cookie.
- **Root cause:** Profile text is executed as JavaScript and then compiled as a template.
- **Guards checked:** The user must be logged in (`routes/userProfile.ts:34-36`). The flag is the only other gate. `sanitizeLegacy` (`lib/insecurity.ts:59`) does not stop `#{...}`.
- **Impact:** Authenticated remote code execution.
- **Fix:** Never `eval` the username. HTML-encode it and pass it as Pug data. Delete the string replace into the template source.
- **Verification:** A username containing `#{1+1}` is rendered as text and the response is not `2` produced by evaluation.

### SH-023: Order tracking and product reviews concatenate ids into `$where` JavaScript

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L
- **Confidence:** Likely. Both sinks sanitize when the flag is off and concatenate when it is on (`routes/trackOrder.ts:15`, `routes/showProductReviews.ts:31`).
- **CWE:** CWE-943
- **Trace:** `server.ts:654` and `server.ts:670` are unauthenticated. `routes/trackOrder.ts:18` uses `` $where: `this.orderId === '${id}'` ``. `routes/showProductReviews.ts:36` uses `'$where': 'this.product == ' + id`. `routes/showProductReviews.ts:17-25` defines `global.sleep` up to 2000 ms.
- **Attack vector:** With the flag on, `GET /rest/track-order/' || '1'=='1` breaks out of the string (the value is truncated to 60 characters, which is enough to close the quote). `GET /rest/products/1;sleep(2000)/reviews` stalls the event loop for two seconds via the global the route installed.
- **Root cause:** Request data is inserted into a JavaScript expression the database evaluates.
- **Guards checked:** The off-flag path strips non-word characters or uses `Number(id)`. The on-flag path only truncates.
- **Impact:** Anonymous order disclosure and a bounded event-loop stall.
- **Fix:** Query `{ orderId: id }` and `{ product: Number(id) }` with no `$where`. Remove `global.sleep`.
- **Verification:** A quote in the order id returns 400 or an empty list and does not affect other orders.

### SH-024: Authenticated B2B order placement evaluates orderLinesData

- **Severity:** High. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** Likely. Evaluation runs only when either feature flag is enabled (`routes/b2bOrder.ts:18`).
- **CWE:** CWE-94
- **Trace:** `server.ts:454` requires a JWT for `/b2b/v2`. `routes/b2bOrder.ts:19-23` puts `notevil`'s `eval` and `body.orderLinesData` in a vm and runs `safeEval(orderLinesData)`. The package is `notevil` 1.3.3 (`package.json:128`). The host function is closed over outside the vm.
- **Attack vector:** As any logged-in user, `POST /b2b/v2/orders` with `orderLinesData` set to an expression. The only containment is a 2 second timeout (`routes/b2bOrder.ts:23-29`).
- **Root cause:** Order data is executed as code. `notevil` is not a security boundary, and the vm does not isolate a function created in the host realm.
- **Guards checked:** `isAuthorized`. The timeout. No schema restricts the string to numbers and operators.
- **Impact:** Authenticated code execution if the sandbox does not hold. Even a held sandbox is still server-side evaluation of client text.
- **Fix:** Parse order lines with a JSON schema of `{ productId, quantity }` and reject every other shape. Delete `notevil` and the vm.
- **Verification:** A non-JSON body returns 400. A two-line JSON order still returns `orderNo`.

### SH-025: Redirect allowlist matches by substring

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-601
- **Trace:** `server.ts:697` mounts `GET /redirect`. `routes/redirect.ts:14-18` redirects when `isRedirectAllowed` is true. `lib/insecurity.ts:133-138` sets `allowed = allowed || url.includes(allowedUrl)` across `lib/insecurity.ts:122-131`.
- **Attack vector:** `GET /redirect?to=https://evil.example/?next=https://github.com/juice-shop/juice-shop`. `res.redirect` sends the browser there. `http://shop.spreadshirt.com/juiceshop.evil.example` also matches because the allowlisted string is a prefix.
- **Root cause:** Substring match instead of an exact origin or an exact URL.
- **Guards checked:** The request must contain one of the allowlisted strings somewhere. `routes/redirect.ts:26-31` computes whether the URL does not start with an allowlisted entry and does not block the redirect.
- **Impact:** Phishing that starts on the application's origin. No OAuth `redirect_uri` consumer is implemented in this slice, so this does not steal an OAuth code by itself.
- **Fix:** Parse the URL and require `origin + pathname` to equal an allowlist entry. Reject userinfo, extra dots, and backslashes.
- **Verification:** The evil query-string URL returns 406. Each allowlisted URL still redirects.

### SH-026: FTP type allowlist is applied before a `%00` cutoff

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-158
- **Trace:** `routes/fileServer.ts:26-32` requires `.md` or `.pdf` (or the literal `incident-support.kdbx`), then `security.cutOffPoisonNullByte` (`lib/insecurity.ts:44-49`) removes the suffix starting at the characters `%00`, then `sendFile`s `ftp/<remainder>`.
- **Attack vector:** `GET /ftp/coupons.md.bak%2500.md`. Express decodes once, the name ends with `.md`, and the file served is `ftp/coupons.md.bak`. The explicit `incident-support.kdbx` exception serves a KeePass database name with no cutoff needed.
- **Root cause:** The security decision and the filesystem path are different strings.
- **Guards checked:** Slash rejection (`routes/fileServer.ts:17`) stops `../` in one segment. It does not stop a truncated extension.
- **Impact:** Any file placed in `ftp/` can be downloaded, not only markdown and PDF. Order PDFs are already allowed by extension (SH-017).
- **Fix:** Decide the extension on the same string that is opened. Better, replace the public FTP mount (SH-017).
- **Verification:** A request containing `%2500` returns 403. `legal.md` still downloads.

### SH-027: CAPTCHA secrets are returned to the client and image checks fail open

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-804
- **Trace:** `routes/captcha.ts:24-32` puts `answer: eval(expression)` in the JSON. The expression uses only server-chosen digits, so `eval` here is not attacker code. `routes/imageCaptcha.ts:24-31` returns `captcha.text`. `routes/imageCaptcha.ts:52` is `if (!captchas[0] || req.body.answer === captchas[0].answer) next()`. `server.ts:657` runs that check before data export. `server.ts:434` runs the math check before feedback.
- **Attack vector:** Call data export without ever requesting an image captcha; `captchas[0]` is missing and the handler continues. Or `GET /rest/captcha` and submit the returned `answer`. The math row is not deleted, so one answer is reusable.
- **Root cause:** The secret is in the response, and the image verifier treats "no captcha" as success.
- **Guards checked:** The image route requires a logged-in user to create a captcha (`routes/imageCaptcha.ts:19-21`). Export does not require that one exists.
- **Impact:** Captcha does not slow feedback spam or data export.
- **Fix:** Never return `answer`. Fail closed when no row exists. Delete the row on use. Compare with `crypto.timingSafeEqual`.
- **Verification:** Data export without a prior captcha is 401. The captcha JSON has no `answer` field.

### SH-028: Password change succeeds when the current password is omitted

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-620
- **Trace:** `server.ts:634` mounts `GET /rest/user/change-password`. `routes/changePassword.ts:39-41` returns 401 only when `currentPassword` is truthy and the hash mismatches. `routes/changePassword.ts:51` updates the password. `routes/changePassword.ts:56` returns the user row.
- **Attack vector:** With a stolen bearer token, `GET /rest/user/change-password?new=new-password&repeat=new-password` and omit `current`. The account password is now the new value, and the body includes the hash.
- **Root cause:** The current-password check is optional, and the method is GET.
- **Guards checked:** The caller must already be in `authenticatedUsers` (`routes/changePassword.ts:33-36`). That is the bug's precondition, not a re-proof of the password.
- **Impact:** A session token becomes a permanent password reset. The response leaks the hash.
- **Fix:** Require the current password on a POST. Respond with `{ status: 'ok' }` only.
- **Verification:** Omitting `current` returns 401 and the stored hash is unchanged.

### SH-029: Passwords are unsalted MD5 and the hash is stored inside the session token

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-916
- **Trace:** `lib/insecurity.ts:41` is `crypto.createHash('md5')` with no salt. `models/user.ts:70-74` stores that value. `routes/login.ts:23-26` puts the selected user, which came from `SELECT *`, into `authorize()`. JWT payloads are base64, not encrypted.
- **Attack vector:** Copy the `data.password` field out of any login token, memory response (SH-015), or SQL dump (SH-001, SH-005) and crack it offline.
- **Root cause:** Fast unsalted hash, then the hash is copied into a bearer credential.
- **Guards checked:** Response exclusion on the User finale resource does not apply to tokens minted by `authorize`.
- **Impact:** Password recovery from any token leak. Reuse against other sites where the user reused the password.
- **Fix:** Store `scrypt` or `argon2id` with a per-user salt. Put only `sub` and `role` in the JWT.
- **Verification:** A new login token's payload has no `password` field. The database value does not equal `md5(password)`.

### SH-030: Security answers are HMAC'd with a hardcoded key

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-798
- **Trace:** `lib/insecurity.ts:42` uses the literal `pa4qacea4VK9t9nGv7yZtwmj`. `models/securityAnswer.ts:44-46` stores `security.hmac(answer)`. `routes/resetPassword.ts:41` recomputes it. Comparison is `===`, not a constant-time compare.
- **Attack vector:** Read `SecurityAnswers.answer` via SH-001 or SH-005. HMAC candidate answers under the known key. Submit a hit to `POST /rest/user/reset-password`.
- **Root cause:** The MAC key is in source, so the MAC is not a secret once the digest leaks.
- **Guards checked:** The reset route requires the email, the answer, and a matching new password (`routes/resetPassword.ts:22-32`). It does not protect the key.
- **Impact:** Offline guessing of security answers after any SQL read, then account reset. SH-016 exposes two answers without SQL.
- **Fix:** Hash answers with a slow password hash and a per-row salt, using a key from the secret store. Compare with `timingSafeEqual`.
- **Verification:** The source tree no longer contains the literal, and a dumped digest does not verify under an empty key.

### SH-031: Product reviews can be created without authentication and with a chosen author

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-862
- **Trace:** `server.ts:671` mounts `PUT /rest/products/:id/reviews` with no `isAuthorized`. `routes/createProductReviews.ts:16-28` inserts `req.body.author` and `req.body.message`. The email comparison at lines 17-20 does not branch.
- **Attack vector:** `PUT /rest/products/1/reviews` with `author` set to another customer's email and `message` set to arbitrary text, with no token.
- **Root cause:** The write route missed the middleware that the PATCH and POST review routes use (`server.ts:672-673`).
- **Guards checked:** None.
- **Impact:** Forged reviews and impersonation. If a client renders `message` as HTML, this is stored XSS; that renderer is not in this slice, so the XSS impact is not confirmed here.
- **Fix:** Require a session and set `author` from the token email. Encode `message` on output and reject HTML on input.
- **Verification:** Anonymous PUT returns 401. An authenticated PUT stores the token email, not `body.author`.

### SH-032: Address updates are not restricted to the address owner

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-639
- **Trace:** `server.ts:481-482` scope GET and DELETE by `UserId`. `server.ts:480` is `app.put('/api/Addresss/:id', security.appendUserId())` and then finale updates by primary key. `appendUserId` sets `req.body.UserId` to the caller (`lib/insecurity.ts:178`).
- **Attack vector:** Authenticated `PUT /api/Addresss/1` with a new street and the stamped `UserId`. The row is rewritten even if it belonged to someone else, and `UserId` moves to the attacker.
- **Root cause:** The mutating route that needed the ownership predicate does not have it.
- **Guards checked:** The caller is logged in. GET and DELETE show the intended predicate and are not used by PUT.
- **Impact:** Change or steal another customer's shipping address.
- **Fix:** `AddressModel.update(fields, { where: { id, UserId } })` and do not allow `UserId` in the body to select a different owner.
- **Verification:** User A updating user B's address id receives 404 and the row is unchanged.

### SH-033: Orders are queried by an email with vowels replaced

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-187
- **Trace:** `routes/order.ts:170` stores `email` with `[aeiou]` replaced by `*`. `routes/orderHistory.ts:16-17` and `routes/dataExport.ts:22-32` search with the same transform. Two different emails that differ only by vowels produce one mask.
- **Attack vector:** Register `alice@example.com` if `elica@example.com` already ordered (or any pair that collides under the vowel map). `GET /rest/order-history` returns both customers' orders.
- **Root cause:** The lookup key is a lossy projection.
- **Guards checked:** The caller must be logged in for order history (`routes/orderHistory.ts:14`). The mask is the authorization check.
- **Impact:** Cross-account order disclosure, including products and totals.
- **Fix:** Store and query `UserId` or the unmodified email. Keep a display mask only in the response.
- **Verification:** Two users whose emails collide under the mask each receive only their own `UserId`'s orders.

### SH-034: Authentication rate limits follow a client-supplied forwarded IP

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-307
- **Trace:** `server.ts:372` enables `trust proxy`. `server.ts:373-376` keys the reset limiter on `headers['X-Forwarded-For'] ?? ip`. Node lower-cases incoming header names, so the bracket access is always undefined and `ip` is used. With trust proxy, `ip` is the left-most forwarded address. `server.ts:488-490` rate-limits `POST /rest/2fa/verify` on the default key, which is also `req.ip`.
- **Attack vector:** Rotate `X-Forwarded-For` on each `POST /rest/user/reset-password` or `POST /rest/2fa/verify`. The 100-per-5-minutes bucket never fills. TOTP is six digits and `epochTolerance: 30` (`routes/2fa.ts:31`) widens the window further.
- **Root cause:** The application trusts a client header for both the explicit key and `req.ip`, and the explicit key is also misspelled so it never reads the header it names.
- **Guards checked:** The numeric limits exist and are not bound to the account.
- **Impact:** Unlimited password-reset attempts and faster TOTP guessing. Reset still needs the answer (SH-016, SH-030).
- **Fix:** Key on the account email plus a trusted proxy hop count that matches the real deployment. Do not enable `trust proxy` unless a proxy is configured. Lower the 2FA budget and lock the account.
- **Verification:** Two reset attempts with different `X-Forwarded-For` values share one bucket when sent from the same socket and without a trusted proxy.

### SH-035: Any logged-in user can list every account and every complaint

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-862
- **Trace:** `server.ts:393` is `app.get('/api/Users', security.isAuthorized())`. `server.ts:411` is the same for `GET /api/Complaints`. `server.ts:521-534` lists those models with `pagination: false` and no per-user `where`. User responses omit `password` and `totpSecret` only (`server.ts:521`). Complaint `message` is an unsanitized string (`models/complaint.ts:32`).
- **Attack vector:** Log in as a new customer. `GET /api/Users` and `GET /api/Complaints`.
- **Root cause:** Authentication is used where an authorization scope was required. Generated routes have no owner filter.
- **Guards checked:** `isAuthorized`. Role is not checked. `GET /api/SecurityAnswers` is `denyAll` (`server.ts:425`), which shows the intended bar and is not applied here.
- **Impact:** Email, role, and profile-image enumeration, plus every complaint body.
- **Fix:** Restrict both lists to an admin role, or filter `where: { UserId }` / `where: { id: req.user.id }`.
- **Verification:** A customer token receives 403. An admin token receives the list.

### SH-036: A single recycle request is readable without authentication

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-862
- **Trace:** `server.ts:415` blocks `GET /api/Recycles`. `server.ts:418` mounts `GET /api/Recycles/:id` on `getRecycleItem` with no JWT. `routes/recycles.ts:12-16` `JSON.parse`s the id and `findAll`s. Rows include `UserId` and `AddressId` (`models/recycle.ts:19-24`).
- **Attack vector:** `GET /api/Recycles/1` with no token. Increment the id.
- **Root cause:** The item route was left outside the authentication used by `POST /api/Recycles` (`server.ts:416`).
- **Guards checked:** The collection route returns an error object. It is a different route.
- **Impact:** Disclosure of pickup requests linked to user and address ids. `JSON.parse` of a non-numeric id throws and the catch returns a generic string (`routes/recycles.ts:18`); a JSON array becomes an `IN`-style lookup if Sequelize accepts it, which widens the read.
- **Fix:** Require a session and `where: { id, UserId }`. Pass a numeric id only.
- **Verification:** Anonymous GET returns 401. The owner receives only their row.

### SH-037: An Ethereum mnemonic is hardcoded in the wallet-key route

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-798
- **Trace:** `server.ts:679` mounts `POST /rest/web3/submitKey` with no auth. `routes/checkKeys.ts:10-14` derives a wallet from the literal mnemonic `purpose betray marriage blame crunch monitor spin slide donate sport lift clutch` and compares `privateKey`.
- **Attack vector:** Read the source or this route's module and derive the key with any BIP-39 library. The route then returns success for that key (`routes/checkKeys.ts:18-19`). The key does not itself grant an application role.
- **Root cause:** A live secp256k1 secret is compiled into the request handler.
- **Guards checked:** String equality with the derived key. The responses at `routes/checkKeys.ts:21-26` also distinguish address and public key, which helps an online guesser.
- **Impact:** Disclosure of that wallet's private key. Impact on chain funds depends on whether the address was ever funded; the application will accept the key forever.
- **Fix:** Delete the mnemonic from source. If a demo secret is required, load it from the environment and use a key generated for that deployment.
- **Verification:** The repository search for the mnemonic is empty, and the route no longer derives a key from a literal.

### SH-038: Data-erasure layout is a client-chosen template path

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
- **Confidence:** Likely. The branch runs only when `isChallengeEnabled` is true (`routes/dataErasure.ts:103`).
- **CWE:** CWE-22
- **Trace:** `routes/dataErasure.ts:103-109` resolves `req.body.layout`, rejects a lower-cased path that contains `ftp`, `ctf.key`, or `encryptionkeys`, and then `res.render('dataErasureResult', { ...req.body, ...themeVars })`. The view engine is hbs (`server.ts:165`), which selects the layout from the `layout` option. The value spread into render is the original body, not the checked `filePath`.
- **Attack vector:** Log in. `POST /dataerasure` with `layout` set to a relative path such as `../package.json` or an absolute path that does not contain the three blocked substrings. The first 100 characters of the rendered result are returned (`routes/dataErasure.ts:114`).
- **Root cause:** A blocklist on one variable and a template engine option taken from another.
- **Guards checked:** The session cookie (`routes/dataErasure.ts:76-79`). The three-string blocklist. The POST does not check `securityAnswer` at all (`routes/dataErasure.ts:83-86`), so the form's question is not a control.
- **Impact:** Read of server files that hbs will load as a layout, limited to 100 characters per response. Repeating with different templates enumerates files.
- **Fix:** Do not pass `layout` from the client. Render a fixed view. Drop `req.body` from the template data or encode every field.
- **Verification:** A body that sets `layout` still renders `dataErasureResult` with the default layout, and `package.json` is not in the response.

### SH-039: The error handler is mounted with stack traces enabled

- **Severity:** Low. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-209
- **Trace:** `server.ts:719-720` installs `errorhandler()` with no environment check. `routes/search.ts:72-73` forwards `error.parent` from SQL. `routes/login.ts:52-53` forwards the login error.
- **Attack vector:** Send a malformed search query and read the SQL exception text in the HTML error page.
- **Root cause:** A development error middleware is the production handler.
- **Guards checked:** None.
- **Impact:** Path and query disclosure that speeds up SH-001 and SH-005. Not a direct data API.
- **Fix:** Replace with a handler that logs server-side and returns a generic status body. Enable `errorhandler` only when `NODE_ENV === 'development'`.
- **Verification:** A forced 500 returns `{ "error": "internal" }` and no stack string.

### SH-040: CORS reflects an allow-all policy

- **Severity:** Low. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-942
- **Trace:** `server.ts:182-184` calls `cors()` for every route, including credentialed API routes registered later.
- **Attack vector:** A browser on another origin can call APIs that do not need cookies. Default `cors()` does not set `Access-Control-Allow-Credentials`, so cookie routes are not automatically readable cross-origin today.
- **Root cause:** The comment at `server.ts:182` states that everything is allowed, and the middleware matches the comment.
- **Guards checked:** Same-origin browser defaults still apply to cookies while credentials are not reflected.
- **Impact:** Any origin can drive non-cookie state-changing calls if the user agent will send an Authorization header the page has. This is defense in depth next to SH-041.
- **Fix:** Reflect an explicit origin list. Do not combine `*` with credentials.
- **Verification:** A response to `Origin: https://evil.example` has no `Access-Control-Allow-Origin` unless that origin is listed.

### SH-041: The session cookie is set with no HttpOnly, Secure, or SameSite attributes

- **Severity:** Low. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N
- **Confidence:** Confirmed
- **CWE:** CWE-614
- **Trace:** `lib/insecurity.ts:192` is `res.cookie('token', token)` with no options. `routes/userProfile.ts:34`, `routes/dataErasure.ts:76`, and `routes/profileImageUrlUpload.ts:21` authenticate that cookie. `server.ts:319` sets the cookie-parser secret to `kekse`; this session cookie is not signed, so that secret is not what protects it.
- **Attack vector:** Script running on the origin reads `document.cookie` and replays the token. A network attacker on cleartext HTTP can observe it because `Secure` is unset. `config/default.yml:4` sets `baseUrl` to `http://localhost:3000`.
- **Root cause:** Cookie flags were left at Express defaults.
- **Guards checked:** None on the cookie.
- **Impact:** Session theft once any HTML injection runs in the origin (SH-042 when enabled, SH-014 descriptions when the weak setter is on). Limited by itself.
- **Fix:** `res.cookie('token', token, { httpOnly: true, secure: true, sameSite: 'lax' })`.
- **Verification:** The `Set-Cookie` header contains `HttpOnly`, `Secure`, and `SameSite=Lax`.

### SH-042: Feedback comments use sanitize-html 1.4.2 on the weak branch

- **Severity:** Medium. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N
- **Confidence:** Likely. The weak branch is selected by `isChallengeEnabled` (`models/feedback.ts:43`).
- **CWE:** CWE-79
- **Trace:** `server.ts:432-436` allows anonymous `POST /api/Feedbacks` after the math captcha (SH-027). `models/feedback.ts:43-47` runs `security.sanitizeHtml`, which is `sanitize-html` 1.4.2 (`package.json:125`, `lib/insecurity.ts:58`). The setter treats survival of `<iframe src="javascript:alert(\`xss\`)">` as the expected result (`models/feedback.ts:45-46`). GET of feedbacks is intentionally public (`server.ts:390-391` only authorizes `/:id`). The off flag uses `sanitizeSecure`, which repeats until a fixed point (`lib/insecurity.ts:61-67`).
- **Attack vector:** Solve the math captcha from its own response. POST a comment using a payload that sanitize-html 1.4.2 does not remove. The next public feedback list returns it.
- **Root cause:** A nine-year-old sanitizer is the only filter on a public stored field, and only on one branch.
- **Guards checked:** The captcha, which is disclosed (SH-027). `sanitizeSecure` is not used on this branch.
- **Impact:** Stored HTML in a public feed, executed if the client inserts the comment as HTML. The client renderer is outside this slice, so execution is Likely.
- **Fix:** Always run a current sanitizer, or store text and encode on output. Upgrade `sanitize-html`.
- **Verification:** The iframe javascript comment is stored as plain text or stripped, including when the weak flag is forced on.

## 4. Attack chains

1. **Anonymous admin, three independent ways.** SH-001 returns an admin row and a real RS256 token. SH-002 mints that token from the embedded key. SH-003 mints it with `alg: none` or HMAC of the public key. Any of the three reaches `GET /rest/order-history/orders` once `data.role` is `accounting` or the User row is the admin, and reaches every `authenticatedUsers` route. SH-006 is a fourth path that persists a new admin and then uses the normal login.

2. **Passkey takeover without the JWT bugs.** SH-004 does not need a forged signature. login-options discloses the credential id; login-verify issues `security.authorize` output even when WebAuthn returns `verified: false`. SH-007 remains as a logged-in overwrite if SH-004 is fixed and credential ids stay public.

3. **Free goods and minted balance.** SH-014 sets price to 0. SH-011 applies 99 percent off if a price remains. SH-010 checks out a negative quantity and SH-012 adds an arbitrary wallet balance; either balance pays `paymentMode: wallet`. SH-013 sets deluxe with `paymentMode` unset so later orders use `deluxePrice`. SH-009 lets those operations target another customer's basket id.

4. **Credential dump without login.** SH-015 returns MD5 password hashes and TOTP seeds. SH-005 and SH-001 return the same hashes from SQL. SH-029 makes the hashes cheap to crack and also copies them into legitimate tokens. SH-017 publishes `jwt.pub`, order PDFs, and access logs. SH-016 publishes two recovery answers that SH-030 will accept at reset, and SH-034 removes the reset rate limit.

5. **Code execution when the feature flags are on.** SH-020 writes `views/userProfile.pug`. SH-022 `eval`s a username and also `pug.compile`s that file on every `GET /profile`. SH-021 reads local files through XXE. SH-024 evaluates `orderLinesData` for any JWT, including a token from chain 1. SH-038 reads files through the hbs `layout` option.

6. **SSRF to cloud credentials.** SH-008 fetches an attacker URL with the server's network path and stores the body under the public upload tree. A metadata URL is enough. No further application bug is required to read the response.

7. **Review and order data.** SH-019 plus an unsigned payload reads orders. SH-033 collides two emails onto one order mask even with a valid session. SH-018 rewrites every review. SH-031 plants a review as any author with no session.

## 5. Dependency and supply-chain findings

No lockfile was in this slice. Versions below are the direct pins in `package.json`. Reachability is from imports in the hunted tree. Advisory numbers are not asserted where the slice does not contain an advisory database.

| Package | Pinned | Reachable | Why it matters | Fixed version |
| --- | --- | --- | --- | --- |
| `jsonwebtoken` | 0.4.0 exact | Yes. `lib/insecurity.ts:11`, `routes/verify.ts:8`, `routes/passkey.ts:9` | Verifies with the token's `alg`. SH-003. | 9.x, with an explicit `algorithms` list |
| `express-jwt` | 0.1.3 exact | Yes. `lib/insecurity.ts:52` `isAuthorized` | Same verification behavior on every guarded route. | Current 8.x line, RS256 only |
| `sanitize-html` | 1.4.2 exact | Yes, on the weak feedback branch. `lib/insecurity.ts:58`, `models/feedback.ts:44` | Ancient HTML sanitizer in front of a public stored field. SH-042. | Current 2.x |
| `notevil` | ^1.3.3 | Yes, when the B2B flag is on. `routes/b2bOrder.ts:9` | Client strings are evaluated. SH-024. | Remove the dependency |
| `js-yaml` | ^3.14.0 | Yes. `routes/fileUpload.ts:114` calls `yaml.load` inside a vm on uploaded YAML | js-yaml 3 `load` is the unsafe loader. The vm and the 2 second timeout contain the YAML-bomb path the handler already catches (`routes/fileUpload.ts:119`). Not promoted to a finding because the observed outcome is a caught exception, not a proven host escape. | 4.x `safeLoad` / default schema, or reject YAML uploads |
| `libxml2-wasm` | ^0.7.1 | Yes. `lib/xml.ts:18` | Safe as a library; the application enables DTD and entity loading. SH-021. | Keep the library, change the parse flags |
| `finale-rest` | ^1.2.2 | Yes. `server.ts:519` | Generates the mass-assignment and IDOR surfaces. SH-006, SH-014, SH-032, SH-035. | Replace with explicit handlers |
| `marsdb` | ^0.6.11 | Yes. Review and order routes | `$where` and operator updates. SH-018, SH-023. | Queries that do not accept JavaScript |

`postinstall` in `package.json:56` runs a frontend install and build. That script is outside the hunted backend behavior. No CI workflow was in this slice, so `pull_request_target` and action pinning were not reviewed.

## 5b. Crypto exposure inventory

| Location | Usage | Algorithm and key size | Forward secrecy | Data lifetime | Migration | Priority |
| --- | --- | --- | --- | --- | --- | --- |
| `lib/insecurity.ts:21` | JWT session signing key, hardcoded | RSA 1024-bit, RSASSA-PKCS1-v1_5 (RS256) | Not applicable (signature). Key is static. | Session tokens 6h; key is permanent | New 2048-bit RSA or Ed25519; secret store. SH-002. | Immediate |
| `lib/insecurity.ts:20`, `server.ts:301` | JWT verify key on disk and over HTTP | RSA public key matching the 1024-bit private key | n/a | Permanent | Same rotation as the private key. | Immediate |
| `lib/insecurity.ts:54` | Session algorithm pinned at sign time only | RS256 | n/a | 6h tokens | Pin RS256 on verify. SH-003. | Immediate |
| `lib/insecurity.ts:42` | Security-answer MAC and the literal key | HMAC-SHA256, ~22 character static secret | n/a | As long as the account | Per-row slow hash. SH-030. | High |
| `lib/insecurity.ts:149-152` | Deluxe membership token | HMAC-SHA256 keyed with the RSA PEM | n/a | Lifetime of the account | Separate rotated secret. | High |
| `lib/insecurity.ts:41`, `models/user.ts:72` | Password storage | MD5, no salt | n/a | Account lifetime | argon2id or scrypt. SH-029. | High |
| `routes/passkey.ts:38-46` | WebAuthn ceremony token | HS256, 32 random bytes per process | n/a | 5 minutes | Keep. Pin already present. | Low |
| `routes/passkey.ts:38` | WebAuthn credential algorithms | EdDSA, ES256, RS256. ML-DSA explicitly not enabled | n/a | Credential lifetime | EdDSA or ES256 preferred. RS256 should be 2048-bit or dropped. | Medium |
| `routes/checkKeys.ts:10-14` | Demo Ethereum wallet | BIP-39 mnemonic, secp256k1 | n/a | Forever in source | Remove. SH-037. | High |
| `lib/utils.ts:83` | Flag MAC | HMAC-SHA1, key from `CTF_KEY` or `ctf.key` | n/a | Process lifetime | SHA-256 HMAC if flags still need a MAC. Not an auth boundary. | Low |
| `routes/restoreProgress.ts:18` | Continue-code decoder | Hashids with salt `this is my salt`, length 60 | n/a | Permanent salt | Not a user-data cipher. Forging a code only marks in-memory scoreboard rows. Dismissed as an account-security finding. | Low |
| `lib/insecurity.ts:97` | Coupon | Z85 of `MMMYY-discount`, no key | n/a | Current month | Real MAC or server-side row. SH-011. | High |
| `server.ts:131` | HTTP server | `node:http` only. No TLS terminator in this process | No TLS, so no forward secrecy at this layer | In flight | Terminate TLS 1.3 in front. Not a code bug by itself. | Medium |
| `server.ts:319` | Cookie-parser secret | Literal `kekse` | n/a | Permanent | Unused by the unsigned session cookie. Rotate if any signed cookie is added. | Low |

No SSH keys, `authorized_keys`, CA PEMs, or SAML certificates are in the hunted tree. RSA below 2048 bits is reported as SH-002, not only as inventory. The JWT signature padding is RSASSA-PKCS1-v1_5, which is a signature scheme, not RSA encryption; it is not separately filed as PKCS#1 v1.5 encryption. There is no hybrid post-quantum key exchange in the process. Algorithms are hardcoded rather than negotiated, except WebAuthn's three COSE ids.

## 6. Dismissed candidates

| Candidate | Why it is not a finding |
| --- | --- |
| `security.verify` as an authentication bypass (`lib/insecurity.ts:55`) | `jws.verify` is called with the PEM in the algorithm argument. For an `RS256` token the algorithm does not match, so the check fails closed. `routes/currentUser.ts:17` therefore does not return the user. The JSONP branch at `routes/currentUser.ts:56-58` does not disclose the password field on that path. |
| 2FA verify using the same `security.verify` (`routes/2fa.ts:20`) | Fail closed. Forged session tokens from SH-002 and SH-003 never enter this function. Not a separate bypass. |
| `whoami` arbitrary field read | Depends on `security.verify` returning true. It does not for real RS256 cookies. |
| Login `password` SQL injection | `security.hash` hex-encodes the password before interpolation (`routes/login.ts:34`). The email is the injectable value (SH-001). |
| `/infrastructure` path traversal | `server.ts:274-276` requires the resolved path to start with the infrastructure directory and rejects `README.md`. |
| Log and key `../` via the `:file` parameter | A single Express segment cannot contain `/`. Backslash is not a separator on Linux. SH-017 is the missing authentication, not traversal. |
| Math captcha `eval` (`routes/captcha.ts:22`) | The expression is three server-chosen digits and two operators. No user bytes enter `eval`. The disclosure of `answer` is SH-027. |
| Chat `searchProducts` `Op.like` (`routes/chat.ts:126-128`) | Sequelize binds the pattern. Wildcard injection only. Not SQL injection. |
| `getProductReviews` in chat (`routes/chat.ts:149-150`) | `Number(id)` runs before `$where`, so the expression does not receive a string. |
| Card GET full PAN | `routes/payment.ts:32` and `routes/payment.ts:58` return the last four digits. PUT of cards is `denyAll` (`server.ts:470`). |
| Quantity update from a non-routable IP | `server.ts:461` allows only `123.456.789`, which is not a valid address, and also requires accounting. Fail closed. |
| WebSocket challenge events (`lib/startup/registerWebsocketEvents.ts:39-50`) | The server stores nothing and runs no sink. CORS is `http://localhost:4200` only (`registerWebsocketEvents.ts:19`). |
| Startup downloads (`lib/startup/customizeApplication.ts:78-81`) | The URL comes from operator config, not from a request. |
| Continue-code Hashids salt (`routes/restoreProgress.ts:18`) | Forging a code marks scoreboard entries. It does not read or modify user accounts. |
| `cookieParser('kekse')` (`server.ts:319`) | The session cookie is unsigned (SH-041). The weak secret is not the session authenticator. |
| Passkey `trust proxy` origin (`routes/passkey.ts:31-33`) | A client can claim an origin on their own ceremony. Verification still requires a signature over that ceremony, and SH-004 is the actual bypass. Origin spoofing alone does not present another user's authenticator. |
| YAML `load` RCE (`routes/fileUpload.ts:112-114`) | The call is inside `vm.runInContext` with a 2 second timeout, and the handler's success path is a 410 error containing the parsed string the client uploaded. No host escape was shown. Kept as a dependency note. |

## 7. Unconfirmed leads

| Lead | Where | What would confirm it |
| --- | --- | --- |
| Feature flags that gate SH-020, SH-021, SH-022, SH-023, SH-024, SH-038, and SH-042 | `lib/utils.ts:191-223` | The feature catalog's `disabledEnv` values, and whether this process is Docker, Heroku, or Windows. `safetyMode` is `auto` (`config/default.yml:89`). |
| `notevil` 1.3.3 sandbox escape reaches `process` | `routes/b2bOrder.ts:23` | A one-shot local test that is out of scope for this read-only pass. The eval of client data is already shown. |
| hbs will load `layout` from outside `views/` | `routes/dataErasure.ts:107` | Rendering one request against the installed `hbs` version. The option is passed through. |
| Stored XSS execution | `models/feedback.ts:44`, `models/product.ts:54`, `routes/createProductReviews.ts:25` | The frontend template that inserts `comment`, `description`, or `message`. Those files were not in scope. |
| `sanitize-html` 1.4.2 bypass payload | `package.json:125` | A fixture input that still contains an executable tag after `sanitizeHtml`. The code expects the javascript iframe to survive; that was not executed here. |
| MarsDB treating `{ "$ne": null }` as a multi-match | `routes/updateProductReviews.ts:17` | One local update against `marsdb` 0.6. `multi: true` and a client-supplied query are already in the source. |
| Order PDF contents | `routes/order.ts:45` | A generated file. The write path and the anonymous FTP mount are confirmed. |
| Sequelize include serialization of `password` | `routes/memory.ts:24` | A response capture. The model has no `defaultScope`, and `findAll({ include: [UserModel] })` selects all columns by default. |

## 8. Coverage ledger

### System map

- **Language and framework:** TypeScript, Express 4.22 (`package.json:107`), started from `app.ts` which imports `server.ts`. HTTP only (`server.ts:131`). Socket.IO on the same server (`lib/startup/registerWebsocketEvents.ts:19`).
- **Data stores:** Sequelize over SQLite (`server.ts:33`, `package.json:140`). MarsDB collections for orders and reviews, imported from `data/mongodb` (outside this slice; the query shapes are in the routes). In-memory `authenticatedUsers` map (`lib/insecurity.ts:70`).
- **Identity:** RS256 JWT, cookie `token`, bearer header. Roles `customer`, `deluxe`, `accounting`, `admin` (`lib/insecurity.ts:142-147`). WebAuthn passkeys. TOTP via otplib. No OAuth code flow is implemented; Google client ids exist only in config (`config/default.yml:64-79`).
- **Generated API:** finale-rest on User, Product, Feedback, BasketItem, Challenge, Complaint, Recycle, SecurityQuestion, SecurityAnswer, Address, PrivacyRequest, Card, Quantity, Hint (`server.ts:520-534`). Wallet is not a generated resource.
- **Trust boundaries:** Anonymous HTTP is the outer boundary. `isAuthorized` is a JWT check, not a role check. `isAccounting` checks `role` (`lib/insecurity.ts:154-162`). `appendUserId` overwrites `req.body.UserId` from the token map and returns 401 if the map misses (`lib/insecurity.ts:175-183`). There is no tenant id.

### Entry points traced

| Area | Result |
| --- | --- |
| `POST /rest/user/login` | SH-001, SH-029 |
| `GET /rest/user/change-password`, reset, security-question, whoami | SH-028, SH-030, SH-016; whoami dismissed |
| `GET /rest/products/search` | SH-005 |
| `GET/POST /api/Users`, other finale resources | SH-006, SH-014, SH-032, SH-035 |
| Passkey register and login | SH-004, SH-007 |
| `POST /profile/image/url`, `GET/POST /profile` | SH-008, SH-022, SH-041 |
| Basket, coupon, checkout, wallet, deluxe | SH-009, SH-010, SH-011, SH-012, SH-013 |
| `GET /rest/memories`, admin config, ftp, keys, logs, infrastructure | SH-015, SH-016, SH-017, SH-026 |
| Reviews and track-order | SH-018, SH-019, SH-023, SH-031 |
| `POST /file-upload` | SH-020, SH-021; YAML dismissed as RCE |
| `POST /b2b/v2/orders` | SH-024 |
| `GET /redirect` | SH-025 |
| Captcha and image captcha | SH-027 |
| `GET /rest/order-history`, data export | SH-033, SH-027 |
| Rate limit and `trust proxy` | SH-034 |
| `GET /api/Recycles/:id` | SH-036 |
| `POST /rest/web3/submitKey` | SH-037 |
| `POST /dataerasure` | SH-038 |
| `POST /api/Feedbacks` | SH-042 |
| 2FA routes | Fail closed on `security.verify`; rate limit in SH-034. Setup and disable require the current password (`routes/2fa.ts:107`, `routes/2fa.ts:152`). |
| Payment and address GET/DELETE | Owner filter present. PUT address is SH-032. |
| Chat tools other than orders | Catalog search is parameterized. Coupon tool folded into SH-011. |
| Metrics `GET /metrics` | Prometheus text, no credentials. Not filed; operational exposure only. |
| `GET /api-docs` | Public Swagger. No additional sink beyond the routes already traced. |
| WebSocket | Dismissed. |
| `lib/webhook.ts` | Outbound POST only when `SOLUTIONS_WEBHOOK` is set. The URL is not request data. |
| Models | User, Product, Feedback, Memory, Card, Recycle, SecurityAnswer, Complaint read. Remaining models are associations and columns without a separate sink. |

### Sources and sinks

Request body, query, params, headers (`authorization`, `true-client-ip`, `x-forwarded-for`, `x-forwarded-host`), cookies, and multipart filenames were traced into SQL, `$where`, `eval`, `fetch`, `sendFile`, `createWriteStream`, redirects, JWT verify, YAML/XML parsers, Pug compilation, and finale writes. Second-order flows traced: username stored then `eval`'d; profile URL stored then placed in CSP; order email mask stored then used as an authorization key; review message stored then updated in bulk; FTP PDF written then served anonymously.

Out of scope: frontend templates, the `data/` seeders, `ftp/` and `encryptionkeys/` contents as files (the routes that serve them were audited), CI, containers, and any document outside this tree.

## Phase 9 Deep Pass notes

Ran after the route matrix was complete.

- Rechecked every `isAuthorized` route for a second mount of the same action. Product PUT, recycle GET, review PUT, memories GET, and admin configuration are the misses (SH-014, SH-036, SH-031, SH-015, SH-016).
- Rechecked validators against the value that is used. FTP cutoff, zip path check versus write path, data-erasure `filePath` versus `req.body.layout`, basket first key versus last key, and email mask versus raw email all diverge (SH-026, SH-020, SH-038, SH-009, SH-033).
- Rechecked feature flags. Dangerous sinks that sit inside `isChallengeEnabled` stayed Likely. Sinks that sit outside a flag stayed Confirmed.
- Chained low issues: public `jwt.pub` plus algorithm confusion; MD5 hashes plus SQL injection; config answers plus reset plus rate-limit bypass; zip write plus Pug compile; negative total plus wallet decrement. Recorded in section 4. No additional sink appeared on the second pass.
