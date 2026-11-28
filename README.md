# Privacy-Preserving Fitness Tracker

Stride is the browser interface for the two FastAPI services and the TenSEAL BFV core. The trusted Client App receives a step count, encrypts it, and sends a signed ciphertext to the Cloud Server. The Cloud Server adds ciphertexts for the chosen week. The Client App decrypts the result and calculates the mean over days with entries.

## Run locally

Use Python 3.12. Open a terminal in this directory.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-test.txt
python -m pytest -q
```

On Windows PowerShell, activate with `.\.venv\Scripts\Activate.ps1`. Use `$env:NAME = "value"` in place of `export NAME=value` below.

Generate one shared service token and use the same output in both terminals.

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

In terminal 1, start the Cloud Server.

```bash
export SERVICE_TOKEN=replace_with_generated_token
export CLOUD_DATABASE_URL=sqlite:///cloud.sqlite3
python -m uvicorn cloud_server.main:app --port 8001
```

In terminal 2, start the trusted Client App.

```bash
export SERVICE_TOKEN=replace_with_generated_token
export CLIENT_DATABASE_URL=sqlite:///client.sqlite3
export CLOUD_BASE_URL=http://127.0.0.1:8001
export SECURE_COOKIES=false
python -m uvicorn client_app.main:app --port 8000
```

Open [Stride](http://127.0.0.1:8000/) in your browser. The two health endpoints are [Client App](http://127.0.0.1:8000/health) and [Cloud Server](http://127.0.0.1:8001/health). The [Client App API reference](http://127.0.0.1:8000/docs) shows the request schemas. Use local HTTP and `SECURE_COOKIES=false` together for development. For HTTPS, leave Secure cookies enabled. The two database URLs can also point to separate PostgreSQL databases. Use `TEST_POSTGRES_URL` to run the tests against PostgreSQL with a test user that can create and drop temporary databases.

## Try the dashboard

1. Open **Sign in** and choose **Create account**. Set a login password and a separate encryption passphrase. The walkthrough starts on first registration and can be reopened with **Take the tour**.
2. In **Log steps**, enter 6,300 for Monday, November 23, 2026, and 0 for Tuesday, November 24. Use your encryption passphrase for both uploads. The latest ciphertext excerpt appears under **Encrypt daily steps**.
3. Select the week of November 23 and choose **Get encrypted total**. The cloud adds the ciphertexts and the dashboard shows the encrypted subtotal and the two logged days.
4. Enter your passphrase and choose **Decrypt total**. The total is 6,300, the average is 3,150, and two of seven days are logged.
5. Use **Keys** to rotate the active key or revoke a retired version. Use **Attack Lab** to run the seven before-and-after exercises on sample data.

The lab covers database inspection, ciphertext tampering, replay and duplicate dates, BFV overflow and parameter checks, candidate-encryption equality, login rate limiting, and timing. It uses generated examples and temporary in-memory databases. Driver.js, Lucide and Manrope are bundled for offline browser use. Their license notices are under `client_app/web/assets/vendor/`.

## Try the API

Keep the session cookie returned by registration or login. Send the returned token as the `X-CSRF-Token` header on the authenticated POST routes. `GET /api/session` also returns the token for your current session.

| Client method and path | Body or behavior |
|---|---|
| `POST /api/register` | `{"username":"demo_team","password":"demo password 2026","passphrase":"demo key passphrase 2026"}`. The two secrets must differ. |
| `POST /api/login` | Username and password. |
| `GET /api/session` | Username, active key version, and CSRF token. |
| `POST /api/steps` | `{"day":"2026-11-23","steps":100000,"passphrase":"demo key passphrase 2026"}`. Enter one whole number from 0 through 100,000 per date. |
| `GET /api/weekly/2026-11-23/encrypted` | Truncated encrypted subtotal for each key version, sizes, and logged dates. |
| `POST /api/weekly/2026-11-23` | `{"passphrase":"demo key passphrase 2026"}`. The date in the URL must be a Monday. |
| `GET /api/keys` | Active, retired, and revoked versions for the current user. |
| `POST /api/keys/rotate` | Passphrase and `expected_version` from the current session or key listing. Retry a failed request with the same expected version. |
| `POST /api/keys/{version}/revoke` | Passphrase. Rotate the active key before revoking it. |
| `POST /api/logout` | Clears the active session. |
| `POST /api/lab/{case_id}` | Runs one predefined exercise with synthetic inputs. |

Add `?include_trace=true` to `POST /api/steps` or the decryption route to include preview metadata in their responses.

A week with 100,000 steps on each of the seven days returns `days_logged: 7`, `total: 700000`, and `average: 100000.0`. An empty week returns a total of zero and a null average. A logged day with zero steps counts as a recorded day.

The Cloud Server exposes internal routes under `/v1/users/{user_id}/`. `PUT keys` registers an active public context and a verification key. `POST steps` accepts a signed ciphertext. `GET weekly/{week_start}` returns the encrypted subtotal and covered dates for each key version. The Client App calls these routes with a service bearer token.

## Cryptography and trust

- The default TenSEAL context uses BFV with polynomial degree 8,192 and plaintext modulus 1,769,473. TenSEAL decodes signed integers. The weekly cap of 700,000 is below half the modulus, so even a week at the cap decodes to a positive value without wraparound.
- BFV performs exact integer addition here. The Client App divides by the number of logged days after decrypting. CKKS can represent approximate real numbers and can multiply by a reciprocal when an approximate encrypted average is needed.
- Each signed upload binds the user ID, key version, date, nonce, and ciphertext digest. Ed25519 lets the Cloud Server verify the signature with a public key. Database constraints reject duplicate dates and nonce replays for a user.
- The Client App stores the BFV secret context and signing private key in an AES-256-GCM encrypted bundle. It derives the wrapping key from the separate passphrase with scrypt and a fresh salt. Login passwords are hashed with Argon2id. The Client App unlocks a bundle for the current request using the supplied passphrase.
- When a week spans a rotation, the Cloud Server adds ciphertexts separately under each key. The Client App decrypts and combines the subtotals. Retired and revoked versions can still decrypt historical data. Losing the wrapping passphrase makes those entries unrecoverable.
- The Client App and its host are trusted with plaintext and unlocked keys. The Cloud Server sees dates, account identifiers, key versions, and ciphertexts. The model assumes the Cloud Server follows the aggregation protocol. Upload signatures protect the upload path. Verifying an intentionally dishonest aggregation or proving the plaintext range to the server would require a separate protocol.
- The optional local packed mode uses a Galois rotation and sum. Its public context is much larger than the daily-addition context, so the HTTP routes use daily additions. The HTTP formats cap seven encrypted subtotals below Vercel's default 4.5 MB response limit.

## Architecture

```mermaid
flowchart LR
    B["Browser"] <-->|HTTPS| A["Trusted Client App"]
    A <-->|Signed ciphertext and encrypted sum| C["Cloud Server"]
    A --> D[("Client PostgreSQL")]
    C --> E[("Cloud PostgreSQL")]
```

The client database stores accounts, sessions, and encrypted key bundles. The cloud database stores public BFV contexts and signed ciphertexts.

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Client App
    participant C as Cloud Server
    B->>A: Step count and passphrase
    A->>A: Unlock, encrypt and sign
    A->>C: Signed ciphertext
    C-->>A: Upload receipt
    B->>A: Request weekly ciphertext
    A->>C: Request encrypted sum
    C->>C: Homomorphic addition
    C-->>A: Encrypted subtotal
    A-->>B: Ciphertext preview
    B->>A: Decrypt request and passphrase
    A->>C: Retrieve current encrypted sum
    C-->>A: Encrypted subtotal
    A->>A: Decrypt and divide by logged days
    A-->>B: Total and average
```

## Benchmarks

See [benchmark tables](benchmarks/RESULTS.md), [raw CSV](benchmarks/results.csv) and [environment](benchmarks/environment.json).

```bash
python -m benchmarks.run --repetitions 5
```

![BFV aggregation and context-size comparison](benchmarks/benchmark_comparison.png)

The optional plot script can be rerun with matplotlib installed in a local development environment.

## GitHub and deployment

Use [the step-by-step deployment guide](docs/DEPLOYMENT.md). The Vercel project roots are `deploy/vercel/cloud` and `deploy/vercel/client`. PostgreSQL and secure cookies are required in hosted production. Dockerfiles support Render and Railway as alternatives.

GitHub Actions runs pytest on both SQLite and PostgreSQL 16. Use `python scripts/prepare_vercel.py --check` to verify the generated deployment code before pushing.

## Demonstration screenshots

Capture these from your own running or hosted app for the final report.

| Screen | Show |
|---|---|
| Overview | Registration and account session |
| Daily entry | Successful encrypted submission and ciphertext preview |
| Weekly activity | Encrypted sum followed by the decrypted total and average |
| Key management | Key rotation and historical decryption |
| Attack Lab | Results from the seven sample exercises |
| Deployment | Actual Client App URL and GitHub Actions results |

## Source layout

| Path | Contents |
|---|---|
| `common/` | BFV addition, wire models, database and HTTP setup |
| `client_app/` | Account and session endpoints, key custody, encryption and decryption |
| `cloud_server/` | Public keys, signed encrypted uploads, and encrypted aggregation |
| `client_app/web/` | Jinja templates, responsive styles, JavaScript, and the guided walkthrough |
| `tests/` | TenSEAL, service integration, web route and deployment tests |
| `benchmarks/` | Reproducible benchmarks, CSV, figures and parameter comparisons |
| `deploy/vercel/` | Generated independent FastAPI deployment roots |
| `scripts/` | Deployment preparation and smoke-test utilities |
| `docs/` | Hosting instructions |
