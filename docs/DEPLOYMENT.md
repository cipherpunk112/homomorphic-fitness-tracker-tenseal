# Deploy Stride

The preferred deployment uses two Vercel projects from a single personal GitHub repository, plus two isolated managed PostgreSQL databases. The Cloud Server receives public contexts and encrypted data. The Client App holds the wrapped secret bundles and serves the website.

## 1. Push the complete repository to GitHub

Unzip the package and open a terminal in the inner `fitness-tracker` folder that contains README.md and both Dockerfiles.

At [github.com/new](https://github.com/new), create an **empty** personal repository named `privacy-preserving-fitness-tracker` (or your chosen name). Choose your desired visibility and leave GitHub's README, license and .gitignore initialization unchecked. If this is an existing repository, check its history and use the normal pull/merge process.

For a new empty repository, run these commands in PowerShell or Bash:

```bash
git init
git add .
git commit -m "Implement privacy-preserving BFV fitness tracker"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/privacy-preserving-fitness-tracker.git
git push -u origin main
```

Replace YOUR_USERNAME and the repository slug. GitHub may open a device authorization or credential-manager sign-in prompt. Confirm that the repository shows the `deploy/vercel` and `.github/workflows` directories. Open the **Actions** tab to see the two pytest jobs.

Secrets, local SQLite files, virtual environments and Vercel link files are ignored by Git. Keep actual values exclusively in hosting environment settings. The `.env.example` file is a list of variable names and dummy values.

## 2. Create the databases

A managed PostgreSQL provider such as [Neon](https://neon.com/) is suitable. Its dashboard provides connection strings. Create two independent databases with credentials scoped to their own databases, such as in two separate provider projects:

| Database | Tables | Who receives the connection string |
|---|---|---|
| Client database | Accounts, hashed sessions, encrypted key bundles and rate counters | Client App |
| Cloud database | Public contexts, verification keys, signed daily ciphertexts | Cloud Server |

Use the provider's pooled PostgreSQL connection URL with TLS enabled. For a URL such as `postgresql://USER:PASSWORD@HOST/DB?sslmode=require`, SQLAlchemy selects psycopg automatically. The apps initialize their own tables on the first request, so the database users need schema creation permission. Do not share client database credentials with the Cloud Server.

Use Python to generate one shared random service token, then paste the same value into both Vercel projects:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

## 3. Deploy the Cloud Server first

1. Open [vercel.com/new](https://vercel.com/new) and import your GitHub repository.
2. Set the project name to a unique name, for example `stride-cloud-yourname`.
3. Set Root Directory to `deploy/vercel/cloud`. Choose the FastAPI preset (or let auto-detection select it). Keep automatic dependency installation and build settings.
4. Use only source inside this root. The generated folder already contains the Cloud Server and shared modules.
5. Add the Production environment variables:

| Variable | Value |
|---|---|
| `SERVICE_TOKEN` | Random value generated above |
| `CLOUD_DATABASE_URL` | Cloud-only PostgreSQL URL |

6. Deploy. Open the production URL with `/health` appended. Expect `{"status":"ok","service":"cloud"}`. Use its stable production HTTPS URL in the next step. Ensure that the service can receive authenticated HTTP calls from the Client App. Its internal endpoints require the service token.

## 4. Deploy the Client App

Import the **same repository** a second time from Vercel's new project screen. Use a different project name, for example `stride-client-yourname`.

Set Root Directory to `deploy/vercel/client` and use FastAPI. Keep automatic installation and build settings and use source inside this root. Add these Production variables:

| Variable | Value |
|---|---|
| `SERVICE_TOKEN` | Exactly the same value as in the Cloud Server |
| `CLIENT_DATABASE_URL` | Client-only PostgreSQL URL |
| `CLOUD_BASE_URL` | Production Cloud Server HTTPS URL, without a path |
| `SECURE_COOKIES` | `true` |

Deploy and visit the production Client App URL. Its `/health` returns `{"status":"ok","service":"client"}`. This is the website URL to share for the university demonstration and topic-selection sheet.

Production settings enable HTTPS and require PostgreSQL on Vercel. The browser uses the Client App's own origin for its API calls and cookies. The Client App communicates with the Cloud Server over HTTPS using an authorization header, so no cross-origin browser API permission is needed. Both services omit CORS allow-origin headers by design.

If previews are needed, use separate preview databases and configure Preview variables independently. The production setup above is sufficient for the main-branch demonstration.

## 5. Verify the deployment

Run the following from the repository root after installing the requirements. Substitute the two real URLs.

```bash
python scripts/smoke_test.py --client-url https://YOUR-CLIENT.vercel.app --cloud-url https://YOUR-CLOUD.vercel.app
```

The check creates a uniquely named synthetic account and leaves its synthetic rows in the database. It visits the pages, uploads seven encrypted sample counts, fetches their encrypted sum, then checks the decrypted total of 46,300 and mean of 6,614.29.

Complete the manual checks as well:

- Client homepage, assets, walkthrough and Attack Lab load.
- Create an account with separate password and passphrase. Log counts for one week.
- Request an encrypted subtotal, then decrypt using the correct passphrase.
- Rotate a key and verify historical entries remain decryptable.

Record the actual public Client App URL and repository URL on the course submission sheet.

When editing canonical source files, regenerate before committing:

```bash
python scripts/prepare_vercel.py
python -m pytest -q
git add .
git commit -m "Update Stride"
git push
```

The generated deployment roots are committed to the repository so Vercel needs no parent-directory build setup. CI checks that they remain synchronized.

## Alternatives: Render and Railway

Use the same environment variables and two external databases. Both alternatives run the provided Dockerfiles from the repository root.

### Render

Create two Web Services, choose the Docker runtime, and set Dockerfile Path to `Dockerfile.cloud` and `Dockerfile.client`, respectively. Keep the repository root as Docker build context. Select Free instances if available. Set Health Check Path to `/health` on each and deploy the Cloud Server first. Copy its HTTPS URL into the Client App configuration.

Free web services can spin down when idle, so visit both health URLs before a live demo. Local SQLite data would be lost on service restarts. Use the separate managed PostgreSQL databases above.

### Railway

Create two services in a project from the repository. In the Cloud service variables set `RAILWAY_DOCKERFILE_PATH=Dockerfile.cloud`; in the Client service set `RAILWAY_DOCKERFILE_PATH=Dockerfile.client`. Add the required environment variables, configure the healthcheck path `/health`, and generate a public domain under Networking. Deploy in Cloud-then-Client order. Railway's Free plan has a small monthly resource allotment, so check resource usage during the demo.

### Compatibility and troubleshooting

- Python 3.12 and TenSEAL 0.3.16 are pinned. The deployed package expects Linux x86-64 with a compatible glibc. For an ARM development machine, use an amd64 Linux container. These Dockerfiles build from `python:3.12-slim`.
- If a Vercel build cannot install TenSEAL, review its CPU architecture and Python runtime. Use the x86-64 Docker alternative if the wheel cannot load. Avoid substituting a different scheme.
- A failed `/health` usually indicates a missing service token, invalid database URL, or missing database permissions. Review the relevant project's function logs and settings. Never paste passwords or connection strings into public issues.
- Public context registration and each daily ciphertext are sent as separate requests. Packed-mode Galois keys exceed the default Vercel body limit; packed experiments run locally only.
- If the Client App receives an error from the Cloud Server, confirm its HTTPS base URL, shared token, and cloud health. For preview protection, confirm that one project's server can call the other. Keep the trusted database isolated.
- Two independent projects may deploy in sequence on the Vercel Hobby plan. Check account limits and repository collaboration rules. For a private organization repository, Hobby may require a different repo setup or a Pro plan.

## Official references

- [FastAPI on Vercel](https://vercel.com/docs/frameworks/backend/fastapi)
- [Vercel monorepos](https://vercel.com/docs/monorepos)
- [Vercel Functions limits](https://vercel.com/docs/functions/limitations)
- [Vercel Hobby plan](https://vercel.com/docs/plans/hobby)
- [TenSEAL 0.3.16 wheels](https://pypi.org/project/tenseal/0.3.16/)
- [Render Docker](https://render.com/docs/docker) and [free tiers](https://render.com/docs/free)
- [Railway Dockerfiles](https://docs.railway.com/builds/dockerfiles) and [free plan](https://docs.railway.com/pricing/free-plan)
