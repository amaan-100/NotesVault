# NotesVault

A free notes app for writing and drawing. Write rich text with checklists, sketch with pen, pencil or marker, and autosave to a private notebook that searches every word.

- **Live site**: <https://thenotesvault.vercel.app>
- **API**: <https://notesvault-api-9r00.onrender.com>
- **Database**: Neon Postgres (`notesvault`, Singapore) + Neon Auth (Managed Better Auth)

## What is inside

| Layer    | Stack                                                                       | Hosted on |
| -------- | --------------------------------------------------------------------------- | --------- |
| Web      | Next.js (App Router), Tailwind CSS v4, TanStack Query, TipTap, `@neon/auth` | Vercel    |
| API      | Hono on Node 24, Drizzle ORM, Zod                                           | Render    |
| Database | Postgres (Neon), Drizzle Kit migrations, `neon_auth` schema                 | Neon      |
| Shared   | `@notesvault/shared` – Zod schemas, DTO types, limits, drawing schema       | workspace |

```
.
├─ apps/
│  ├─ api/                 Hono API (notes + tags + Markdown; verifies Neon Auth sessions)
│  │  ├─ drizzle/          SQL migrations (including full-text search trigger)
│  │  ├─ src/
│  │  └─ tests/            Unit tests + integration tests against Postgres
│  └─ web/                 Next.js app
│     └─ src/
│        ├─ app/           /, /about, /changelog, /privacy, /terms, /login, /register, /app
│        └─ components/    site (marketing + mocks), auth, workspace, ui
├─ packages/shared/        Shared schemas, types and constants
├─ e2e/                    Playwright smoke test
├─ render.yaml             Render Blueprint for the API
└─ .github/workflows/ci.yml
```

### Features

- **Accounts** – email + password, with optional Google (and GitHub) sign-in via **Neon Auth** (Managed Better Auth). Users, sessions and OAuth live in the `neon_auth` schema on the same branch, so auth branches with the database. The web app proxies `/api/auth/*` to Neon Auth (first-party httpOnly cookies); the API verifies those cookies against the branch's Auth URL.
- **Editor** – TipTap rich text: headings, bold/italic/underline/strike, inline code, code blocks, quotes, links, bullet/numbered lists and interactive checklists.
- **Draw mode** – pen, pencil, marker and object eraser, ten inks plus a custom colour, brush size, undo/redo/clear. Drawings are stored as vector strokes (normalised points), not PNGs, so they stay sharp and editable.
- **Search** – Postgres full-text search over titles, body text and tags with a substring fallback; tag filters with live counts; sort by newest, last edited or title.
- **Pin & Trash** – pin notes to the top; deleted notes sit in Trash for 30 days, can be restored, or deleted permanently.
- **Autosave** – debounced saves (~0.9 s) with visible status, optimistic concurrency (a second tab gets a conflict banner with _Keep my version_ / _Use their version_), a local draft backup for offline/crash recovery, and keepalive flushes on tab hide.
- **Command palette & shortcuts** – `⌘/Ctrl K` palette for actions and note search, `N` new note, `/` search, `⌘/Ctrl S` save now, `?` shortcut sheet.
- **Markdown** – import `.md` files (headings, lists and checklists preserved), export a single note as `.md`, or download the whole notebook as a zip.
- **Appearance** – light, dark or system theme with no flash, responsive layout (sidebar drawer + single-pane navigation on phones).
- **Marketing site** – landing page, About, Changelog, Privacy, Terms, a styled 404 and split auth pages.

## Local development

Requirements: Node 22+ (24 recommended), pnpm via Corepack (`corepack pnpm --version`), and a Postgres database (Neon free tier works).

```bash
# 1. Install dependencies
corepack pnpm install

# 2. Configure Neon Auth on your Neon branch
#    - Enable Auth (Console → Settings → Better Auth, or `neon neon-auth enable`)
#    - Add http://localhost:3000 as a trusted domain (localhost is allowed by default)
#    - Enable email/password and any OAuth providers you want
#    - Copy the branch Auth URL and generate a cookie secret

# 3. Configure the environment
cp .env.example .env            # DATABASE_URL, DATABASE_URL_UNPOOLED, NEON_AUTH_BASE_URL, WEB_ORIGIN
# also create apps/web/.env.local with NEON_AUTH_BASE_URL, NEON_AUTH_COOKIE_SECRET
# (openssl rand -base64 32), AUTH_PROVIDERS and NEXT_PUBLIC_SITE_URL

# 4. Create the tables
corepack pnpm db:migrate

# 5. Run the API (port 8787) and web app (port 3000)
corepack pnpm dev
```

Open <http://localhost:3000>. The web app proxies `/api/notes`, `/api/tags` and `/api/health` to the API via Next.js rewrites, and serves `/api/auth/*` itself with the Neon Auth handler, so session cookies stay first-party and no CORS configuration is needed in the browser.

### Environment variables

| Variable                  | Where      | Notes                                                                                                                         |
| ------------------------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `DATABASE_URL`            | API        | Neon **pooled** connection string used at runtime                                                                             |
| `DATABASE_URL_UNPOOLED`   | migrations | Neon **direct** connection string used by Drizzle Kit                                                                         |
| `NEON_AUTH_BASE_URL`      | API + Web  | Branch Auth URL from Neon (includes `/notesvault/auth`). The API calls `{url}/get-session`; the web app proxies `/api/auth/*` |
| `NEON_AUTH_COOKIE_SECRET` | Web        | 32+ characters (`openssl rand -base64 32`); signs the web app's cached session cookie                                         |
| `WEB_ORIGIN`              | API        | Public origin of the web app; used for CORS                                                                                   |
| `PORT` / `API_PORT`       | API        | Defaults to `8787`; Render sets `PORT` automatically                                                                          |
| `API_ORIGIN`              | Web        | Server-side target of the API rewrites (`/api/notes`, `/api/tags`, `/api/health`). Defaults to `http://localhost:8787`        |
| `NEXT_PUBLIC_SITE_URL`    | Web        | Canonical site URL used for metadata / Open Graph                                                                             |
| `AUTH_PROVIDERS`          | Web        | Comma-separated providers enabled on the Neon Auth branch (e.g. `google`); only controls which sign-in buttons render         |

### OAuth setup (Neon Auth)

Social providers are configured on the Neon Auth branch (Console → Settings → Better Auth → OAuth providers, or `neon neon-auth`), not in this repo's env. The only value the app needs is `AUTH_PROVIDERS` so the sign-in UI shows the matching buttons.

- **Google** – Google Cloud Console → APIs & Services → Credentials → OAuth client ID (Web application):
  - Authorised JavaScript origin: `https://<your-web-origin>`
  - Authorised redirect URI: `{NEON_AUTH_BASE_URL}/callback/google`
    (e.g. `https://ep-xxx.neonauth.region.aws.neon.tech/notesvault/auth/callback/google`)
  - Add the client ID/secret to Neon Auth's Google provider. For local development `http://localhost:3000` is trusted by default; you can also use Neon's shared Google credentials while developing.
- **GitHub** – GitHub → Settings → Developer settings → OAuth Apps → New OAuth App, callback `{NEON_AUTH_BASE_URL}/callback/github`; add it in Neon Auth, then add `github` to `AUTH_PROVIDERS`.

Production checklist for Neon Auth: add the production origin as a trusted domain, use your own OAuth credentials, set the application name to `NotesVault`, and configure a custom SMTP provider if you need reliable delivery or verification links (shared SMTP `auth@mail.myneon.app` is fine at small scale).

## Scripts

| Command                 | What it does                                                                                        |
| ----------------------- | --------------------------------------------------------------------------------------------------- |
| `pnpm dev`              | API + web dev servers with hot reload                                                               |
| `pnpm build`            | Build the API bundle and the Next.js app                                                            |
| `pnpm lint`             | Biome checks (lint + formatting)                                                                    |
| `pnpm format`           | Biome auto-fix                                                                                      |
| `pnpm typecheck`        | TypeScript across all workspace packages                                                            |
| `pnpm test`             | Unit tests (shared schemas + API sanitisation/Markdown)                                             |
| `pnpm test:integration` | API tests against the real database in `.env` (auth, notes, search…)                                |
| `pnpm test:e2e`         | Playwright smoke test (needs a database; uses installed Chrome by default via `PLAYWRIGHT_CHANNEL`) |
| `pnpm db:generate`      | Generate a Drizzle migration from the schema                                                        |
| `pnpm db:migrate`       | Apply migrations (uses `DATABASE_URL_UNPOOLED`)                                                     |

## Data model

- `neon_auth.*` – managed by Neon Auth (users, sessions, accounts, JWKS). Don't edit these tables by hand.
- `notes`
  - `id` uuid, `user_id` text = Neon Auth user id (no local FK; auth lives in the `neon_auth` schema)
  - `title`, `content_html` (sanitised allow-list on every write), `content_text` (plain text for search/excerpts)
  - `drawing` jsonb (`{ version: 1, strokes: [{ tool, color, size, points: [[x, y, pressure?]] }] }`, points normalised 0..1)
  - `tags` text[] with a GIN index
  - `pinned`, `trashed_at`, `version` (optimistic concurrency), `created_at`, `updated_at`
  - `search_vector` tsvector maintained by a `BEFORE INSERT OR UPDATE` trigger and indexed with GIN
- Trashed notes older than 30 days are purged opportunistically whenever the owner lists notes.

### Limits enforced by the API

- title 200 chars, content HTML 400 KB, drawing ≤ 1,500 strokes / 4,000 points each / ~600 KB, 20 tags × 30 chars
- request body 3 MB; Markdown import batches of up to 5 files, 300 KB per file
- API error shape: `{ "error": { "code", "message", "details"? } }`; notes DTOs are defined in `@notesvault/shared`

## Deployment

The stack is designed for free tiers: **Vercel** (web) + **Render** (API) + **Neon** (Postgres).

### 1. Neon

1. Create a project (the current one uses `aws-ap-southeast-1` / Singapore to match Render).
2. Copy the **pooled** connection string into `DATABASE_URL` and the **direct** one into `DATABASE_URL_UNPOOLED`.
3. Enable **Neon Auth** on the production branch (Console → Settings → Better Auth, or `neon neon-auth enable`). Copy the branch Auth URL into `NEON_AUTH_BASE_URL` for both Render and Vercel, add the production origin as a trusted domain, and configure OAuth providers there.
4. Apply migrations to the production branch from your machine:

   ```bash
   DATABASE_URL_UNPOOLED="postgresql://…direct…" DATABASE_URL="postgresql://…pooler…" corepack pnpm db:migrate
   ```

   Neon Free: 1 GB storage per project, scale-to-zero after 5 minutes idle (resumes in ms), no inactivity pausing, and Auth included (up to 60k MAU). Use the `-pooler` host at runtime and the direct host for migrations. Managed Auth requires an AWS region and a project without IP Allow or Private Networking.

### 2. Render (API)

`render.yaml` is a Blueprint for the web service (free plan, Singapore, health check `/api/health`):

- Build: `npm i -g pnpm@12.30.1 && pnpm install --frozen-lockfile && pnpm --filter @notesvault/api build`
- Start: `node apps/api/dist/index.js`
- Set `DATABASE_URL` (pooled), `NEON_AUTH_BASE_URL` and `WEB_ORIGIN` (your Vercel production URL) in the Render dashboard.
- Render Free spins the service down after 15 minutes without traffic; the next request takes ~15–60 s to wake. The web app handles this with a _"Waking up the server"_ state and a retry button instead of a dead screen.
- Auth emails are sent by Neon Auth, not Render, so the SMTP port restriction does not apply.

### 3. Vercel (web)

- Import the repository, set **Root Directory** to `apps/web`, framework Next.js.
- Environment variables:
  - `API_ORIGIN` = `https://<your-render-service>.onrender.com` (server-side rewrite target — rebuild after changing it because rewrites are baked at build time)
  - `NEON_AUTH_BASE_URL` = the branch Auth URL (same value as Render)
  - `NEON_AUTH_COOKIE_SECRET` = 32+ random characters (`openssl rand -base64 32`)
  - `NEXT_PUBLIC_SITE_URL` = `https://thenotesvault.vercel.app`
  - `AUTH_PROVIDERS` = e.g. `google` (must match the providers enabled on the Neon Auth branch)
- Deploy. The browser only talks to the Vercel origin; `/api/notes`, `/api/tags` and `/api/health` are rewritten to Render, and `/api/auth/*` is handled by the Next.js Neon Auth route handler. Session cookies stay first-party (no CORS, works in Safari/Chrome).

After both are live, make sure Render's `WEB_ORIGIN` and Neon Auth's trusted domains include the production URL, and that the Google/GitHub OAuth redirect URIs use `{NEON_AUTH_BASE_URL}/callback/<provider>`.

## Known limitations

- Neon Auth supports password reset and email verification, but the NotesVault UI doesn't expose those flows yet (OAuth or keeping your password safe is the current path). Links require a custom SMTP provider; the shared `auth@mail.myneon.app` sender is used for now.
- Account deletion is manual: export notes, then contact the maintainer (see the Privacy page).
- The free Render tier sleeps after 15 minutes of inactivity, so the first request of a session can be slow.
- Search uses Postgres `english` full-text search plus substring fallback; other languages are not stemmed.
- No realtime collaboration between tabs — conflicts are surfaced instead of merged.

## License

MIT — see [LICENSE](LICENSE).
