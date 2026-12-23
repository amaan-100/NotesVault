# NotesVault

A free notes app for writing and drawing. Write rich text with checklists, sketch with pen, pencil or marker, and autosave to a private notebook that searches every word.

- **Live site**: <https://notesvault-xi.vercel.app>
- **API**: <https://notesvault-api-9r00.onrender.com>
- **Database**: Neon Postgres (`notesvault`, Singapore)

## What is inside

| Layer    | Stack                                                                 | Hosted on |
| -------- | --------------------------------------------------------------------- | --------- |
| Web      | Next.js (App Router), Tailwind CSS v4, TanStack Query, TipTap         | Vercel    |
| API      | Hono on Node 24, Better Auth, Drizzle ORM, Zod                        | Render    |
| Database | Postgres (Neon), Drizzle Kit migrations                               | Neon      |
| Shared   | `@notesvault/shared` – Zod schemas, DTO types, limits, drawing schema | workspace |

```
.
├─ apps/
│  ├─ api/                 Hono API (auth + notes + tags + Markdown)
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

- **Accounts** – email + password, with optional GitHub and Google sign-in (Better Auth). Sessions are httpOnly cookies backed by the database.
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

# 2. Configure the environment
cp .env.example .env
# fill DATABASE_URL (pooled) and DATABASE_URL_UNPOOLED (direct) from your Neon project,
# then set a secret: openssl rand -hex 32

# 3. Create the tables
corepack pnpm db:migrate

# 4. Run the API (port 8787) and web app (port 3000)
corepack pnpm dev
```

Open <http://localhost:3000>. The web app proxies `/api/*` to the API via a Next.js rewrite, so cookies stay first-party and no CORS configuration is needed in the browser.

### Environment variables

| Variable                                    | Where      | Notes                                                                                     |
| ------------------------------------------- | ---------- | ----------------------------------------------------------------------------------------- |
| `DATABASE_URL`                              | API        | Neon **pooled** connection string used at runtime                                         |
| `DATABASE_URL_UNPOOLED`                     | migrations | Neon **direct** connection string used by Drizzle Kit                                     |
| `BETTER_AUTH_SECRET`                        | API        | At least 32 characters (`openssl rand -hex 32`)                                           |
| `BETTER_AUTH_URL`                           | API        | Public origin of the web app (the origin the browser uses), e.g. `https://app.vercel.app` |
| `WEB_ORIGIN`                                | API        | Same value as `BETTER_AUTH_URL`; used for trusted origins and CORS                        |
| `PORT` / `API_PORT`                         | API        | Defaults to `8787`; Render sets `PORT` automatically                                      |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | API        | Optional. GitHub sign-in button appears only when both are set                            |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | API        | Optional. Google sign-in button appears only when both are set                            |
| `API_ORIGIN`                                | Web        | Server-side target of the `/api/*` rewrite. Defaults to `http://localhost:8787`           |
| `NEXT_PUBLIC_SITE_URL`                      | Web        | Canonical site URL used for metadata / Open Graph                                         |

### OAuth setup (optional)

Buttons stay hidden until credentials exist. Callback URLs point at the **web** origin, because OAuth goes through the Vercel proxy:

- GitHub → Settings → Developer settings → OAuth Apps → New OAuth App
  - Homepage URL: `https://<your-web-origin>`
  - Authorization callback URL: `https://<your-web-origin>/api/auth/callback/github`
- Google Cloud Console → APIs & Services → Credentials → OAuth client ID (Web application)
  - Authorised JavaScript origin: `https://<your-web-origin>`
  - Authorised redirect URI: `https://<your-web-origin>/api/auth/callback/google`

For local development use `http://localhost:3000/...` as the origin/callback. Accounts with the same email are linked automatically across trusted providers.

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

- `user`, `session`, `account`, `verification` – Better Auth tables.
- `notes`
  - `id` uuid, `user_id` → `user.id` (cascade delete)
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
3. Apply migrations to the production branch from your machine:

   ```bash
   DATABASE_URL_UNPOOLED="postgresql://…direct…" DATABASE_URL="postgresql://…pooler…" corepack pnpm db:migrate
   ```

   Neon Free: 1 GB storage per project, scale-to-zero after 5 minutes idle (resumes in ms), no inactivity pausing. Use the `-pooler` host at runtime and the direct host for migrations.

### 2. Render (API)

`render.yaml` is a Blueprint for the web service (free plan, Singapore, health check `/api/health`):

- Build: `npm i -g pnpm@12.30.1 && pnpm install --frozen-lockfile && pnpm --filter @notesvault/api build`
- Start: `node apps/api/dist/index.js`
- Set `DATABASE_URL` (pooled), `BETTER_AUTH_URL` and `WEB_ORIGIN` (your Vercel production URL) in the Render dashboard. `BETTER_AUTH_SECRET` can be generated by the Blueprint. Add OAuth credentials if you want those buttons.
- Render Free spins the service down after 15 minutes without traffic; the next request takes ~15–60 s to wake. The web app handles this with a _"Waking up the server"_ state and a retry button instead of a dead screen.
- Render cannot send email on ports 25/465/587, so password reset / verification email is intentionally deferred.

### 3. Vercel (web)

- Import the repository, set **Root Directory** to `apps/web`, framework Next.js.
- Environment variables:
  - `API_ORIGIN` = `https://<your-render-service>.onrender.com` (server-side rewrite target — rebuild after changing it because rewrites are baked at build time)
  - `NEXT_PUBLIC_SITE_URL` = `https://<your-project>.vercel.app`
- Deploy. The browser only talks to the Vercel origin; `/api/*` is rewritten to Render, which keeps auth cookies first-party (no CORS, works in Safari/Chrome).

After both are live, set the Render env vars `BETTER_AUTH_URL` and `WEB_ORIGIN` to the Vercel production URL, redeploy the API, and add the OAuth callback URLs above if you use social login.

## Known limitations

- Password reset and email verification are not implemented yet (OAuth or keeping your password safe is the current path).
- Account deletion is manual: export notes, then contact the maintainer (see the Privacy page).
- The free Render tier sleeps after 15 minutes of inactivity, so the first request of a session can be slow.
- Search uses Postgres `english` full-text search plus substring fallback; other languages are not stemmed.
- No realtime collaboration between tabs — conflicts are surfaced instead of merged.

## License

MIT — see [LICENSE](LICENSE).
