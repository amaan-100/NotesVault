<p align="center">
  <img src="docs/assets/banner.png" alt="NotesVault — a quiet place to write, sketch and remember" />
</p>

<p align="center">
  <a href="https://thenotesvault.vercel.app"><img src="https://img.shields.io/badge/live-thenotesvault.vercel.app-1f4b99?style=flat-square" alt="Live site" /></a>
  <a href="https://github.com/amaan-100/NotesVault/actions/workflows/ci.yml"><img src="https://github.com/amaan-100/NotesVault/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2e6a4e?style=flat-square" alt="MIT license" /></a>
  <img src="https://img.shields.io/badge/stack-Next.js%2016%20%C2%B7%20Hono%20%C2%B7%20Neon-1a1815?style=flat-square" alt="Stack: Next.js 16, Hono, Neon" />
</p>

<h3 align="center">A quiet place to write, sketch and remember.</h3>

<p align="center">
  NotesVault is a free notes app for rich text and hand-drawn thinking — with autosave,<br/>
  full-text search, checklists, vector drawing and two kinds of eraser.
</p>

<p align="center">
  <a href="https://thenotesvault.vercel.app"><strong>Open the app</strong></a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#run-locally">Run locally</a> &nbsp;·&nbsp;
  <a href="#deployment">Deployment</a>
</p>

## Demo

<p align="center">
  <img src="docs/assets/demo.gif" alt="Demo: creating a note, drawing a circle that snaps clean, erasing part of a line with the area eraser, removing a whole line, and undoing" />
</p>

<p align="center"><sub>New note → autosave → hold to snap a wobbly circle → area eraser splits a line → whole-line eraser → undo.</sub></p>

## Highlights

- **Write properly** — a TipTap editor with headings, bold/italic/underline/strike, inline code, code blocks, quotes, links, bullet and numbered lists, interactive checklists and an adaptive formatting toolbar (core marks + More menu when the pane is narrow, full toolbar when wide).
- **Draw the thought** — pen, pencil and marker with pressure-tapered ink, a clean two-row palette (quick colours, full palette and custom colour wheel in a picker, brush size, paper styles, snap shapes), a drag-out **Shapes** tool (rectangles, circles, polygons, stars, hearts, check marks, speech bubbles, brackets and single-stroke arrows), a **Select** tool to move, resize, duplicate, reorder or delete strokes and grouped shapes, contextual eraser controls, zoom and pan for long sketches, undo/redo and vector strokes that stay sharp at any size.
- **Hold to snap shapes** — pause at the end of a stroke and it snaps into a clean line, rectangle, square, circle, ellipse, triangle, diamond, star or arrow. Ink adapts automatically to light and dark themes.
- **Two erasers, like a good notes app** — _Area_ erases only the ink under the eraser, splitting strokes into the pieces that remain (pen pressure preserved). _Whole line_ removes the whole line you touch. A ring shows the eraser size.
- **Find anything** — Postgres full-text search over titles, bodies and tags with a substring fallback, tag filters with live counts, and sort by newest, last edited or title.
- **Never lose a thought** — debounced autosave with a visible status, optimistic concurrency (conflicts show a pick-a-version banner), a local draft backup for crashes/offline use, and keepalive flushes on tab hide.
- **Keep it tidy** — pin notes, 30-day Trash with restore, compact tags with an Add tags / Edit button, Markdown import, single-note `.md` export and a zip export of the whole notebook, drawings included as PNG + JSON.
- **Drawings leave too** — download any drawing as a PNG straight from Draw mode; the whole-notebook zip adds every drawing under `drawings/` as PNG and vector JSON.
- **Make it yours** — open **Account settings** to pick one of ten ink-stamp profile pictures (or keep your initials), change your display name and password, and manage your data. Changing your password can sign out your other devices.
- **Leave cleanly** — delete your account and all data from Account settings. NotesVault prompts you to download everything first, then schedules deletion with a 7-day grace period you can cancel any time before it ends.
- **Expand the note** — smoothly hide the sidebar and notes list for a focused, wider writing and drawing canvas with the expand button in the note header or `⌘/Ctrl ⇧ E`; press `Esc` to return.
- **Fast in and out** — command palette (`⌘/Ctrl K`), `N` for a new note, `/` for search, `⌘/Ctrl S` to save, `⌘/Ctrl ⇧ E` to expand or exit the note, `?` for shortcuts.
- **Real accounts** — email & password plus Google sign-in through **Neon Auth** (managed Better Auth), with a self-serve “Forgot password?” link that emails a one-hour reset link. Verify your email and connect Google from Account settings to use both on one notebook. Session cookies stay first-party behind the Vercel origin.
- **Made for phones too** — light, dark or system theme with no flash, a responsive layout with a drawer and single-pane note transitions that slide in and out, and motion that respects reduced-motion settings.

## Screenshots

### The workspace

<p align="center">
  <img src="docs/assets/app-light.png" alt="NotesVault workspace in light theme: sidebar, notes list and a rich-text note" />
</p>

### Draw mode and eraser modes

<p align="center">
  <img src="docs/assets/draw.png" alt="Draw mode with a pen, colour swatches, brush size, snap shapes and a hand-drawn bicycle sketch" width="49%" />
  <img src="docs/assets/eraser-modes.png" alt="Eraser selected with Area and Whole line modes and the eraser ring on the canvas" width="49%" />
</p>

### Light, dark and on a phone

<p align="center">
  <img src="docs/assets/app-dark.png" alt="NotesVault workspace in dark theme" width="64%" />
  <img src="docs/assets/mobile.png" alt="NotesVault on a phone showing a checklist note" width="19%" />
</p>

### Landing page and sign-in

<p align="center">
  <img src="docs/assets/landing.png" alt="NotesVault landing page" width="49%" />
  <img src="docs/assets/login.png" alt="NotesVault sign-in page with a hand-drawn bicycle sketch" width="49%" />
</p>

## Architecture

```mermaid
flowchart TB
  browser["Browser<br/>Laptop & phone"]

  subgraph vercel["Vercel · Next.js 16"]
    direction LR
    web["Web app<br/>App Router · TipTap · draw canvas"]
    routes["Server routes<br/>/api/auth/* proxy · /api/config · rewrites"]
  end

  subgraph render["Render · Hono API"]
    api["Notes · tags · search · Markdown<br/>Drizzle ORM · Zod"]
  end

  subgraph neon["Neon · one branch"]
    direction LR
    auth["Neon Auth<br/>Managed Better Auth · sessions"]
    db[("Neon Postgres<br/>public.notes · neon_auth schema")]
  end

  google["Google OAuth"]

  browser -->|"HTTPS · cookies"| web
  browser -->|"/api/*"| routes
  routes -->|"/api/auth/*"| auth
  routes -->|"/api/notes · /api/tags · /api/account"| api
  auth -->|"OAuth"| google
  api -.->|"verify cookie · GET /get-session"| auth
  api -->|"pooled SQL"| db
  auth -->|"neon_auth schema"| db
```

<sub>Prefer a designed version? [Open the hand-drawn architecture diagram](docs/assets/architecture.png).</sub>

Everything a browser sees comes from one origin, `thenotesvault.vercel.app`:

1. **Browser → Vercel.** Next.js App Router serves the marketing pages, auth pages and the workspace. Session cookies are set on the Vercel origin, so they stay first-party (no CORS, works in Safari and Chrome).
2. **Vercel → Neon Auth.** `/api/auth/*` is a Next.js route handler using [`@neon/auth`](https://www.npmjs.com/package/@neon/auth) (`createNeonAuth`), which proxies auth requests to the branch's Auth URL and caches session data in a signed cookie. `/api/config` simply reports which social buttons are enabled via `AUTH_PROVIDERS`.
3. **Vercel → Render.** `/api/notes`, `/api/tags`, `/api/account` and `/api/health` are rewritten to the Hono API on Render. The browser never talks to Render directly.
4. **Render → Neon Auth → Neon.** Hono verifies the forwarded session cookie with Neon Auth's `GET /get-session`, then reads and writes notes through Drizzle ORM over Neon's pooled connection. A `notes.user_id` column stores the Neon Auth user id.
5. **Neon Auth lives in the same database.** Users, sessions and OAuth accounts sit in the `neon_auth` schema on the same Neon branch, so auth data branches with the database and the API needs no auth tables of its own.
6. **Notes stay in `public.notes`.** Full-text search is powered by a `tsvector` column maintained by a trigger and a GIN index; drawings are stored as compact JSON vector strokes.

### Stack

| Layer   | Built with                                                                                              |
| ------- | ------------------------------------------------------------------------------------------------------- |
| Web     | Next.js 16 (App Router, Turbopack), React 19, Tailwind CSS v4, TanStack Query 5, TipTap 3, `@neon/auth` |
| API     | Hono 5 on Node 24, Drizzle ORM, Zod, `sanitize-html`, `marked` / `turndown`                             |
| Data    | Neon Postgres (Lakebase): `public.notes` + Neon Auth's `neon_auth` schema, full-text search, branching  |
| Auth    | Neon Auth (managed Better Auth) with email/password and Google OAuth                                    |
| Shared  | `@notesvault/shared`: Zod schemas, DTO types, limits and drawing schema                                 |
| Tooling | pnpm workspaces, Biome, Vitest, Playwright, tsup, Drizzle Kit, GitHub Actions                           |
| Hosting | Vercel (web), Render (API, free tier), Neon (Postgres + Auth, free tier)                                |

### Project structure

```text
.
├─ apps/
│  ├─ api/                    Hono API (notes + tags + Markdown; verifies Neon Auth sessions)
│  │  ├─ drizzle/             SQL migrations (search trigger, Neon Auth cutover)
│  │  ├─ src/
│  │  │  ├─ db/               Drizzle client and schema
│  │  │  ├─ lib/              sanitising, Markdown, serialising, HTTP errors
│  │  │  ├─ middleware/       cookie → Neon Auth session check (+ due deletion purge)
│  │  │  └─ routes/           notes, tags, account deletion, maintenance purge
│  │  └─ tests/               unit + integration tests
│  └─ web/                    Next.js app
│     └─ src/
│        ├─ app/              /, /about, /changelog, /privacy, /terms, /login, /register, /app
│        │  └─ api/           Neon Auth proxy (/api/auth/[...path]) and /api/config
│        ├─ components/       site, auth, workspace (editor, draw canvas, sidebar), ui
│        └─ lib/              API client, drawing renderer + eraser, shape recogniser, theme
├─ packages/shared/           Schemas, types and constants shared by web + API
├─ docs/assets/               README banner, screenshots, GIF and architecture diagram
├─ e2e/                       Playwright smoke test
├─ render.yaml                Render Blueprint for the API
└─ .github/workflows/ci.yml   lint · typecheck · test · build
```

## Run locally

**Requirements:** Node 24 (Node 22+ works), pnpm 12 via Corepack, and a free [Neon](https://neon.tech) project. A Google OAuth client is optional.

```bash
# 1. Install dependencies
corepack pnpm install

# 2. Set up Neon
#    - create a project and copy the pooled + direct connection strings
#    - enable Neon Auth on the branch, copy its Auth URL, and add
#      http://localhost:3000 as a trusted domain (localhost is enabled by default)

# 3. Configure env
cp .env.example .env
#    root .env:            DATABASE_URL, DATABASE_URL_UNPOOLED, NEON_AUTH_BASE_URL, WEB_ORIGIN
#    apps/web/.env.local:  API_ORIGIN, NEXT_PUBLIC_SITE_URL, NEON_AUTH_BASE_URL,
#                          NEON_AUTH_COOKIE_SECRET (openssl rand -base64 32), AUTH_PROVIDERS

# 4. Create the tables
corepack pnpm db:migrate

# 5. Run the API (port 8787) and the web app (port 3000)
corepack pnpm dev
```

Open <http://localhost:3000>.

### Environment variables

| Variable                  | Where      | Notes                                                                                                                                                |
| ------------------------- | ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DATABASE_URL`            | API        | Neon **pooled** connection string used at runtime                                                                                                    |
| `DATABASE_URL_UNPOOLED`   | migrations | Neon **direct** connection string used by Drizzle Kit                                                                                                |
| `NEON_AUTH_BASE_URL`      | API + Web  | Branch Auth URL (includes the `/notesvault/auth` path). The API calls `{url}/get-session`; the web app proxies auth                                  |
| `NEON_AUTH_COOKIE_SECRET` | Web        | 32+ characters (`openssl rand -base64 32`) used to sign the web app's cached session cookie                                                          |
| `WEB_ORIGIN`              | API        | Public origin of the web app; used for CORS                                                                                                          |
| `API_ORIGIN`              | Web        | Server-side target of the API rewrites (`/api/notes`, `/api/tags`, `/api/account`, `/api/health`). Defaults to `http://localhost:8787`               |
| `NEXT_PUBLIC_SITE_URL`    | Web        | Canonical site URL for metadata / Open Graph                                                                                                         |
| `AUTH_PROVIDERS`          | Web        | Comma-separated providers enabled on the Neon Auth branch, e.g. `google`. Controls which sign-in buttons render                                      |
| `CRON_SECRET`             | API + Web  | 32+ characters; shared between Vercel Cron (`/api/cron/purge`) and Render (`POST /api/maintenance/purge`, `x-cron-secret`) to run due account purges |
| `PORT`                    | API        | Defaults to `8787`; Render sets `PORT` automatically                                                                                                 |

### OAuth with Neon Auth

Social providers are configured on the Neon Auth branch, not in this repo's env — the app only needs `AUTH_PROVIDERS` so the UI shows matching buttons.

1. In **Google Cloud Console → Credentials**, create (or reuse) an OAuth client of type _Web application_.
2. Add the authorised redirect URI `{NEON_AUTH_BASE_URL}/callback/google` — for example
   `https://ep-xxx.neonauth.region.aws.neon.tech/notesvault/auth/callback/google` — and the JavaScript origins where the UI runs.
3. In the **Neon Console → Settings → Auth → OAuth providers**, add Google with your Client ID and Client secret. Neon's shared Google credentials are fine while developing, but use your own before launch.
4. Set `AUTH_PROVIDERS=google` on the web app and the Google button appears.

For GitHub sign-in later: create an OAuth App with callback `{NEON_AUTH_BASE_URL}/callback/github`, add it in Neon Auth and set `AUTH_PROVIDERS=google,github`.

## Scripts

| Command                 | What it does                                                                       |
| ----------------------- | ---------------------------------------------------------------------------------- |
| `pnpm dev`              | API + web dev servers with hot reload (ports 8787 and 3000)                        |
| `pnpm build`            | Build the API bundle and the Next.js app                                           |
| `pnpm lint`             | Biome checks (lint + formatting)                                                   |
| `pnpm format`           | Biome auto-fix                                                                     |
| `pnpm typecheck`        | TypeScript across all workspace packages                                           |
| `pnpm test`             | Unit tests (drawing + shape recogniser, sanitising/Markdown, shared schemas)       |
| `pnpm test:integration` | API integration tests against the real database + Neon Auth branch from `.env`     |
| `pnpm test:e2e`         | Playwright smoke test against a running app (`E2E_BASE_URL=http://localhost:3000`) |
| `pnpm db:generate`      | Generate a Drizzle migration from the schema                                       |
| `pnpm db:migrate`       | Apply migrations (uses `DATABASE_URL_UNPOOLED`)                                    |

## Testing & CI

- **Unit tests** cover the drawing eraser geometry (area clipping, whole-line hits, aspect scaling, pressure), shape recognition, HTML sanitising, Markdown round-trips and shared schemas.
- **Integration tests** sign up a throwaway Neon Auth user, forward its session cookie to the Hono app, then exercise notes, search, tags, autosave conflicts, drawings, import/export, Trash, sign-out, scheduled/cancelled account deletion and the grace-period purge against the real database.
- **E2E** registers in a real browser, writes a note, draws, reloads and checks persistence, search and Trash.
- **GitHub Actions** runs `pnpm lint`, `pnpm typecheck`, `pnpm test` and `pnpm build` on every push and pull request. Builds need no runtime secrets: the Neon Auth server instance is created lazily on the first auth request.

## Deployment

The stack is designed around free tiers: **Vercel** (web) + **Render** (API) + **Neon** (Postgres + Auth).

### 1. Neon

1. Create a project in an AWS region near your users (this one uses `aws-ap-southeast-1` / Singapore, matching Render) — Managed Auth requires AWS and no IP allow-list or private networking.
2. Copy the **pooled** connection string into `DATABASE_URL` and the **direct** one into `DATABASE_URL_UNPOOLED`.
3. Enable **Neon Auth** on the production branch, add your production origin as a trusted domain, set the application name, and configure OAuth providers.
4. Apply migrations from your machine:

   ```bash
   DATABASE_URL_UNPOOLED="postgresql://…direct…" DATABASE_URL="postgresql://…pooler…" corepack pnpm db:migrate
   ```

   Neon Free gives 1 GB storage, scale-to-zero after 5 minutes idle (resumes in milliseconds), no inactivity pausing and Auth for up to 60k MAU.

### 2. Render (API)

`render.yaml` is a Blueprint for the web service (free plan, Singapore, health check `/api/health`):

- **Build:** `npm i -g pnpm@12.30.1 && pnpm install --frozen-lockfile && pnpm --filter @notesvault/api build`
- **Start:** `node apps/api/dist/index.js`
- **Env:** `DATABASE_URL` (pooled), `NEON_AUTH_BASE_URL`, `WEB_ORIGIN` (your Vercel production origin), `CRON_SECRET` (same value as Vercel).
- Render Free spins down after 15 minutes without traffic; the first request can take ~15–60 s to wake. The web app shows a _"Waking up the server"_ state with a retry instead of a dead screen.
- Auth emails are sent by Neon Auth, not Render, so Render's SMTP restrictions do not apply.

### 3. Vercel (web)

- Import the repository with **Root Directory** set to `apps/web` (Next.js).
- Environment variables:
  - `API_ORIGIN` = `https://<your-render-service>.onrender.com`
  - `NEON_AUTH_BASE_URL` = the branch Auth URL (same as Render)
  - `NEON_AUTH_COOKIE_SECRET` = 32+ random characters
  - `NEXT_PUBLIC_SITE_URL` = `https://thenotesvault.vercel.app`
  - `AUTH_PROVIDERS` = `google` (must match the providers enabled in Neon Auth)
  - `CRON_SECRET` = 32+ random characters (same value as Render)
- Deploy. The browser only talks to the Vercel origin; `/api/notes`, `/api/tags`, `/api/account` and `/api/health` are rewritten to Render, and `/api/auth/*`, `/api/config` and `/api/cron/purge` are handled by Next.js route handlers.
- `apps/web/vercel.json` schedules a daily Vercel Cron at 04:00 UTC to `/api/cron/purge`, which asks Render to purge any accounts whose 7-day deletion grace period has ended. Vercel sends `Authorization: Bearer CRON_SECRET` automatically when `CRON_SECRET` is set. Expired deletions are also swept opportunistically on API requests, so a missed cron run only delays the purge.

## Data model & limits

- `neon_auth.*` — managed by Neon Auth (users, sessions, accounts, JWKS). Never edited by hand.
- `public.notes`
  - `id` uuid, `user_id` text (Neon Auth user id — no local foreign key)
  - `title`, `content_html` (sanitised allow-list on every write), `content_text` (plain text for search/excerpts)
  - `drawing` jsonb (`{ version: 1, aspect?, strokes: [{ tool, color, size, points: [[x, y, pressure?]] }] }`, points normalised 0..1)
  - `tags` text[] with a GIN index; `pinned`; `trashed_at`; `version` (optimistic concurrency); timestamps
  - `search_vector` tsvector maintained by a `BEFORE INSERT OR UPDATE` trigger and indexed with GIN
- `public.account_deletions` — `user_id`, `requested_at`, `execute_after`. A row means deletion is scheduled; cancelling removes it. When `execute_after` passes, the account's notes, drawings, Neon Auth user/sessions/accounts and pending verifications are purged permanently.
- Trashed notes older than 30 days are purged opportunistically when their owner lists notes.
- Limits enforced by the API: title 200 chars, content HTML 400 KB, drawings ≤ 1,500 strokes / 4,000 points per stroke / ~600 KB, 20 tags × 30 chars, request body 3 MB, Markdown import batches of 5 files (300 KB each).
- Error shape: `{ "error": { "code", "message", "details"? } }`; DTOs and validation schemas live in `@notesvault/shared`.

## Known limitations

- Password reset and email verification are supported by Neon Auth, but NotesVault does not expose those screens yet. Neon's shared SMTP sender is used until a custom SMTP provider is configured.
- `GET /api/notes` caps at 500 notes; there is no cursor pagination yet.
- Search uses Postgres `english` full-text search plus a substring fallback; other languages are not stemmed.
- Single-note Markdown export is text only; drawings download separately (PNG from Draw mode, or PNG + JSON in the whole-notebook zip). Importing a zip or restoring drawings from JSON is not implemented yet.
- Account deletion runs after a 7-day grace period; the daily cron purges expired accounts, with opportunistic sweeps on API requests.
- The whole-line eraser removes individual edges of a snapped shape (shapes are not grouped objects yet).
- No realtime collaboration — concurrent edits are surfaced as conflicts rather than merged.
- The free Render tier sleeps after 15 minutes of inactivity, so the first request of a session can be slow.

## License

[MIT](LICENSE) © 2026 Amaan. Free to use, self-host and build on.

<p align="center"><sub>Designed and built by Amaan · <a href="https://thenotesvault.vercel.app">thenotesvault.vercel.app</a></sub></p>
