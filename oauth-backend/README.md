# PS99 OAuth + Multi-Hop Pet Tracer Backend

Server-side OAuth 2.0 + PKCE (`S256`) handler and recursive multi-hop tracer for Pet Simulator 99 (`ps99.biggamesapi.io`), designed to pair with `/enchants/trace/`.

## Why a backend is required
BIG Games' OAuth token exchange (`POST https://db.biggames.io/oauth/token`) requires HTTP Basic Auth with `client_id:client_secret` and does not yet support browser-only public PKCE clients.

## Setup
1. Deploy this folder (e.g. Google Cloud Run, Railway, Render, or Fly.io) to get your public HTTPS URL `https://<YOUR_BACKEND>`.
2. Register a free developer app at `https://db.biggames.io/settings/developer-apps`:
   - **Redirect URI**: `https://<YOUR_BACKEND>/oauth/callback`
   - **Scopes**:
     - `player-data:pet-simulator-99:profile:read`
     - `player-data:pet-simulator-99:inventory:read`
     - `player-data:pet-simulator-99:trades:read`
     - `player-data:pet-simulator-99:booth:read`
     - `player-data:pet-simulator-99:mail:read`
3. Set environment variables on your host:
   - `BIG_GAMES_CLIENT_ID`
   - `BIG_GAMES_CLIENT_SECRET`
   - `PUBLIC_BASE_URL=https://<YOUR_BACKEND>` (optional; auto-detected from `X-Forwarded-Proto`/`Host`)
4. Paste `https://<YOUR_BACKEND>` into `/enchants/trace/` and click **Generate Friend Link**.
