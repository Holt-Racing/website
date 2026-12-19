# Shared additions service

A Cloudflare Worker that lets relatives add people, notes and photos to the
family book, and see each other's additions.

The page encrypts each addition and photo in the browser, with AES-256-GCM
under a key that exists only inside the password-protected app (its
`shared.json`). This Worker stores and returns those encrypted bytes and can
read none of them. Additions go in a D1 database, photos in a KV namespace.

## What runs where

| Thing | Name |
| --- | --- |
| Worker | `keluarga`, on the account's `workers.dev` subdomain |
| D1 database | `keluarga`, created in the APAC region |
| KV namespace | `keluarga-photos` |
| Secrets | `TOKEN` (the family key the page sends) and `ADMIN_TOKEN` (the admin key) |

The app's `shared.json` holds three values: `endpoint` (the Worker's URL),
`token` (equal to the Worker's `TOKEN`) and `key` (the AES key, 32 random bytes
in base64url). It is encrypted with the rest of the app. Never commit it, the
admin key or a Cloudflare token in plaintext.

## Deploy a change

A Cloudflare API token needs these account permissions: Workers Scripts Edit,
Workers KV Storage Edit, D1 Edit and Account Settings Read.

```sh
cd _tools/family-book/worker
npm ci
export CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ACCOUNT_ID=...
npx wrangler d1 migrations apply keluarga --remote   # only when migrations/ changed
npx wrangler deploy
```

Set or change a secret with `npx wrangler secret put ADMIN_TOKEN`. Changing
`TOKEN` also means changing `token` in `shared.json` and re-encrypting the app.
Never change `key`: every addition already stored would become unreadable.

## Test

```sh
npx wrangler dev --local --port 8787       # with TOKEN, ADMIN_TOKEN and ALLOWED_ORIGINS in .dev.vars
node test/api_test.mjs                     # 41 checks against the local Worker
TEST_ORIGIN=https://holt-racing.github.io node test/api_test.mjs <endpoint> <token> <admin key>
```

The test deletes everything it adds. Against the live Worker, relatives can
see its test entries for the few seconds it runs.
Cloudflare refuses requests that carry Python's default `User-Agent`, so set
your own in a script.

## Limits

They keep the service inside Cloudflare's free plan.

| Limit | Value |
| --- | --- |
| One addition | 64 KB of ciphertext |
| One photo | 4 MB (the page shrinks photos before sending) |
| Photos per addition | 12 |
| Additions per day | 600 |
| Photos per day | 400 |
| All photos together | 900 MB |

The free plan's 1 GB of KV storage is shared with the account's other KV
namespaces.

Only pages from `ALLOWED_ORIGINS` (in `wrangler.toml`) may call the Worker. It
already lists `https://holt.racing`, so the book keeps working if it moves to
that address.
