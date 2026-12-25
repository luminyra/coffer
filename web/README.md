# Coffer console

The web console of [Coffer](../README.md#the-web-console): a single-page application where credential managers, signed in at [ward](https://github.com/luminyra/ward), decide what machines may do with credentials. It is a static site, built and deployed apart from Coffer.

The first page is the approvals that wait, with the whole text of each. The others are credentials, grants, invocations and the audit. Someone without a manager's role gets no further than a page that says so.

## Build

Node 24 and pnpm, which `package.json` pins:

```sh
pnpm install --frozen-lockfile
pnpm build          # dist/
pnpm lint && pnpm types:check && pnpm test
```

To look at it without Coffer or ward, `pnpm look` serves it on made-up data. The cookie `look` set to `empty`, `error`, `slow`, `denied` or `refused` shows its other states.

`pnpm test:browser` builds it and drives it on the same data in Chromium: every page in both languages, light and dark, at 1440, 1024 and 390 pixels, checked with [axe](https://github.com/dequelabs/axe-core), the dialogs, the keyboard, and that a secret stays nowhere. It needs `pnpm exec playwright install chromium` once and makes no outside request. CI does not run it.

For live reloading against a running Coffer, `COFFER_SERVER=http://127.0.0.1:8174 pnpm dev` serves the console and proxies `/v1/`. It needs a `public/config.json`, which git ignores, with `"server": "/"`, and the dev server's address registered as [below](#configure).

## Code

The look, the shell, tables, forms and dialogs, and signing in at ward, switching organizations, renewing tokens and signing out are [@luminyra/console](https://github.com/luminyra/theme/tree/main/console) and [@luminyra/theme](https://github.com/luminyra/theme), which Luminyra's consoles share. A change to one of them is made there, and `package.json` names the commit that both come from. Pages here set no colors of their own. The rest is [React](https://react.dev), [TanStack](https://tanstack.com) Router, Query and Table, [react-hook-form](https://react-hook-form.com) with [zod](https://zod.dev) and [i18next](https://www.i18next.com). Text is in `src/locales/en.json` and `zh.json`.

`src/features` holds a folder per page, `src/components` the parts pages share, and `src/lib` the API client, the queries and the logic that `pnpm test` covers. `look` has the made-up data. Four rules are worth knowing:

- **What a machine wrote is text.** Parameters and names are shown by `PlainText` and `Name` (`src/components/plain-text.tsx`), never as Markdown, HTML or links. Characters that Coffer reports in `hidden` get a mark with their code where they are, and their number is stated. `src/lib/marks.ts` finds them by the same rule as Coffer, and both are tested with `internal/action/testdata/hidden.json`. Where a text has a script written from right to left, a note says that the order may differ. Nothing is cut off or folded away before a decision.
- **An approval is for what was shown.** It carries the `digest` that came with the text on the page. When Coffer answers that the invocation changed, the page loads it again and the manager reads it again.
- **A secret is only typed.** `SecretInput` is not controlled by React, so the value is in no attribute, and it is not offered to autofill. The value is dropped from what the page keeps of the request once it is sent, and from the field as its form closes, whether that worked or not. No API returns one.
- **A change is made once.** Its idempotency key stays the same until Coffer has answered (`src/lib/idempotency.ts`), so a form sent again after the network failed repeats the first attempt. The key is kept by the open page: after a reload, look at the list first.

## In bridge

[bridge](https://github.com/luminyra/bridge), the console of all services, shows these pages too. It installs this directory from git as `coffer-console` and imports `coffer-console/embed` (`src/embed.tsx`): the whole console without its frame, and a card for its first page (`src/features/embed`). bridge signs the managers in to the app of the machines, and keeps a session there for Coffer alone. The organization is switched here through bridge (`src/lib/ward.ts`), and the one picked last holds in both consoles only where they share an origin. [Embedding a console](https://github.com/luminyra/theme/blob/main/console/README.md#embedding-a-console) says how the two fit together. `src/app.tsx` and `src/main.tsx` are of the console that stands alone.

## Configure

`config.json`, beside `index.html`, names ward, the app there and Coffer:

```json
{ "issuer": "https://auth.example.com", "client_id": "<the app of the machines>", "server": "https://coffer.example.com" }
```

- `issuer` is ward's `issuer`.
- `client_id` is the ID of the app in ward that the machines and their organizations belong to. Coffer sees only what is of the same app as the token.
- `server` is where Coffer's API is reached: an address, whose Coffer lists the console's origin in `COFFER_CORS_ORIGINS`, or `/` for the console's own origin behind one reverse proxy that passes `/v1/` on. Coffer accepts origins with HTTPS, or HTTP on loopback.
- `look_domain`, optional, is the domain above ward and the consoles of a deployment, such as `example.com`, and the same in all of them and in ward's configuration. What is picked in one console, the language, the theme color and the light or dark scheme, and the language or the scheme picked on ward's login page, are then [those of all](https://github.com/luminyra/theme/tree/main/console#one-look-in-all-of-a-deployments-consoles). Without it each console keeps its own.

Where Coffer has an `[identity]` of the platform, use the reverse proxy: it calls Coffer with a certificate of its own, and `identity.client_certs` stays `"require"`. Browsers cannot reach such a Coffer directly, and `"optional"` would let whoever has a token in without a certificate: see [the console in Coffer's README](../README.md#the-web-console).

The app in ward needs:

- the console's address, such as `https://coffer-console.example.com/`, as a redirect URI and a post-logout redirect URI;
- the console's origin among its allowed origins, for the token endpoint;
- the role `credential_admin` for the people who manage credentials in an organization.

The console is an OpenID Connect public client: the authorization code flow with PKCE, `state` and `nonce`. The tokens stay in the tab's sessionStorage, and signing out goes through ward's logout. What someone may do is decided by Coffer at every call; the console only leaves out the buttons.

## Deploy

Upload `dist/` and a `config.json` to any static host or CDN, or run the nginx image:

```sh
docker build -t coffer-console .
docker run -p 8080:80 -e WARD_ISSUER=https://auth.example.com -e COFFER_CONSOLE_APP=<the app> \
  -e COFFER_SERVER=https://coffer.example.com coffer-console
```

The image writes `config.json` from the three variables, all required, and the optional `LOOK_DOMAIN` at start and serves the console with the headers below. On another host, set them yourself:

- `Content-Security-Policy: default-src 'self'; img-src 'self' data: https://images.luminyra.dev; style-src 'self'; script-src 'self'; connect-src 'self' https://auth.example.com https://coffer.example.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, with ward's and Coffer's origins in `connect-src`;
- `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY`;
- `Cache-Control: no-cache` for `index.html`, `no-store` for `config.json`, and a long immutable lifetime for `assets/`, whose names carry their content hash.

Serve it over HTTPS: the access token travels in every request, and browsers offer the cryptography that signing in needs to secure origins alone.
