# MockPass

> **Test use only.** The mock's server signing key and the starter client keys are public, so anyone can forge tokens the mock issues. Never trust the mock issuer outside development, and never point a production app at it.

A locally runnable mock of Singpass FAPI 2.0 (`id.singpass.gov.sg/fapi`), for building and debugging a Singpass integration without SDP access. Your app runs the same flow it runs against Singpass, with PAR, PKCE, DPoP, `private_key_jwt` and encrypted tokens, and gets test users you control. It is not a replacement for the [Singpass developer docs](https://docs.developer.singpass.gov.sg), and you will still need to refer to them as the source of truth.

The mock aims to behave like the real Singpass server, quirks included, so most problems show up here before staging. It is not the real server: validate your integration on SDP staging before going live.

## Scope

| App type        | Status |
| --------------- | ------ |
| Singpass Login  | Ready  |
| Myinfo v5       | Ready  |
| Sign v3         | Later  |
| Corppass Login  | Later  |
| Myinfo Business | Later  |

|               | MockPass                                    | SDP staging                |
| ------------- | ------------------------------------------- | -------------------------- |
| Stage         | Build and debug                             | Validate before going live |
| Access needed | None (no Singpass, Corppass or SDP account) | SDP access via Corppass    |
| Data          | Test users and Myinfo data you edit         | Singpass test personas     |
| Runs offline  | Yes, including CI                           | No                         |

## Quick start

Needs Docker with the Compose v2 plugin (`docker compose`).

```sh
git clone https://github.com/singpass/mockpass.git mockpass
cd mockpass
./mockpass.sh start --config ./config
```

`--config` is the folder on your machine that holds the config file. The script creates it if it is missing and runs the mock as your user, so the mock can save there. The mock runs in the background:

| Command                       | Does                         |
| ----------------------------- | ---------------------------- |
| `./mockpass.sh logs --follow` | Follow the mock's log.       |
| `./mockpass.sh status`        | Show whether the mock is up. |
| `./mockpass.sh stop`          | Stop the mock.               |

The mock listens on `http://localhost:5156`. Point your app at the discovery document `http://localhost:5156/fapi/.well-known/openid-configuration`. The issuer is `http://localhost:5156/fapi`.

On first start with no config file, the mock writes a starter config, `mockpass.yaml` in the config folder. Its apps redirect to `http://localhost:3000/callback`. Open `http://localhost:5156/_mock/` to see their client IDs and edit them.

### Starter client keys

The starter apps share two client key pairs, so your app can complete a flow before it has keys of its own. The private halves are in [`keys/starter-client.private.jwks.json`](keys/starter-client.private.jwks.json):

| `kid`                  | Use                                              | Algorithm        |
| ---------------------- | ------------------------------------------------ | ---------------- |
| `mockpass-starter-sig` | Sign the client assertion and DPoP proofs        | `ES256`          |
| `mockpass-starter-enc` | Decrypt the ID token and the Myinfo userinfo JWE | `ECDH-ES+A256KW` |

These keys are public. Use them only with the mock, and switch to your own keys (see [Configuring an app](#configuring-an-app)) as soon as you can.

## Settings

Set these as environment variables when you run the script, for example `MOCK_AUTO_LOGIN=S1234567D ./mockpass.sh start --config ./config`.

| Variable           | Default                      | Use                                                                                                                  |
| ------------------ | ---------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `MOCK_CONFIG_FILE` | `mockpass.yaml`              | File name inside the `--config` folder, ending in `.yaml` or `.yml`.                                                 |
| `MOCK_ISSUER`      | `http://localhost:5156/fapi` | Issuer the mock advertises in discovery, tokens and redirects. Set it when your app reaches the mock by another URL. |
| `MOCK_AUTO_LOGIN`  | unset                        | Log every login in as this user, without the login page. See [Skipping the login page](#skipping-the-login-page).    |
| `MOCK_HOST`        | `127.0.0.1`                  | Host address the port is published on. See the warning below.                                                        |

To keep the config in your own repo, point the mock at it:

```sh
MOCK_CONFIG_FILE=mockpass.local.yaml ./mockpass.sh start --config ../acme-portal/test
```

Containers on the mock's compose network, `mockpass_default`, reach the mock at `http://mockpass:5156`; set `MOCK_ISSUER=http://mockpass:5156/fapi` to match.

> **Warning:** `/_mock` has no login, and it can rewrite the config and choose the next login. Keep the default `MOCK_HOST=127.0.0.1` on a laptop. Use `MOCK_HOST=0.0.0.0` only on a CI runner where your app can reach the mock only through the host.

## Configuring an app

All configuration lives in the one config file: the rules profile, the test users and the apps. The starter file starts with a `# yaml-language-server: $schema=...` comment; add it to your own file so editors with the YAML language server get completion and checks from `http://localhost:5156/_mock/schema.json` (also committed at [`schema/mockpass.schema.json`](schema/mockpass.schema.json)).

You can edit the file by hand or through `/_mock`. Both have the same effect:

- Changes take effect on the next PAR, with no restart.
- A UI save changes only the lines it needs to, so your comments and layout stay.
- The mock watches the file, so an edit in your editor shows up in the UI.
- A flow already in progress keeps the config it started with, up to the token call. `/fapi/userinfo` reads the current config: removing the app or user makes it fail, and edits to Myinfo data or the app's keys change its response.

### Top level

| Field     | Use                                                                                      |
| --------- | ---------------------------------------------------------------------------------------- |
| `profile` | `stg` (default) or `prd`. `prd` applies production rules, e.g. HTTPS-only redirect URLs. |
| `users`   | Test users who can log in.                                                               |
| `apps`    | Your apps, as you would register them in SDP.                                            |

### Apps

| Field                        | Required | Use                                                                                                                         |
| ---------------------------- | -------- | --------------------------------------------------------------------------------------------------------------------------- |
| `clientId`                   | Yes      | Exactly 32 characters: letters, digits, `_` or `-`. Unique. A new app in `/_mock/apps` gets a random one in the SDP format. |
| `appType`                    | Yes      | `login` or `myinfo`.                                                                                                        |
| `name`                       | No       | Shown on the login and consent pages.                                                                                       |
| `redirectUrls`               | Yes      | 1 to 300 HTTP or HTTPS URLs. Hosts containing `singpass`, `corppass` or `myinfo` are refused, as in SDP.                    |
| `appLaunchUrls`              | No       | App launch URLs, as in SDP.                                                                                                 |
| `jwks`                       | Yes      | Your public keys: either `endpoint` (a URL the mock fetches) or `object` (an inline JWKS).                                  |
| `scopes`                     | Yes      | Scopes the app may request, e.g. `openid`, `user.identity`, `name`, or Myinfo v5 data items.                                |
| `authenticationContextTypes` | Login    | Login apps only, e.g. `APP_AUTHENTICATION_DEFAULT`. PAR must send one of these as `authentication_context_type`.            |
| `purpose`                    | Myinfo   | Myinfo apps only: the purpose shown on the consent page, at most 350 characters.                                            |
| `assuranceLevel`             | Yes      | Minimum level the app requires: 1, 2 or 3.                                                                                  |
| `allowedAcr`                 | Yes      | Levels a request may ask for in `acr_values`: 1, 2 or 3, none lower than `assuranceLevel`.                                  |
| `authenticationMethods`      | Yes      | `qr-passkey`, `username-password`, or both.                                                                                 |
| `enabled`                    | No       | `false` makes PAR reject the app with 401 `invalid_client`. Default `true`.                                                 |
| `showConsent`                | No       | Mock-only. `false` skips the consent page for a Myinfo app. Default `true`.                                                 |

Level 3 can be selected without Singpass approval, so you can build an LoA 3 flow before you apply for it. The UI marks it with a badge.

### Users

| Field                       | Required | Use                                                                                        |
| --------------------------- | -------- | ------------------------------------------------------------------------------------------ |
| `uinfin`                    | Yes      | NRIC or FIN, e.g. `S1234567D`.                                                             |
| `uuid`                      | No       | Fixed Singpass UUID. Otherwise one is derived from `uinfin`.                               |
| `name`, `email`, `mobileno` | No       | Returned for the matching Login scopes, and in Myinfo.                                     |
| `accountType`               | No       | `foreign` for a foreign account, with `foreignId` and `foreignIdCoi` (country of issue).   |
| `myinfo`                    | No       | Myinfo v5 data for this user, merged over the built-in defaults. Unknown keys are refused. |

### Consent page

On Singpass, a Myinfo app may or may not show a consent page, depending on the app and the request. See the [Singpass developer docs](https://docs.developer.singpass.gov.sg) or contact [Singpass partner support](https://partnersupport.singpass.gov.sg/) for the details. The mock shows it for a Myinfo app whenever the request asks for Myinfo data. The user can allow or cancel, and cancel redirects to your app with the error Singpass returns. Set `showConsent: false` on the app (or untick **Show consent page** in `/_mock/apps`) to skip it, for example in tests that are not about consent. Singpass has no such setting, so keep at least one test that goes through consent.

## The `/_mock` UI

| Page                 | Use                                                                                                                                             |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `/_mock/`            | Redirects to `/_mock/apps`.                                                                                                                     |
| `/_mock/apps`        | Add and edit apps. Saves to the config file.                                                                                                    |
| `/_mock/users`       | Add and edit test users. Saves to the config file.                                                                                              |
| `/_mock/requests`    | The last 200 requests to `/fapi` and the keys endpoint, with responses, shown as sent (nothing is redacted, since all traffic is test traffic). |
| `/_mock/scenarios`   | Outage scenarios. See below.                                                                                                                    |
| `/_mock/schema.json` | JSON Schema of the config file.                                                                                                                 |

### Outage scenarios

Switch these on and off at `/_mock/scenarios`, with no restart. They reset when the mock restarts.

- **Singpass unavailable:** every `/fapi` endpoint and the keys endpoint return 503 `internal_server_error` with `Retry-After: 1`. `/_mock` stays up so you can switch it back.
- **Myinfo unavailable:** `/fapi/userinfo` for a Myinfo app that requested Myinfo data returns 502 `upstream_dependency_error`. Login apps and the rest of the flow are unaffected.

The log names the active scenario on every request it affects.

## Errors

API errors use the Singpass error body `{id, error, error_description, trace_id}` and the same status codes and `error` values as Singpass, so your error handling is exercised as it will be live. The only difference: `error_description` starts with `[mock]` and often says what to fix.

## Skipping the login page

Two hooks skip the mock's login and consent pages, so `GET /fapi/auth` redirects straight back to your app with a code. They work locally and in CI. When you log in by hand, the login page preselects the user and method you chose last time (over plain HTTP, only on `localhost`).

- **Same user for every login:** start the mock with `MOCK_AUTO_LOGIN=S1234567D`. Each login is that user with Singpass app QR (`amr: ["swk"]`), plus face verification when the flow needs level 3. If the app doesn't allow QR, the mock picks the first other method the app allows at that level. Restart the mock without it to log in by hand again.
- **A chosen user and method for the next login:** before the login starts, call

  ```sh
  curl -X POST http://localhost:5156/_mock/next-login \
    -H 'Content-Type: application/json' \
    -d '{"uinfin": "Y1234567P", "amr": ["swk", "face"]}'
  ```

  It returns 204. Only the next login uses it, for any app, and it takes priority over `MOCK_AUTO_LOGIN`. It is used up even if that login fails later. The `amr` values are `swk`, `swk-passkey`, `pwd`, `otp-sms` and `face`, in the combinations the login page offers.

If the user isn't in the config, or the method isn't allowed for the app at the level the flow needs, the mock stops at its login page and shows why, so the test fails visibly.

The next-login setting is global, so suites that use it must run serially.

## In CI

CI runs the same flow you run by hand. Use the hooks in [Skipping the login page](#skipping-the-login-page) so tests don't need to click through the login page.

## Troubleshooting

To see exactly what your app sent and what the mock returned, open `/_mock/requests`.

| Symptom                                                                  | Cause and fix                                                                                                                                                                                                                      |
| ------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The mock exits at startup with `load config`                             | The config file is invalid. The error names the field and the problem. Fix the file and start again.                                                                                                                               |
| Every request returns 500 `server_error` naming the config file          | An edit made the running config invalid. The mock keeps running; fix the file and the next request works.                                                                                                                          |
| `permission denied` writing the starter config or saving in `/_mock`     | The mock still starts, on an unsaved copy of the config. Make the `--config` folder and file writable by your user.                                                                                                                |
| PAR returns 401 `invalid_client`                                         | `client_id` is not in `apps`, or the app has `enabled: false`.                                                                                                                                                                     |
| PAR or token returns 502 `upstream_dependency_error`                     | The mock can't fetch your `jwks.endpoint`. From inside the container, `localhost` is the container itself: use `host.docker.internal` (on Linux, add `extra_hosts: ["host.docker.internal:host-gateway"]` to the compose service). |
| Token validation fails on `iss` or redirect URLs point to the wrong host | Set `MOCK_ISSUER` to the URL your app uses to reach the mock.                                                                                                                                                                      |
| A UI save says the config file changed since the form was opened         | The file was edited after the form opened, and the save was refused so neither change is lost. Reload the form and make the change again.                                                                                          |
| `MOCK_AUTO_LOGIN user ... is not in the users list`                      | Add that user to `users`, or change `MOCK_AUTO_LOGIN`.                                                                                                                                                                             |
| Unexpected 503 or 502 from every flow                                    | An outage scenario is on. Switch it off at `/_mock/scenarios`.                                                                                                                                                                     |
