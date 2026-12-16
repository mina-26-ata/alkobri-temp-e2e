# ElKobri: guide for the user's own assistant (Instinct or any AI with a shell)

You were given a prompt by your user. This file has the exact steps. Everything runs on the USER'S OWN Cloudflare account (free plan). Never ask for or store the user's Cloudflare password. Never use anyone else's relay. If any step asks for payment or a card, stop and tell the user.

Facts from the user's prompt: Cloudflare email, Room ID (public identifier of the user's PC), the workers.dev subdomain `alkobri-<10 hex>`. The Windows app already points at `wss://alkobri-relay.<subdomain>.workers.dev`.

## 1. Install tools (on your machine)
```
npm install            # in the unzipped folder (Node 22+)
```

## 2. Log in to the user's Cloudflare (the user clicks Allow)
```
npx wrangler login
```
The browser opens the normal Cloudflare OAuth page. The user presses Allow. Confirm `npx wrangler whoami` shows the email from the prompt. If it shows another account, stop and ask.

## 3. Register the workers.dev subdomain
Needed so the relay URL matches what the app already uses. Register exactly the subdomain from the prompt (Workers & Pages > Overview > Subdomain, or `npx wrangler deploy` offers to register one: enter that name).
If the account already has a different subdomain, do not change it. Deploy anyway and tell the user the real relay URL; the user pastes it (as wss://...) into the app's relay field.

## 4. Deploy the relay
```
cd worker && npx wrangler deploy
```
No relay token is required. The relay only passes encrypted data and the Room ID is a random 128-bit value. The first pairing needs the user's approval on the PC.

## 5. Deploy the keeper (holds your side of the session on the user's account)
```
cd ../keeper
node gen-secrets.mjs ~/.alkobri-keeper-secrets       # writes files, prints no secret
npx wrangler secret put KEEPER_IDENTITY_JWK < ~/.alkobri-keeper-secrets/KEEPER_IDENTITY_JWK.json
npx wrangler secret put KEEPER_CMD_SECRET   < ~/.alkobri-keeper-secrets/KEEPER_CMD_SECRET.txt
npx wrangler deploy
```
Keep both secret files only in your own secret store, not in chat. Check `GET https://alkobri-keeper.<subdomain>.workers.dev/health` returns `{"ok":true,...}`.

## 6. Pair (no code needed)
The ElKobri window is open on the PC, so pairing is open. You do not ask the user to generate anything: pair with the Room ID alone.
```
export KEEPER_URL=https://alkobri-keeper.<subdomain>.workers.dev
export KEEPER_CMD_SECRET_FILE=~/.alkobri-keeper-secrets/KEEPER_CMD_SECRET.txt
node keeper/keeper-client.mjs /connect '{"roomId":"<ROOM_ID>"}'
node keeper/keeper-client.mjs /pair '{}'
```
(controller: `POST /connect {"relay":..., "roomId":"<ROOM_ID>"}` then `POST /pair {}`.)

A local approval window appears on the PC. It shows your label and a 6-digit number (SAS); tell the user the number so they can compare it with the one on the screen and press approve. This first approval is required and is done once.

Optional extra confirmation: if the user pressed "توليد رمز" and gave you a code, send it as `{"pairSecret":"<CODE>"}` (valid 5 minutes). A live code becomes a requirement until it expires, so do not generate one on the user's behalf.

## 7. Every later session
When the user says "connect to ElKobri" (اتصل بالكوبري), and the ElKobri window is open on the PC:
```
node keeper/keeper-client.mjs /connect '{"roomId":"<ROOM_ID>"}'
node keeper/keeper-client.mjs /session '{}'      # a saved pairing resumes with no new prompt while the app is open (or the window is in the tray)
```
Then use `/shot`, `/click`, `/move`, `/drag`, `/wheel`, `/key`, `/type`, `/batch`, `/state`, `/end` the same way. Renew the session about every 25 minutes while it is open. Always `/end` when you finish.

## Rules
- Only the user's PC. The first pairing needs local approval on the PC (no pairing code required; a code the user chooses to generate is extra confirmation only). After that, a saved pairing can start sessions without a new prompt while ElKobri is running and listening, including when the user has hidden it in the tray. The user can end everything at any time with the red stop bar, by stopping receiving, or by deleting the saved pairing. Tell the user whenever you connect and when you end.
- The relay has no per-client connection cap, and its host-socket lookup returns the live host socket, so a reconnect is never refused and a stale host id does not drop the session.
- Free plan only. Stop at any payment prompt.
- Keep your secrets in your own secret store. Never paste them in chat or in files you share.
- The Windows app checks `github.com/mina-26-ata/alkobri-temp-e2e` (release `wizard`) for signed updates and always asks the user first.
- The app has its own settings the user controls: start with Windows, hide on close (tray), restore defaults. You never change them for the user.
