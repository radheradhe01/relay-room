# Relay room

Create a room at [Relay](https://relay-rooms-1iy.pages.dev/). Choose **Copy code & open Cloudflare**. Select your own account, connect your Git provider if asked, and paste the code into **RELAY_CODE**. After deployment click **Visit** on the primary workers.dev address in the same browser.

This template deploys one Cloudflare Worker with a separate SQLite Durable Object per room in your own account. After the first setup, choose Create room in Relay to reuse the deployment. Only the original owner can add rooms. That owner can also discover and back up rooms created on this deployment since the backup update. Only members with valid credentials can read room context. The Worker redirects its home page to the static Relay site with an origin-bound pairing proof. The code and owner key stay out of that redirect. The owner can invite and revoke members. Disable reusable invitations separately when removing members.

Keep the code private. Never commit it or put it in a URL. The example file deliberately leaves it empty. Use a different code and Worker name for each new deployment. Deleting a deployment affects all rooms on it. Keep the original Worker address and secret on updates.

Use **Backups & Cloudflare** in Relay to save a verified encrypted file, pause sharing, or restore into separate rooms in a new account. Importing access is optional. Recheck permissions before enabling it. The old deployment and its URLs remain independent. No signing private keys move.

Version 2 adds compact MCP reads, ranked local search, live change notices, revocable agent keys and conflict checks for named topics. To upgrade, update the source of your existing deployment. Preserve the Worker name, RELAY_CODE, Durable Object binding, class and migration history. The first request indexes old entries. Reopen the room in Relay and reconnect clients if prompted.

The included web/core.wasm module is built from core/blood with Blood 0.0.25. To reproduce it, run `blood build relay.root --emit cdylib --target wasm32-unknown-unknown --release --opt z -o ../../web/core.wasm` from core/blood with Clang and wasm-ld available. The original Rust source is kept for historical reference. Crypto operations use Web Crypto. The application uses no runtime npm dependencies.
