# Fox Worlds 🦊 (cloud login version)

Folder layout (keep it exactly like this):

    netlify.toml
    package.json
    public/index.html              <- the game
    netlify/functions/api.mjs      <- accounts + cloud saves (Netlify Functions + Netlify Blobs)

## Deploy (GitHub -> Netlify)
1. Create a new GitHub repo and upload all of these files, keeping the folders.
2. On netlify.com: Add new site -> Import an existing project -> pick the repo.
   No build command needed. Publish directory: `public` (already set in netlify.toml).
3. Deploy. Open the https://....netlify.app link and register.

Netlify Blobs needs no setup: it is built into every Netlify site.

## Notes
- Accounts are stored on the server (passwords are hashed with scrypt, never stored in plain text).
- Worlds, loot and achievements sync to your account, so any phone/browser can log in.
- Log out wipes the local copy of that account from the device.
- There is no password recovery (no email). Use "Change password" while logged in.
