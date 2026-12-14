# XTool Web

Open [Signing Studio](https://xtool-signing.onrender.com/) and sign in with the authorized GitHub account. The Pages landing page starts the same OAuth flow. Render serves the Studio and handles R2 directly, including 8 MiB multipart uploads up to 512 MiB. The standalone Worker remains separate.

Choose a saved IPA or upload a new one. Wait for storage and encrypted identity checks before entering Apple details. XTool uses private Apple APIs and third-party Anisette. A temporary native process handles sign-in and two-factor verification. Only encrypted signing identities are retained for reuse. Only free teams are offered. If provisioning needs certificate revocation the job stops.

After signing, prepare links and tap the installation link in Safari. The manifest expires after five minutes and the IPA and icon links expire after ten. Treat links as private until they expire. Personal-team over-the-air installation is experimental. A successful signing job does not establish that iOS will install or launch the app.

## Operations

Run one Render process behind HTTPS. OAuth state, sessions, the current job and opaque delivery links live in process memory. Restarts invalidate them. The owner session expires after eight hours. The backend requires the GitHub OAuth client ID and secret, R2 credentials, the signing API token, a base64-encoded 32-byte signing vault key and the native binary path. Keep the vault key stable. The OAuth callback is https://xtool-signing.onrender.com/auth/github/callback.

The container and native CI use xtool-org/xtool at 27c3022a2c029a18c3ce25915b4233caf823d6a0 with the public device initializer and certificate confirmation patch. Run Python tests with cryptography and Pillow installed. Browser tests use mocked services and Playwright Chromium and WebKit.

```sh
python3 -m unittest discover -s signing -v
node --test studio/studio.test.mjs
npx playwright test studio/browser.spec.mjs --browser chromium --browser webkit
docker build -t xtool-signing .
```

### Vault configuration

Keep the existing SIGNING_VAULT_KEY stable. Prefer 32 random bytes encoded as base64 or 64 hex characters. The service also accepts a dedicated Render secret file of the same name when the environment variable is absent, or a machine-generated 32-character ASCII secret. Supported longer random tokens (48, 64, 86, 88, 96, 128 or 256 characters) use HKDF-SHA256 with a fixed application context unless already recognized as encoded key material. Never use a password or reuse another service credential. Never change formats for a working deployment without verifying that the decoded key is identical.

### Choosing an iPhone

After Apple authentication and free team selection, the signer lists registered phones using XTool’s DeveloperAPI client. Select a phone by name and identifier suffix to continue. Studio sends a job-specific index back to the signer. A registered phone can be offline or belong to another person, so verify the selection.

If the phone is missing or Apple does not permit the lookup, enter its UDID or scan a cropped image of the identifier locally. Safari cannot read a new phone’s UDID. No configuration profile download or remote pairing is used. Free-team installation through Safari remains experimental.
