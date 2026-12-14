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

### iPhone-only UDID lookup (experimental)

Open the Studio in Safari, choose Detect my UDID and review the optional unsigned Profile Service download. Only UDID is requested. No MDM, certificate, network or VPN payload is included. Settings sends a CMS response to the fixed HTTPS callback. The server checks message integrity and the single-use challenge. It does not authenticate the Apple certificate chain or use the identifier as proof of ownership. Only the initiating signed-in session can retrieve the value. Pending results expire in memory after eight minutes. The UDID is also sent to Apple if you separately approve provisioning and submit the signing form.

If iOS does not return automatically, switch to the original Safari tab and select Check for my UDID. Discard any remaining XTool profile in Settings. Apple can change or restrict this flow. Browser tests simulate the Settings response.
