# Biswa Darpan Newsroom (connected starter)

## Included
- Supabase email/password login
- Role-aware newsroom UI for `admin`, `editor`, and `reporter`
- Bilingual news creation (Bengali + English)
- Save draft and submit to editor
- Editor approve/reject and publish controls
- Category selection and breaking-news flag

## Run locally
Because the app uses JavaScript modules/CDN browser APIs, serve the folder over localhost rather than opening `index.html` as a `file://` URL.

```bash
python -m http.server 8000
```

Then open http://localhost:8000 and sign in with the Supabase Auth user created for the newsroom.

## Supabase configuration
The Supabase project URL and publishable key are configured in `index.html`. A publishable key is designed for client-side use. Never add a `sb_secret_` key or `service_role` key to browser code.

## Important limitations before production
- This is a connected starter, not a production-hardened newsroom system.
- Facebook Page publishing and push notifications are not connected yet.
- Storage upload UI is not included yet; the database accepts a cover image URL.
- The current SQL policies need a complete security review and role/workflow hardening before public launch. In particular, enforce status transitions server-side (e.g. reporter cannot self-approve/publish), add explicit grants as needed, and test with separate reporter/editor/admin accounts.
- The first Admin role was assigned directly in SQL as part of setup.
