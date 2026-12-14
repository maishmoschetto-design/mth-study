# mth-study

Magic Tree House Interactive Study App - a static, client-side study reader
built on the same engine as [dm-study](https://github.com/maishmoschetto-design/dm-study).

## How it works
- Vanilla HTML/CSS/JS, no build step, no server, deployed on GitHub Pages.
- Content bundles are stored encrypted under `enc/` and decrypted only in the
  browser: the password is turned into a key locally with PBKDF2-SHA256 and
  chapters, images and audio are decrypted on demand with AES-256-GCM.
- Nothing is uploaded; there is no account system and no tracking.

## Maintenance
Actively maintained by the author for daily family study use, alongside
dm-study (Dragon Masters reader) and grok-mini-demo (tiny AI API web tool).

## License
MIT for the reader code. Any book text, images or audio remain the property of
their respective rights holders and are not licensed here.
