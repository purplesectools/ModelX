# Security and privacy

**What the app does**
- Runs only in your browser. The CSP blocks all network connections (`connect-src 'none'`), external scripts and inline scripts. Fonts load only from the site itself (`font-src 'self'`). The app makes no analytics or API calls.
- Stores answers, evidence references, test results and snapshots in this browser's local storage. A setting turns this off: all assessment data is removed, including snapshots and data left by earlier versions (such as v2), and nothing is saved until it's turned back on. Turning the setting on also removes data an older version writes later.
- Sanitises everything it reads (storage, files, links) against the rule set. Unknown questions, options and ids are dropped, and free text is length-limited and stripped of control characters.
- Escapes all text before inserting it into HTML. CSV cells that start with `= + - @` are prefixed to stop spreadsheet formula injection.

**Share links**
- Without a passphrase, a link is **Base64, not encryption**: anyone who sees it can read the answers. The app warns before creating one and again when one is opened.
- With a passphrase, the payload is encrypted with AES-GCM-256, using a key from PBKDF2-SHA256 (310,000 iterations) with a random salt and IV. Tampered links fail authentication.
- The app removes the link fragment from the address bar after reading it. It may still remain in browser history, chat logs or referrers wherever the link was pasted.

**Limitations**
- Local storage isn't encrypted. Anyone with access to the browser profile can read it.
- Passphrase strength is up to you. A short passphrase can be guessed offline; the minimum length is 8 characters.
- Evidence is stored as references and notes only. The app doesn't store or inspect files.
- Exports contain your answers. Handle them as you would any security assessment.

Report vulnerabilities privately to the maintainers. Don't open a public issue.
