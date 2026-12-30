# Updating an existing Coldvault

How to move an installation you are already using onto a newer version **without setting the
app up again**. Your configuration, your database, your accounts and your stored phrases are
not touched by an update.

This applies equally whether you run Coldvault on a hosting account or locally on your own
machine with `LOCAL_MODE=1`.

---

## Which version am I running?

Sign in and open **Account security** from the header. Near the top it shows **App version**
followed by a date, for example `2026-09-08`. Compare that with the newest entry in
[CHANGELOG.md](CHANGELOG.md) to see whether there is anything to apply.

> If you see **no version line at all**, you are running the initial release from
> 2026-09-04 — the marker was added on 2026-09-06.

---

## Sign-in limit (2026-12-30)

Replace `public/auth.php` and `public/index.php` **together**: each needs the other's change.
There is no database change, no new setting and no one-off step, and nobody is signed out. Each
browser becomes a known one the next time somebody signs in with it.

---

## In-browser encryption (2026-12-07)

The browser now does all of the cryptography: your keyword and your phrase never reach the
server. It replaces `public/index.php`, `public/config.php` and `public/crypto.php`, adds
`public/cvcrypto.js`, updates `tools/parity-check.php`, and adds `tools/upgrade-status.php`.
See [CHANGELOG.md](CHANGELOG.md) for what changed and why.

| | |
|---|---|
| Database change needed? | **Yes — one new column.** Run the statement below *before* copying in the new files. |
| New setting? | **Yes, in `public/config.php`: `LEGACY_UPGRADE_ROUTE`.** It ships **off**. Turn it on only if this instance holds vaults made before this release (see below). |
| Do I have to re-enter my `APP_KEY`? | **No.** Never re-generate it — the new keyslot verifiers are bound to it. |
| One-off step? | **Yes, if you are carrying data forward:** every user opens each of their vaults once, then you switch the setting back off. |

### 1. Add the column (before deploying the files)

```sql
ALTER TABLE vault_keyslot ADD COLUMN auth_verifier VARBINARY(32) NULL DEFAULT NULL AFTER wrapped_dek;
```

Safe on its own: the previous release names every column it reads and writes, so it ignores
the new one. Take a database backup first anyway.

### 2. Deploy the files

Copy in the four files listed above. Keep your `public/config.php` edits if you made any:
the only change to it is that `VAULT_AUTO_UPGRADE` is replaced by `LEGACY_UPGRADE_ROUTE`.
(If you keep your old `config.php` as it is, the setting is simply treated as off.)

**Pending invites do not carry over.** An invite created before this release was stored under a
fingerprint the new code cannot match, so its code stops working - the person gets *"No open
invite matches that code"*. Before or after deploying, have owners cancel any invite that has
not been used yet and create a new one; unused old invites also disappear by themselves when
they expire (`INVITE_TTL_HOURS`, 72 hours by default). Shared access that was already
accepted is not affected.

### 3. Carrying vaults forward? Enable the one-time upgrade

A keyslot made before this release has no verifier, so the browser cannot prove a keyword to
it yet, and a vault from the oldest versions may still be in format 1. Both need the server
to see the keyword **once**:

1. Set `define('LEGACY_UPGRADE_ROUTE', true);` in `public/config.php`.
2. Ask every user to sign in and **open each of their vaults once**. The keyword is sent that
   one time; the keyslot is enrolled (a format-1 vault is upgraded to format 2 first); the
   phrase is **not** sent back — the browser then opens the vault the normal way. The user
   sees *"Done: from now on your keyword stays in this browser…"*.
3. Check progress — it lists, per account, what is still waiting:

   ```bash
   php tools/upgrade-status.php
   ```

4. When it reports **nothing left** (exit code 0), set `LEGACY_UPGRADE_ROUTE` back to
   `false`. From then on no request to this server can carry a keyword.

Fresh installs, and instances whose vaults were all created after this release, skip
step 3 entirely: every new keyslot is enrolled at birth.

While the setting is off, a vault that still needs the upgrade simply says so when opened —
nothing is sent. Turning it on later still works.

### 4. Optional, recommended: post-quantum TLS

Phrases and keywords no longer depend on TLS, but sign-in and your authenticator setup still
do. If your web server can offer the `X25519MLKEM768` key exchange (OpenSSL 3.5 or later, or
a front end with its own TLS stack such as Caddy), enable it, then **re-pair your
authenticator and regenerate your backup codes** in Account security. See SECURITY.md,
residual risk 11.

### If you need to go back

Restore the previous release's files **and** clear the verifiers:

```sql
UPDATE vault_keyslot SET auth_verifier = NULL;
```

The previous release changes keyslots without touching that column, so if you later came
forward again, a stale verifier would make the new release refuse a *correct* keyword. Clearing
them means everyone simply opens their vaults once more through the upgrade route.

---

## The second-review release (2026-09-08, later than the one below)

A second independent security review. It replaces `public/index.php`, `public/auth.php`,
`public/config.php` and `public/crypto.php`, updates `tools/kwcheck.php`, and adds
`tools/migrate-aad.php`.

| | |
|---|---|
| Database change needed? | **No new tables or indexes.** |
| New setting in `coldvault.env`? | **No.** |
| Do I have to re-enter my `APP_KEY`? | **No.** Never re-generate it. |
| One-off command to run? | **Yes, if this instance ever ran a build from before 2026-09-07.** See below. |

### Run the AAD migration once

Blobs written before 2026-09-07 carry a *constant* authentication context, which means such a blob
decrypts correctly in any column — so anyone able to *write* to the database could move one blob
into a different column and have it accepted. That fallback is now removed, which closes the hole
and also means any blob still written the old way **stops opening**. This moves them across:

```bash
php tools/migrate-aad.php
```

That is a **dry run**: it reports what it would change and writes nothing. Read the output, then:

```bash
php tools/migrate-aad.php --commit
```

It re-encrypts in one transaction, verifies every row opens under its new context *before*
committing, and rolls the whole thing back on any failure. Rows already migrated are skipped, so
running it twice is harmless. It prints no plaintext — only lengths.

- **If the dry run says "Nothing to do"**, this instance has no old blobs and you are finished.
- **If it reports `UNDECRYPTABLE` for any row, stop.** That means the `APP_KEY` in `coldvault.env`
  is not the key those blobs were written with. Nothing is written when any row fails. Restore the
  correct key first.

> ⚠️ Earlier guidance said stored secrets were "re-encrypted in a stronger form automatically on
> each account's next sign-in". That automatic path **no longer exists** — it only ever covered the
> authenticator secret, never the vault names or labels, and it depended on the fallback that has
> now been removed. The command above is the supported route, and it covers all four columns.

### What changed that you may notice

- The advisory note *"that keyword also opens another of your vaults"* now only appears on accounts
  with a small number of vaults. It was costing one key derivation per vault, which on a busy
  account was enough to exceed PHP's `max_execution_time` **after** the save had already been
  committed — so the change was saved but the page died. The note is advisory only.
- Sign-in may ask for the human check slightly sooner or later than before: the counter behind it
  moved off a per-account column onto a rolling one-hour window, so that it behaves identically for
  usernames that do not exist. It also means an outsider can no longer leave a permanent human
  check on someone else's sign-in form.
- Vault operations are now rate-limited by *work* as well as by failures. The limit is far above
  normal use (60 keyword operations an hour) and never fully locks.

---

## The security-review release (2026-09-08)

This release hardens authentication, transport, and denial-of-service handling. It replaces
`public/index.php`, `public/auth.php`, `public/config.php`, `public/env.php`, `public/captcha.php`,
`public/style.css`, adds **one new database table**, and adds **one index** to an existing table.

| | |
|---|---|
| Database change needed? | **Yes — one new table and one new index.** Run the statements below. (Re-applying `schema/coldvault.sql` also works *as of 2026-09-08*, when every `CREATE TABLE` gained `IF NOT EXISTS`; before that it aborted on the first table that already existed. It still only creates MISSING tables and never alters an existing one, so it is not an upgrade mechanism — the index below must be added by hand either way.) |
| New setting in `coldvault.env`? | **Optional, two.** `TRUST_FORWARDED_PROTO=1` only if TLS is terminated by a proxy in front of this app. `CANONICAL_HOST` only if you want the app itself to redirect plain HTTP to HTTPS (see below). Leave both unset for a direct-to-Apache/cPanel install. |
| Do I have to re-enter my `APP_KEY`? | **No.** Never re-generate it. Existing authenticator secrets, labels and backup codes keep working. (This entry used to say secrets were re-encrypted "automatically on each account's next sign-in". That path was removed on 2026-09-08 — see the second-review release above, which replaces it with `tools/migrate-aad.php`.) |

Apply the new table and the new index (safe to run once; the table stores no client IP):

```sql
CREATE TABLE `vault_login_throttle` (
  `username_lc` varchar(64) NOT NULL,
  `ts` datetime NOT NULL,
  KEY `k_lc_ts` (`username_lc`,`ts`),
  KEY `k_ts` (`ts`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

ALTER TABLE `vault_invite` ADD KEY `k_expires` (`expires_at`);
```

Both indexes exist so the housekeeping this release adds stays cheap: expired invites are now
purged on every authenticated request, and stale throttle rows on every sign-in attempt. Without
`k_expires` and `k_ts` those deletes would scan their whole table each time. If you applied an
earlier build of this release that created `vault_login_throttle` without `k_ts`, add it with
`ALTER TABLE vault_login_throttle ADD KEY k_ts (ts);`.

**HTTPS and proxies.** If your host serves the app **without a TLS-terminating proxy**
(Apache/cPanel talking HTTPS directly), do nothing extra. If a proxy terminates TLS and forwards
to this app, set `TRUST_FORWARDED_PROTO=1` in `coldvault.env` so the HTTPS check still works;
otherwise the app now ignores a client-supplied `X-Forwarded-Proto` header (that header could
previously be used to bypass the HTTPS requirement).

**Plain-HTTP requests now get `403 HTTPS required.` instead of a redirect** unless you set
`CANONICAL_HOST` (for example `CANONICAL_HOST=vault.example.com`). The old behaviour redirected to
whatever `Host` the client sent, which is an open-redirect and cache-poisoning vector. In the
documented setup Apache redirects HTTP to HTTPS before PHP ever runs, so most installs will never
see the 403. Set `CANONICAL_HOST` only if you relied on the app to perform that redirect.

**Backup codes:** codes issued before this release keep working, but for the full anti-tampering
benefit, sign in and regenerate them once from **Account security**.

---

## The short version for the 2026-09-06 release

**Replace one file: `public/index.php`. That is the whole update.**

| | |
|---|---|
Database change needed? | **No.** The delete feature relies on foreign keys that were already in `schema/coldvault.sql` from the first release (`fk_ks_vault` and `fk_inv_vault` are both `ON DELETE CASCADE`). Nothing to migrate. |
New setting in `coldvault.env`? | **No.** The feature reads no new configuration. |
New table or column? | **No.** It only uses `vault` and `vault_keyslot`, which you already have. |
New file or dependency? | **No.** |
Do I have to re-enter my `APP_KEY`? | **No.** Never re-generate it — see the warning below. |

So: update the code, reload the page, done.

---

## Before you start: two backups, both quick

Take these even for a one-file update. They cost a minute and they are what turns a bad
surprise into an inconvenience.

**1. Your configuration file.** This holds your `APP_KEY`, and losing it locks every account
out of the app permanently:

Copy it **outside the project directory**, and ideally off the server altogether:

```bash
cp coldvault.env ~/coldvault.env.backup     # NOT inside the project, NOT inside the web root
chmod 600 ~/coldvault.env.backup
```

> ⚠️ **2026-09-08 — this step used to say `cp coldvault.env coldvault.env.backup`, which put the
> copy next to the original.** That is safe when the document root is `public/`, as it should be —
> but on a shared host where the project sits inside `public_html`, it was not. The old
> [A11 instructions](GETTING-STARTED.md#a11-if-your-host-will-not-allow-a-docroot-outside-public_html)
> had you protect the single filename `coldvault.env`, so a file called `coldvault.env.backup`
> was served on request: `APP_KEY` and the database password, in plain text, to anyone who asked.
> A11 has been corrected too. Keep the backup out of the tree regardless — a copy the web server
> cannot reach beats a rule you have to get right.

> ⚠️ **Never generate a new `APP_KEY` as part of an update.** It is not a password you can
> rotate freely: it encrypts your authenticator secrets, your backup codes and your invite
> hashes. A new one means nobody can sign in again. Your stored phrases would survive (they
> are encrypted from your keyword, not from `APP_KEY`), but nothing could reach them.

**2. Your database.** Adjust the name if yours differs:

```
mysqldump -u YOUR_DB_USER -p coldvault > coldvault-backup-$(date +%F).sql
```

If you have no command line, your host's control panel can export the database — in cPanel
that is **phpMyAdmin → your database → Export**.

---

## Updating the code

### If you cloned the repository with git

```
git pull
```

That is it. `coldvault.env` is listed in `.gitignore`, so git will never overwrite your
configuration, and your `public/fonts/` files are unchanged.

### If you downloaded a ZIP

Download the current ZIP, then copy **only** `public/index.php` over your existing one:

```
cp coldvault-main/public/index.php /path/to/your/coldvault/public/index.php
```

> ⚠️ **Do not replace your whole installation folder by extracting the ZIP over it.** The
> download does not contain `coldvault.env` (it is deliberately never published), so a
> wholesale replace can delete your configuration — including your `APP_KEY`. Copy the
> individual files a release changes, or use git.

Keep the file you replaced. If anything looks wrong, putting it back is your rollback:

```
cp public/index.php ~/index.php.previous          # before overwriting - keep it OUTSIDE public/
```

---

## What an update never touches

- **`coldvault.env`** — your `APP_KEY` and database credentials
- **The database** — every vault, account, keyslot, invite and backup code
- **Your keywords** — they are never stored anywhere, so nothing can disturb them

---

## Check it worked

1. Load the app. You should get the sign-in screen with no error.
2. Sign in with your authenticator as usual.
3. Open a vault and confirm the phrase reads correctly.

If instead you see **"Vault temporarily unavailable"**, the app cannot reach the database or
cannot read its configuration — that is almost always a permissions or path problem with
`coldvault.env`, not the update. Restore `~/coldvault.env.backup` and check the file mode
(`600` on a typical shared host, `640` with a group change on a VPS where PHP runs as
`www-data`). See [INSTALL.md](INSTALL.md).

If a page is blank or shows a server error, put back the `index.php` you saved and the app
returns to exactly its previous state — nothing else was modified.

---

## For future releases

Every release records what it changed in [CHANGELOG.md](CHANGELOG.md). Read its entry before
updating and look for two things only:

- **A schema change.** If an entry says a table or column changed, it will give you the exact
  statement to run. Nothing else requires touching the database.
- **A new setting.** If an entry adds a key to `coldvault.env.example`, copy that key into
  your own `coldvault.env`.

If an entry mentions neither — as the 2026-09-06 one does not — the update is code only, and
replacing the changed files is the entire procedure.
