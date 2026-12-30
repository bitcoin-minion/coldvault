<?php
// public/index.php
// 2026-09-04: prepared for public release (MIT).
// 2026-09-01: Coldvault page — encrypt/decrypt seed vaults in PHP; the database stores ciphertext only (created).
// 2026-09-01: unified DB wording to "database" (UI copy + comments); help sections start collapsed.
require __DIR__ . '/config.php';   // headers, HTTPS enforcement, $con, VAULT_ITER
// 2026-12-07 (pre-push review): a config.php kept from an older release has no LEGACY_UPGRADE_ROUTE;
//   treat that as OFF rather than letting PHP 8 stop on an undefined constant.
if (!defined('LEGACY_UPGRADE_ROUTE')) define('LEGACY_UPGRADE_ROUTE', false);
require __DIR__ . '/crypto.php';
require __DIR__ . '/auth.php';     // 2026-09-01: TOTP gate (replaces HTTP Basic auth)

// 2026-09-06: version marker, so an installation can be identified before updating.
//   Defined HERE rather than in config.php on purpose: most updates replace index.php and
//   nothing else, so a constant living in config.php would keep reporting the old version
//   after an update. Bump this whenever a release changes this file.
define('CV_VERSION', '2026-12-30');   // 2026-12-30: sign-in limit, keyword-change wording, invite generator

// 2026-09-06: opaque references for anything identified by an AUTO_INCREMENT row id.
//   Vault, keyslot, invite and user ids are sequential, so putting one into a form told
//   anyone who read the page source roughly how many of that thing exist on the
//   installation - and comparing two visits showed how fast it was growing. That is
//   metadata about other people's use, and no user needs it.
//   A reference is an HMAC of the id under APP_KEY: stable for a given row, unguessable
//   without the key, and it reveals nothing about how many rows there are.
//   cv_deref resolves ONLY against a list of ids the caller is already entitled to, so a
//   reference can never name a row belonging to somebody else. Anything unrecognised
//   becomes 0 - it fails closed - and every handler's own ownership check still runs.
function cv_ref($id, $kind) {
    return ((int)$id > 0) ? substr(hash_hmac('sha256', $kind . ':' . (int)$id, APP_KEY), 0, 16) : '0';
}
function cv_deref($token, array $ids, $kind) {
    $t = (string)$token;
    if ($t === '' || $t === '0') return 0;
    foreach ($ids as $id) if (hash_equals(cv_ref($id, $kind), $t)) return (int)$id;
    return 0;
}

$action   = $_POST['action'] ?? '';
$msg = null; $err = null; $notice = null; $revealed = null; $revealedId = null; $activeTab = 'unlock';
$pickedVault = 0;   // 2026-09-03: which vault the two-step chooser is working on

/* ===== 2026-09-03: CSRF gate — ONE check for every POST =====
   Deliberately here and nowhere else. Verifying per handler means the next handler
   someone adds is unprotected until they remember, and $_POST['action'] is read in only
   two places, so clearing it here disarms the request completely.
   On failure the action simply never happens and the page re-renders with a notice -
   no dead-end error screen - because in practice a bad token means a stale page or an
   expired session, not an attack.
   'logout' is EXEMPT on purpose: ending your own session cannot harm you, and refusing a
   legitimate sign-out would leave a session alive, which is strictly worse than letting
   someone force one to end. */
$__csrfbad = false;
if ($action !== '' && $action !== 'logout' && !cv_csrf_ok()) {
    if (($_POST['ajax'] ?? '') === '1') {
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'err' => 'This page has gone stale. Reload it and try again.']);
        exit;
    }
    if ($action === 'ping') { http_response_code(403); exit; }   // the client signs out on a non-204
    $action = ''; unset($_POST['action']);
    $__csrfbad = true;
    $notice = 'That page had gone stale, so nothing was done. Please try again.';
}

function h($s){ return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }

/* ================= vault access (2026-09-03: two storage formats) =================
   format 1 — the original scheme: the keyword itself derives the payload key.
   format 2 — envelope scheme: a random DEK encrypts the payload once, and each
              authorised person holds that DEK wrapped under their own keyword
              in vault_keyslot. This is what allows shared keywords.
   Both are read by the same code path below, so old and new vaults coexist.      */

// Every vault this user can open: their own format-1 vaults, plus any vault they
// hold a keyslot on. Their own keyslot is joined in, so unlock derives exactly once
// per vault instead of scanning every slot (~0.8s per derivation at 450k).
// 2026-12-07 (PQ 3a): also returns the caller's k_ver (auth_verifier; NULL = not enrolled yet).
function vault_rows_for($con, $uid) {
    $st = mysqli_prepare($con,
        "SELECT v.id, v.format, v.user_id AS owner_id, v.name_enc, v.iterations, v.salt, v.nonce, v.tag, v.ciphertext,
                k.iterations AS k_iter, k.salt AS k_salt, k.nonce AS k_nonce,
                k.tag AS k_tag, k.wrapped_dek AS k_ct, k.auth_verifier AS k_ver
         FROM vault v
         LEFT JOIN vault_keyslot k ON k.vault_id = v.id AND k.user_id = ?
         WHERE (v.format = 1 AND v.user_id = ?) OR k.id IS NOT NULL
         ORDER BY v.id");
    if (!$st) return [];
    mysqli_stmt_bind_param($st, 'ii', $uid, $uid);
    mysqli_stmt_execute($st);
    $res = mysqli_stmt_get_result($st);
    $out = [];
    while ($res && ($r = mysqli_fetch_assoc($res))) $out[] = $r;
    return $out;
}

// 2026-09-07 (security review): how many vaults this account OWNS (for the per-account cap).
function vault_count_for($con, $uid) {
    $st = mysqli_prepare($con, "SELECT COUNT(*) c FROM vault WHERE user_id = ?");
    if (!$st) return 0;
    mysqli_stmt_bind_param($st, 'i', $uid);
    mysqli_stmt_execute($st);
    $r = mysqli_stmt_get_result($st); $row = $r ? mysqli_fetch_assoc($r) : null;
    return $row ? (int)$row['c'] : 0;
}

// 2026-09-03: the vaults this user can open, WITHOUT any crypto material - just enough
//   to draw a chooser. Names are optional and APP_KEY-encrypted at rest, because
//   a vault name is sensitive metadata in its own right.
function vault_list_for($con, $uid) {
    $st = mysqli_prepare($con,
        "SELECT v.id, v.name_enc, v.created_at, v.user_id AS owner_id,
                (SELECT COUNT(*) FROM vault_keyslot k2 WHERE k2.vault_id = v.id) AS holders
         FROM vault v
         LEFT JOIN vault_keyslot k ON k.vault_id = v.id AND k.user_id = ?
         WHERE (v.format = 1 AND v.user_id = ?) OR k.id IS NOT NULL
         ORDER BY v.id");
    if (!$st) return [];
    mysqli_stmt_bind_param($st, 'ii', $uid, $uid);
    mysqli_stmt_execute($st);
    $res = mysqli_stmt_get_result($st);
    $out = [];
    while ($res && ($r = mysqli_fetch_assoc($res))) {
        $r['name'] = '';
        if ($r['name_enc'] !== null && $r['name_enc'] !== '') {
            $d = ak_decrypt($r['name_enc'], ak_ctx_name($r['owner_id']));
            if ($d !== false) $r['name'] = $d;
        }
        unset($r['name_enc']);
        $out[] = $r;
    }
    return $out;
}


/* 2026-12-07 (PQ 3a): keyword proof without the keyword.
   The browser derives the KEK itself and sends authkey = HMAC(KEK, label) (v_authkey / cvcrypto.js).
   The database keeps only HMAC(authkey, APP_KEY), so a dump yields nothing it did not already
   yield (the wrapped keyslot is already an offline target at the same PBKDF2 cost), and a row
   edited without APP_KEY cannot forge a verifier. */
function cv_verifier($authkey) {
    return (is_string($authkey) && strlen($authkey) === 32) ? hash_hmac('sha256', $authkey, APP_KEY, true) : false;
}

/* ===== 2026-12-07: the one-time TRANSITION route - only for installs that carry data forward =====
   Vaults created before in-browser encryption have keyslots without a verifier, and possibly
   format-1 vaults. The browser cannot prove a keyword to a keyslot that has no verifier, and it
   cannot open format 1 at all, so those need the server to see the keyword ONCE. With
   LEGACY_UPGRADE_ROUTE on (config.php - OFF by default, so a fresh install never accepts a keyword),
   the `unlock_upgrade` action enrolls such a keyslot, or upgrades a format-1 vault to format 2 and
   enrolls it, and returns ONLY ok/error - never the phrase. The browser then opens the vault the
   normal keyword-free way. Run tools/upgrade-status.php; when it reports nothing left, turn the
   setting off and these three functions are never called again. */
// Try one keyword against one vault row.
// Returns [plaintext, dek] on success (dek is null for format 1), or false.
function vault_try_open($row, $kw) {
    if ((int)$row['format'] === 2) {
        if ($row['k_ct'] === null) return false;                 // no keyslot here for this user
        $dek = v_unwrap(['iter'=>$row['k_iter'],'salt'=>$row['k_salt'],'nonce'=>$row['k_nonce'],
                         'tag'=>$row['k_tag'],'ct'=>$row['k_ct']], $kw);
        if ($dek === false) return false;
        $pt = v_decrypt_dek(['nonce'=>$row['nonce'],'tag'=>$row['tag'],'ct'=>$row['ciphertext']], $dek);
        return ($pt === false) ? false : [$pt, $dek];
    }
    $pt = v_decrypt(['iter'=>$row['iterations'],'salt'=>$row['salt'],'nonce'=>$row['nonce'],
                     'tag'=>$row['tag'],'ct'=>$row['ciphertext']], $kw);
    return ($pt === false) ? false : [$pt, null];
}

// Migrate one format-1 vault to the envelope scheme. Everything is verified BEFORE
// commit — including reading the row back through the real v2 path inside the same
// transaction — so any failure rolls back and leaves the original vault untouched.
// Returns true only when the upgrade is committed.
function vault_upgrade_v2($con, $vid, $uid, $kw, $payload) {
    $dek  = v_new_dek();
    $body = v_encrypt_dek($payload, $dek);
    $slot = v_wrap($dek, $kw, VAULT_ITER);
    if ($body === false || $slot === false)      return false;
    if (v_unwrap($slot, $kw) !== $dek)           return false;   // self-check the wrap
    if (v_decrypt_dek($body, $dek) !== $payload) return false;   // self-check the payload
    $label = ak_encrypt('owner', ak_ctx_label($vid));
    if ($label === false)                        return false;

    $ok = false;
    if (mysqli_begin_transaction($con)) do {   // 2026-09-07 (security review): skip the block if the txn could not start
        $zero = 0; $unused = random_bytes(16);   // iterations/salt are unused under format 2, but NOT NULL
        $u = mysqli_prepare($con, "UPDATE vault SET format=2, iterations=?, salt=?, nonce=?, tag=?, ciphertext=?
                                   WHERE id=? AND user_id=? AND format=1");
        if (!$u) break;
        mysqli_stmt_bind_param($u, 'issssii', $zero, $unused, $body['nonce'], $body['tag'], $body['ct'], $vid, $uid);
        if (!mysqli_stmt_execute($u) || mysqli_stmt_affected_rows($u) !== 1) break;

        $i = mysqli_prepare($con, "INSERT INTO vault_keyslot (vault_id,user_id,label_enc,iterations,salt,nonce,tag,wrapped_dek)
                                   VALUES (?,?,?,?,?,?,?,?)");
        if (!$i) break;
        mysqli_stmt_bind_param($i, 'iisissss', $vid, $uid, $label, $slot['iter'], $slot['salt'], $slot['nonce'], $slot['tag'], $slot['ct']);
        if (!mysqli_stmt_execute($i)) break;

        // read back through the real unlock path, still inside the transaction
        $back = null;
        foreach (vault_rows_for($con, $uid) as $r) { if ((int)$r['id'] === $vid) { $back = $r; break; } }
        if (!$back || (int)$back['format'] !== 2) break;
        $chk = vault_try_open($back, $kw);
        if ($chk === false || $chk[0] !== $payload) break;

        $ok = true;
    } while (false);
    if ($ok) mysqli_commit($con); else mysqli_rollback($con);
    return $ok;
}

/* 2026-12-07 (PQ 3a): enrollment - the ONE time a keyword still reaches the server for a keyslot.
   Call only right after vault_try_open($row, $kw) succeeded. Writes only if the slot is still
   exactly the one that was read (salt + wrapped key bound in the WHERE) and is still unenrolled, so
   a concurrent re-wrap can never be paired with a verifier from the old keyword. One extra
   derivation, once per keyslot for its whole life. Never fatal: false just means "enroll next time". */
function vault_enroll_verifier($con, $row, $uid, $kw) {
    if ((int)$row['format'] !== 2 || $row['k_ct'] === null || $row['k_ver'] !== null) return false;
    $kek = v_derive($kw, $row['k_salt'], (int)$row['k_iter']);
    $ver = ($kek === false) ? false : cv_verifier(v_authkey($kek));
    if ($ver === false) return false;
    $vid = (int)$row['id'];
    $u = mysqli_prepare($con, "UPDATE vault_keyslot SET auth_verifier=?
                               WHERE vault_id=? AND user_id=? AND auth_verifier IS NULL AND salt=? AND wrapped_dek=?");
    if (!$u) return false;
    mysqli_stmt_bind_param($u, 'siiss', $ver, $vid, $uid, $row['k_salt'], $row['k_ct']);
    return mysqli_stmt_execute($u) && mysqli_stmt_affected_rows($u) === 1;
}







// Who owns this vault? Ownership gates editing, inviting, removing and transferring.
function vault_owner_id($con, $vid) {
    $st = mysqli_prepare($con, "SELECT user_id FROM vault WHERE id=? LIMIT 1");
    if (!$st) return 0;
    mysqli_stmt_bind_param($st, 'i', $vid);
    mysqli_stmt_execute($st);
    $r = mysqli_stmt_get_result($st);
    $row = $r ? mysqli_fetch_assoc($r) : null;
    return $row ? (int)$row['user_id'] : 0;
}
function vault_is_owner($con, $vid, $uid) {
    return (int)$uid > 0 && vault_owner_id($con, $vid) === (int)$uid;
}

// Hand the vault to somebody who ALREADY holds a keyslot - you cannot make a stranger
// the owner. Irreversible from the old owner's side: they keep read access but lose all
// authority, and only the new owner can hand it back. Pending invite codes are
// destroyed, because codes the previous owner gave out must not keep working under new
// management.
function vault_transfer_owner($con, $row, $actorUid, $newOwnerUid) {
    $vid = (int)$row['id'];
    if ((int)($row['owner_id'] ?? 0) !== (int)$actorUid) return 'Only the owner of this vault can transfer it.';
    if ((int)$newOwnerUid <= 0)                          return 'Choose who should become the owner.';
    if ((int)$newOwnerUid === (int)$actorUid)            return 'That is already the owner.';
    $st = mysqli_prepare($con, "SELECT id FROM vault_keyslot WHERE vault_id=? AND user_id=? LIMIT 1");
    if (!$st) return 'Could not transfer ownership.';
    mysqli_stmt_bind_param($st, 'ii', $vid, $newOwnerUid);
    mysqli_stmt_execute($st);
    $r = mysqli_stmt_get_result($st);
    if (!$r || !mysqli_fetch_assoc($r)) return 'That person does not have access to this vault, so they cannot own it. Invite them first.';

    $ok = false;
    if (mysqli_begin_transaction($con)) do {   // 2026-09-07 (security review): skip the block if the txn could not start
        // 2026-09-07 (follow-up review): name_enc is bound to the OWNER's id (ak_ctx_name), so the name
        //   must be re-encrypted under the new owner in the same transaction or it becomes
        //   unreadable to everyone the moment user_id changes. Decrypt under the old owner (legacy
        //   unbound rows fall back inside ak_decrypt); a name that will not open is cleared rather
        //   than carried across as a blob nobody can read.
        $newName = null;
        if ($row['name_enc'] !== null && $row['name_enc'] !== '') {
            $plain = ak_decrypt($row['name_enc'], ak_ctx_name($actorUid));
            if ($plain !== false && $plain !== '') { $newName = ak_encrypt($plain, ak_ctx_name($newOwnerUid)); if ($newName === false) break; }
        }
        $u = mysqli_prepare($con, "UPDATE vault SET user_id=?, name_enc=? WHERE id=? AND user_id=?");
        if (!$u) break;
        mysqli_stmt_bind_param($u, 'isii', $newOwnerUid, $newName, $vid, $actorUid);
        if (!mysqli_stmt_execute($u) || mysqli_stmt_affected_rows($u) !== 1) break;
        $d = mysqli_prepare($con, "DELETE FROM vault_invite WHERE vault_id=? AND used_at IS NULL");
        if (!$d) break;
        mysqli_stmt_bind_param($d, 'i', $vid);
        if (!mysqli_stmt_execute($d)) break;
        if (!vault_is_owner($con, $vid, $newOwnerUid)) break;   // confirm before committing
        $ok = true;
    } while (false);
    if (!$ok) { mysqli_rollback($con); return 'Could not transfer ownership; nothing was changed.'; }
    mysqli_commit($con);
    return null;
}


// 2026-09-05: Delete a vault outright. Unlike every other privileged action this needs no
// keyword, because nothing is decrypted or re-encrypted - the row simply goes. That is
// deliberate: a vault whose keyword has been lost is exactly the one you most want to be
// able to remove, and demanding the keyword would make it permanently undeletable. The
// authenticator step-up in the handler is what proves the owner is really the one asking.
//
// The database performs the sharing cleanup, not this function: vault_keyslot.vault_id and
// vault_invite.vault_id are both ON DELETE CASCADE, so every keyslot - the owner's AND
// every person the vault was shared with - and every pending invite die with the row. That
// lives in the schema rather than in code here, so it cannot be forgotten in a later edit.
// The keyslot count is read back before commit to prove the cascade really fired.
// Returns null on success, or an error string.
function vault_delete($con, $row, $actorUid) {
    $vid = (int)$row['id'];
    // 2026-09-05: SECURITY - the engine enforces ownership itself, not just the handler.
    //   This destroys a stored seed permanently, so a guest that ever reached it could wipe
    //   somebody else's backup. Same rule as vault_revoke: guard where the damage happens.
    if ((int)($row['owner_id'] ?? 0) !== (int)$actorUid) return 'Only the owner of this vault can delete it.';

    $ok = false;
    if (mysqli_begin_transaction($con)) do {   // 2026-09-07 (security review): skip the block if the txn could not start
        // The owner clause repeats the check above on purpose: every other write in this file
        // carries one, so a future refactor cannot turn this into delete-any-vault-by-id.
        $d = mysqli_prepare($con, "DELETE FROM vault WHERE id=? AND user_id=?");
        if (!$d) break;
        mysqli_stmt_bind_param($d, 'ii', $vid, $actorUid);
        if (!mysqli_stmt_execute($d)) break;
        if (mysqli_stmt_affected_rows($d) !== 1) break;   // 0 rows = not ours; never delete blind

        $g = mysqli_prepare($con, "SELECT COUNT(*) AS c FROM vault_keyslot WHERE vault_id=?");
        if (!$g) break;
        mysqli_stmt_bind_param($g, 'i', $vid);
        if (!mysqli_stmt_execute($g)) break;
        $gr   = mysqli_stmt_get_result($g);
        $left = $gr ? (int)(mysqli_fetch_assoc($gr)['c'] ?? -1) : -1;
        if ($left !== 0) break;      // a surviving keyslot would mean the cascade did not fire
        $ok = true;
    } while (false);
    if (!$ok) { mysqli_rollback($con); return 'Could not delete the vault; nothing was changed.'; }
    mysqli_commit($con);
    return null;
}



/* 2026-12-07 (PQ 3b): save what the BROWSER encrypted. The server never sees the keyword, the new
   keyword or the phrase, so it cannot re-open the vault to prove the write the way vault_save()
   does. What replaces that proof: the browser self-checks the exact bytes before sending them
   (decrypts the new ciphertext, unwraps the new keyslot), and this function proves the DATABASE
   holds exactly those bytes by reading both rows back inside the transaction. Together that is the
   same guarantee: the stored rows are a vault that opens.
   $mode: 'body'   - same data key, new ciphertext only (no keyword change);
          'rotate' - new data key + new ciphertext + the caller's keyslot (sole holder: retires the
                     old keyword completely - vault_save()'s rotation);
          'rewrap' - same data key, new ciphertext, the caller's keyslot re-wrapped (shared vault:
                     every other holder keeps their access - vault_save()'s re-wrap).
   ⚠️ The keyslot count is LOCKED and checked here, not trusted from the browser: a rotation on a
   shared vault would leave every other keyslot wrapping a dead key - permanent loss for them. So
   rotate needs exactly one keyslot and rewrap needs more than one; anything else changes nothing.
   ⚠️ The caller's keyslot must still carry $oldVer (the verifier the request was authorised
   against). A rotation or revoke from another tab changes or clears it, and writing a ciphertext
   under the old data key after that would make the vault unopenable.
   The keyslot UPDATE sets auth_verifier in the same statement (the Phase 2 rule).
   Returns null on success, or an error string - same convention as vault_save(). */
// 2026-12-07 (pre-push review): a rotation also cancels the vault's pending invites in the same
//   transaction - each one wraps the OLD data key, so after the rotation it could only fail (or worse,
//   let a redeem add a keyslot for a dead key that blocks the owner's next rotation). $cancelled
//   reports how many, for the message; 0 on any failure, because then nothing was changed.
function vault_save_v2($con, $row, $uid, $mode, $body, $slot, $newVer, $oldVer, &$cancelled = null) {
    $cancelled = 0;
    $vid = (int)$row['id'];
    if ((int)$row['format'] !== 2 || (int)($row['owner_id'] ?? 0) !== (int)$uid) return 'Only the owner of this vault can change what it contains.';
    if (!in_array($mode, ['body', 'rotate', 'rewrap'], true) || (($mode === 'body') !== ($slot === null))) return 'Could not save changes.';
    $stale = 'This vault changed in another window. Reload it and try again - nothing was changed.';
    $err = 'Could not save changes.'; $ok = false;
    if (mysqli_begin_transaction($con)) do {
        $s = mysqli_prepare($con, "SELECT auth_verifier FROM vault_keyslot WHERE vault_id=? AND user_id=? FOR UPDATE");
        if (!$s) break;
        mysqli_stmt_bind_param($s, 'ii', $vid, $uid); mysqli_stmt_execute($s);
        $r = mysqli_stmt_get_result($s); $mine = $r ? mysqli_fetch_row($r) : null;
        if (!$mine || $mine[0] === null || !hash_equals((string)$mine[0], (string)$oldVer)) { $err = $stale; break; }
        $c = mysqli_prepare($con, "SELECT COUNT(*) FROM vault_keyslot WHERE vault_id=? FOR UPDATE");
        if (!$c) break;
        mysqli_stmt_bind_param($c, 'i', $vid); mysqli_stmt_execute($c);
        $r = mysqli_stmt_get_result($c); $n = $r ? (int)mysqli_fetch_row($r)[0] : -1;
        if (($mode === 'rotate' && $n !== 1) || ($mode === 'rewrap' && $n < 2)) { $err = $stale; break; }
        if ($mode === 'rotate') {   // 2026-12-07 (pre-push review): see the note above the function
            $ci = mysqli_prepare($con, "DELETE FROM vault_invite WHERE vault_id=? AND used_at IS NULL");
            if (!$ci) break;
            mysqli_stmt_bind_param($ci, 'i', $vid);
            if (!mysqli_stmt_execute($ci)) break;
            $cancelled = mysqli_stmt_affected_rows($ci);
        }
        $u = mysqli_prepare($con, "UPDATE vault SET nonce=?,tag=?,ciphertext=? WHERE id=? AND format=2 AND user_id=?");
        if (!$u) break;
        mysqli_stmt_bind_param($u, 'sssii', $body['nonce'], $body['tag'], $body['ct'], $vid, $uid);
        if (!mysqli_stmt_execute($u) || mysqli_stmt_affected_rows($u) !== 1) break;
        if ($slot !== null) {
            $k = mysqli_prepare($con, "UPDATE vault_keyslot SET iterations=?,salt=?,nonce=?,tag=?,wrapped_dek=?,auth_verifier=?
                                       WHERE vault_id=? AND user_id=? AND auth_verifier=?");
            if (!$k) break;
            mysqli_stmt_bind_param($k, 'isssssiis', $slot['iter'], $slot['salt'], $slot['nonce'], $slot['tag'], $slot['ct'], $newVer, $vid, $uid, $oldVer);
            if (!mysqli_stmt_execute($k) || mysqli_stmt_affected_rows($k) !== 1) break;
        }
        // read back: the database must hold EXACTLY the bytes the browser verified
        $b = mysqli_prepare($con, "SELECT nonce, tag, ciphertext FROM vault WHERE id=?");
        if (!$b) break;
        mysqli_stmt_bind_param($b, 'i', $vid); mysqli_stmt_execute($b);
        $r = mysqli_stmt_get_result($b); $got = $r ? mysqli_fetch_row($r) : null;
        if (!$got || $got[0] !== $body['nonce'] || $got[1] !== $body['tag'] || $got[2] !== $body['ct']) break;
        if ($slot !== null) {
            $b = mysqli_prepare($con, "SELECT iterations, salt, nonce, tag, wrapped_dek, auth_verifier FROM vault_keyslot WHERE vault_id=? AND user_id=?");
            if (!$b) break;
            mysqli_stmt_bind_param($b, 'ii', $vid, $uid); mysqli_stmt_execute($b);
            $r = mysqli_stmt_get_result($b); $got = $r ? mysqli_fetch_row($r) : null;
            if (!$got || (int)$got[0] !== (int)$slot['iter'] || $got[1] !== $slot['salt'] || $got[2] !== $slot['nonce']
                || $got[3] !== $slot['tag'] || $got[4] !== $slot['ct'] || $got[5] !== $newVer) break;
        }
        $ok = true;
    } while (false);
    if (!$ok) { mysqli_rollback($con); $cancelled = 0; return $err; }
    mysqli_commit($con);
    return null;
}

/* 2026-12-07 (PQ 3c): "does this NEW keyword also open another of my vaults?" without the keyword.
   $refs / $aks are parallel lists from the browser: a vault reference and the authkey it derived for
   that vault's keyslot under the new keyword. A match against that slot's verifier means the same
   keyword opens it. Bounded by COLLISION_CHECK_MAX like the old vault_keyword_collision(). Only
   enrolled slots can be compared. Used by save_v2 (keyword change) and create_v2. */
// 2026-12-07 (pre-push review): each authkey compared here is an UNCOUNTED keyword test, so the
//   browser's list is not trusted: (1) the COLLISION_CHECK_MAX bound kw_salts applies is enforced here
//   too - more than that many OTHER vaults and nothing is compared, whatever the request carries;
//   (2) one proof per vault - a list padded with several guesses for the same vault compares only the first.
function cv_collisions($con, $uid, $exceptId, array $refs, array $aks) {
    $rows = [];
    foreach (vault_rows_for($con, $uid) as $r) $rows[(int)$r['id']] = $r;
    if (count($rows) - (isset($rows[(int)$exceptId]) ? 1 : 0) > COLLISION_CHECK_MAX) return 0;
    $refs = array_values($refs); $aks = array_values($aks);
    $n = 0; $seen = [];
    for ($i = 0; $i < min(count($refs), count($aks), COLLISION_CHECK_MAX); $i++) {
        if (!is_string($refs[$i]) || !is_string($aks[$i])) continue;
        $id = cv_deref($refs[$i], array_keys($rows), 'vault');
        if ($id <= 0 || $id === (int)$exceptId || isset($seen[$id])) continue;
        $seen[$id] = true;
        if ($rows[$id]['k_ver'] === null) continue;
        $ak = base64_decode((string)$aks[$i], true);
        $x = cv_verifier($ak === false ? '' : $ak);
        if ($x !== false && hash_equals((string)$rows[$id]['k_ver'], $x)) $n++;
    }
    return $n;
}

/* 2026-12-07 (PQ 3c): create a vault from what the BROWSER built - a format-2 vault from the start
   (data key, padded ciphertext, owner keyslot and its verifier), so it opens keyword-free on the
   very first unlock and the keyword and phrase never reach the server.
   Same shape as vault_upgrade_v2(): one transaction; the per-account cap re-checked with the rows
   LOCKED (two tabs cannot both squeeze under it); both rows read back byte for byte before commit.
   Returns [newVaultId, null] or [0, errorString]. */
function vault_create_v2($con, $uid, $body, $slot, $ver, $nameEnc) {
    $err = 'Could not store vault.'; $ok = false; $vid = 0;
    if (mysqli_begin_transaction($con)) do {
        $c = mysqli_prepare($con, "SELECT COUNT(*) FROM vault WHERE user_id=? FOR UPDATE");
        if (!$c) break;
        mysqli_stmt_bind_param($c, 'i', $uid); mysqli_stmt_execute($c);
        $r = mysqli_stmt_get_result($c); $n = $r ? (int)mysqli_fetch_row($r)[0] : PHP_INT_MAX;
        if ($n >= MAX_VAULTS_PER_ACCOUNT) { $err = 'You have reached the maximum of '.MAX_VAULTS_PER_ACCOUNT.' vaults for one account.'; break; }
        $zero = 0; $unused = random_bytes(16);   // iterations/salt are unused under format 2, but NOT NULL
        $i = mysqli_prepare($con, "INSERT INTO vault (user_id,iterations,salt,nonce,tag,ciphertext,name_enc,format) VALUES (?,?,?,?,?,?,?,2)");
        if (!$i) break;
        mysqli_stmt_bind_param($i, 'iisssss', $uid, $zero, $unused, $body['nonce'], $body['tag'], $body['ct'], $nameEnc);
        if (!mysqli_stmt_execute($i) || mysqli_stmt_affected_rows($i) !== 1) break;
        $vid = (int)mysqli_insert_id($con);
        $label = ak_encrypt('owner', ak_ctx_label($vid));
        if ($vid <= 0 || $label === false) break;
        $k = mysqli_prepare($con, "INSERT INTO vault_keyslot (vault_id,user_id,label_enc,iterations,salt,nonce,tag,wrapped_dek,auth_verifier) VALUES (?,?,?,?,?,?,?,?,?)");
        if (!$k) break;
        mysqli_stmt_bind_param($k, 'iisisssss', $vid, $uid, $label, $slot['iter'], $slot['salt'], $slot['nonce'], $slot['tag'], $slot['ct'], $ver);
        if (!mysqli_stmt_execute($k) || mysqli_stmt_affected_rows($k) !== 1) break;
        // read back: the database must hold EXACTLY the bytes the browser verified
        $b = mysqli_prepare($con, "SELECT nonce, tag, ciphertext, format, user_id FROM vault WHERE id=?");
        if (!$b) break;
        mysqli_stmt_bind_param($b, 'i', $vid); mysqli_stmt_execute($b);
        $r = mysqli_stmt_get_result($b); $got = $r ? mysqli_fetch_row($r) : null;
        if (!$got || $got[0] !== $body['nonce'] || $got[1] !== $body['tag'] || $got[2] !== $body['ct']
            || (int)$got[3] !== 2 || (int)$got[4] !== (int)$uid) break;
        $b = mysqli_prepare($con, "SELECT iterations, salt, nonce, tag, wrapped_dek, auth_verifier FROM vault_keyslot WHERE vault_id=? AND user_id=?");
        if (!$b) break;
        mysqli_stmt_bind_param($b, 'ii', $vid, $uid); mysqli_stmt_execute($b);
        $r = mysqli_stmt_get_result($b); $got = $r ? mysqli_fetch_row($r) : null;
        if (!$got || (int)$got[0] !== (int)$slot['iter'] || $got[1] !== $slot['salt'] || $got[2] !== $slot['nonce']
            || $got[3] !== $slot['tag'] || $got[4] !== $slot['ct'] || $got[5] !== $ver) break;
        $ok = true;
    } while (false);
    if (!$ok) { mysqli_rollback($con); return [0, $err]; }
    mysqli_commit($con);
    return [$vid, null];
}

/* 2026-12-07 (PQ 3d): invites made in the BROWSER. The browser generated the code, wrapped the data
   key under PBKDF2(code) and sends only the lookup token HMAC(code, label) - never the code. Stored
   as code_hash = HMAC(lookup, APP_KEY), so neither the database nor a recording holds the code or
   anything that redeems it. Same row shape as vault_invite_create(); read back before commit. */
function cv_invite_hash_v2($lookup) { return hash_hmac('sha256', $lookup, APP_KEY, true); }
function vault_invite_create_v2($con, $row, $uid, $lookup, $label, $wrap) {
    $vid = (int)$row['id'];
    if ((int)($row['owner_id'] ?? 0) !== (int)$uid) return 'Only the owner of this vault can invite people to it.';
    if ((int)$row['format'] !== 2)                  return 'This vault is not on the shared-capable format yet.';
    $lab = ak_encrypt($label, ak_ctx_label($vid));
    if ($lab === false) return 'Could not create the invite.';
    $hash = cv_invite_hash_v2($lookup); $ttl = (int)INVITE_TTL_HOURS; $ok = false;
    if (mysqli_begin_transaction($con)) do {
        $i = mysqli_prepare($con, "INSERT INTO vault_invite (vault_id,created_by,code_hash,label_enc,iterations,salt,nonce,tag,wrapped_dek,expires_at) VALUES (?,?,?,?,?,?,?,?,?, DATE_ADD(NOW(), INTERVAL ? HOUR))");
        if (!$i) break;
        mysqli_stmt_bind_param($i, 'iississssi', $vid, $uid, $hash, $lab, $wrap['iter'], $wrap['salt'], $wrap['nonce'], $wrap['tag'], $wrap['ct'], $ttl);
        if (!mysqli_stmt_execute($i) || mysqli_stmt_affected_rows($i) !== 1) break;
        $iid = (int)mysqli_insert_id($con);
        $b = mysqli_prepare($con, "SELECT code_hash, iterations, salt, nonce, tag, wrapped_dek FROM vault_invite WHERE id=?");
        if (!$b) break;
        mysqli_stmt_bind_param($b, 'i', $iid); mysqli_stmt_execute($b);
        $r = mysqli_stmt_get_result($b); $got = $r ? mysqli_fetch_row($r) : null;
        if (!$got || $got[0] !== $hash || (int)$got[1] !== (int)$wrap['iter'] || $got[2] !== $wrap['salt'] || $got[3] !== $wrap['nonce']
            || $got[4] !== $wrap['tag'] || $got[5] !== $wrap['ct']) break;
        $ok = true;
    } while (false);
    if (!$ok) { mysqli_rollback($con); return 'Could not create the invite.'; }
    mysqli_commit($con);
    return null;
}

/* 2026-12-07 (PQ 3d): the redeem checks, shared by redeem_fetch (before the browser does any work) and
   vault_redeem_v2 (again, under lock). Same order and wording as the redeem handler. Returns
   [inviteRow, null] or [null, message]. $forUpdate locks the row inside a transaction. */
function cv_invite_check($con, $lookup, $uid, $forUpdate = false) {
    $hash = cv_invite_hash_v2($lookup);
    $st = mysqli_prepare($con, "SELECT * FROM vault_invite WHERE code_hash=? LIMIT 1" . ($forUpdate ? " FOR UPDATE" : ""));
    if (!$st) return [null, 'Could not join that vault; nothing was changed. Try again.'];
    mysqli_stmt_bind_param($st, 's', $hash); mysqli_stmt_execute($st);
    $res = mysqli_stmt_get_result($st); $inv = $res ? mysqli_fetch_assoc($res) : null;
    if (!$inv)                                   return [null, 'No open invite matches that code.'];
    if ($inv['used_at'] !== null)                return [null, 'That invite has already been used. Ask for a new one.'];
    if (strtotime($inv['expires_at']) <= time()) return [null, 'That invite has expired. Ask for a new one.'];
    if ((int)$inv['fails'] >= INVITE_MAX_FAILS)  return [null, 'That invite was tried too many times and is no longer valid.'];
    if ($inv['wrapped_dek'] === null)            return [null, 'That invite is no longer usable. Ask for a new one.'];
    $vid = (int)$inv['vault_id'];
    $have = mysqli_prepare($con, "SELECT id FROM vault_keyslot WHERE vault_id=? AND user_id=? LIMIT 1" . ($forUpdate ? " FOR UPDATE" : ""));
    if (!$have) return [null, 'Could not join that vault; nothing was changed. Try again.'];
    mysqli_stmt_bind_param($have, 'ii', $vid, $uid); mysqli_stmt_execute($have);
    $hr = mysqli_stmt_get_result($have);
    if ($hr && mysqli_fetch_assoc($hr)) return [null, 'You already have access to that vault with your own keyword.'];
    return [$inv, null];
}

/* 2026-12-07 (PQ 3d): join a vault with a keyslot the BROWSER built (it unwrapped the data key with the
   code, proved it decrypts this vault, and wrapped it under the new keyword). One transaction: the
   invite re-checked under lock, the keyslot inserted WITH its verifier (enrolled from the start),
   the invite consumed only if still unused, the keyslot read back. Returns [vaultId, null] or [0, msg]. */
function vault_redeem_v2($con, $uid, $lookup, $slot, $ver) {
    $err = 'Could not join that vault; nothing was changed. Try again.'; $ok = false; $vid = 0;
    if (mysqli_begin_transaction($con)) do {
        [$inv, $e] = cv_invite_check($con, $lookup, $uid, true);
        if ($inv === null) { $err = $e; break; }
        $vid = (int)$inv['vault_id'];
        $i = mysqli_prepare($con, "INSERT INTO vault_keyslot (vault_id,user_id,label_enc,iterations,salt,nonce,tag,wrapped_dek,auth_verifier) VALUES (?,?,?,?,?,?,?,?,?)");
        if (!$i) break;
        mysqli_stmt_bind_param($i, 'iisisssss', $vid, $uid, $inv['label_enc'], $slot['iter'], $slot['salt'], $slot['nonce'], $slot['tag'], $slot['ct'], $ver);
        if (!mysqli_stmt_execute($i) || mysqli_stmt_affected_rows($i) !== 1) break;
        $m = mysqli_prepare($con, "UPDATE vault_invite SET used_at=NOW(), wrapped_dek=NULL WHERE id=? AND used_at IS NULL");
        if (!$m) break;
        mysqli_stmt_bind_param($m, 'i', $inv['id']);
        if (!mysqli_stmt_execute($m) || mysqli_stmt_affected_rows($m) !== 1) break;
        $b = mysqli_prepare($con, "SELECT iterations, salt, nonce, tag, wrapped_dek, auth_verifier FROM vault_keyslot WHERE vault_id=? AND user_id=?");
        if (!$b) break;
        mysqli_stmt_bind_param($b, 'ii', $vid, $uid); mysqli_stmt_execute($b);
        $r = mysqli_stmt_get_result($b); $got = $r ? mysqli_fetch_row($r) : null;
        if (!$got || (int)$got[0] !== (int)$slot['iter'] || $got[1] !== $slot['salt'] || $got[2] !== $slot['nonce']
            || $got[3] !== $slot['tag'] || $got[4] !== $slot['ct'] || $got[5] !== $ver) break;
        $ok = true;
    } while (false);
    if (!$ok) { mysqli_rollback($con); return [0, $err]; }
    mysqli_commit($con);
    return [$vid, null];
}

/* 2026-12-07 (PQ 3e): a guest changes THEIR OWN keyword with a keyslot the browser re-wrapped (same
   data key, new keyword). Same contract as vault_rewrap_slot(): this one keyslot only - never the
   ciphertext, never a new data key, nobody else affected. Applies only while the slot still carries
   $oldVer (the verifier the request was authorised against); writes the new verifier in the SAME
   statement; reads the slot back. Returns null or an error string. */
function vault_rewrap_slot_v2($con, $row, $uid, $slot, $newVer, $oldVer) {
    $vid = (int)$row['id'];
    if ((int)$row['format'] !== 2 || $row['k_ct'] === null) return 'You do not have your own keyword on this vault.';
    $err = 'Could not change your keyword.'; $ok = false;
    if (mysqli_begin_transaction($con)) do {
        $u = mysqli_prepare($con, "UPDATE vault_keyslot SET iterations=?,salt=?,nonce=?,tag=?,wrapped_dek=?,auth_verifier=?
                                   WHERE vault_id=? AND user_id=? AND auth_verifier=?");
        if (!$u) break;
        mysqli_stmt_bind_param($u, 'isssssiis', $slot['iter'], $slot['salt'], $slot['nonce'], $slot['tag'], $slot['ct'], $newVer, $vid, $uid, $oldVer);
        if (!mysqli_stmt_execute($u)) break;
        if (mysqli_stmt_affected_rows($u) !== 1) { $err = 'This vault changed in another window. Reload it and try again - nothing was changed.'; break; }
        $b = mysqli_prepare($con, "SELECT iterations, salt, nonce, tag, wrapped_dek, auth_verifier FROM vault_keyslot WHERE vault_id=? AND user_id=?");
        if (!$b) break;
        mysqli_stmt_bind_param($b, 'ii', $vid, $uid); mysqli_stmt_execute($b);
        $r = mysqli_stmt_get_result($b); $got = $r ? mysqli_fetch_row($r) : null;
        if (!$got || (int)$got[0] !== (int)$slot['iter'] || $got[1] !== $slot['salt'] || $got[2] !== $slot['nonce']
            || $got[3] !== $slot['tag'] || $got[4] !== $slot['ct'] || $got[5] !== $newVer) break;
        $ok = true;
    } while (false);
    if (!$ok) { mysqli_rollback($con); return $err; }
    mysqli_commit($con);
    return null;
}

/* 2026-12-07 (PQ 3e): remove access = DATA KEY ROTATION, from what the browser built: a new data key,
   the phrase re-encrypted under it, and the owner's keyslot re-wrapped (same keyword, new salt, new
   verifier). Same steps and order as vault_revoke(): every OTHER keyslot deleted (a retained slot plus
   the old ciphertext would still yield the old key offline), the owner's slot and the ciphertext
   replaced, pending invites deleted. The server cannot re-open the vault to prove it as
   vault_revoke() does; the browser self-checked the exact bytes and both rows are read back here.
   The owner's slot must still carry $oldVer, locked, before anything is touched. */
function vault_revoke_v2($con, $row, $uid, $body, $slot, $newVer, $oldVer) {
    $vid = (int)$row['id'];
    if ((int)$row['format'] !== 2) return 'This vault is not on the shared-capable format.';
    if ((int)($row['owner_id'] ?? 0) !== (int)$uid) return 'Only the owner of this vault can remove access.';
    $err = 'Could not complete the removal; nothing was changed.'; $ok = false;
    if (mysqli_begin_transaction($con)) do {
        $s = mysqli_prepare($con, "SELECT auth_verifier FROM vault_keyslot WHERE vault_id=? AND user_id=? FOR UPDATE");
        if (!$s) break;
        mysqli_stmt_bind_param($s, 'ii', $vid, $uid); mysqli_stmt_execute($s);
        $r = mysqli_stmt_get_result($s); $mine = $r ? mysqli_fetch_row($r) : null;
        if (!$mine || $mine[0] === null || !hash_equals((string)$mine[0], (string)$oldVer)) { $err = 'This vault changed in another window. Reload it and try again - nothing was changed.'; break; }
        $d = mysqli_prepare($con, "DELETE FROM vault_keyslot WHERE vault_id=? AND user_id<>?");
        if (!$d) break;
        mysqli_stmt_bind_param($d, 'ii', $vid, $uid);
        if (!mysqli_stmt_execute($d)) break;
        $u = mysqli_prepare($con, "UPDATE vault_keyslot SET iterations=?,salt=?,nonce=?,tag=?,wrapped_dek=?,auth_verifier=? WHERE vault_id=? AND user_id=?");
        if (!$u) break;
        mysqli_stmt_bind_param($u, 'isssssii', $slot['iter'], $slot['salt'], $slot['nonce'], $slot['tag'], $slot['ct'], $newVer, $vid, $uid);
        if (!mysqli_stmt_execute($u) || mysqli_stmt_affected_rows($u) !== 1) break;
        $v = mysqli_prepare($con, "UPDATE vault SET nonce=?,tag=?,ciphertext=? WHERE id=? AND format=2 AND user_id=?");
        if (!$v) break;
        mysqli_stmt_bind_param($v, 'sssii', $body['nonce'], $body['tag'], $body['ct'], $vid, $uid);
        if (!mysqli_stmt_execute($v) || mysqli_stmt_affected_rows($v) !== 1) break;
        $ci = mysqli_prepare($con, "DELETE FROM vault_invite WHERE vault_id=? AND used_at IS NULL");
        if (!$ci) break;
        mysqli_stmt_bind_param($ci, 'i', $vid);
        if (!mysqli_stmt_execute($ci)) break;
        // read back: exactly the bytes the browser verified, and only the owner's keyslot left
        $b = mysqli_prepare($con, "SELECT nonce, tag, ciphertext, (SELECT COUNT(*) FROM vault_keyslot WHERE vault_id=?) FROM vault WHERE id=?");
        if (!$b) break;
        mysqli_stmt_bind_param($b, 'ii', $vid, $vid); mysqli_stmt_execute($b);
        $r = mysqli_stmt_get_result($b); $got = $r ? mysqli_fetch_row($r) : null;
        if (!$got || $got[0] !== $body['nonce'] || $got[1] !== $body['tag'] || $got[2] !== $body['ct'] || (int)$got[3] !== 1) break;
        $b = mysqli_prepare($con, "SELECT iterations, salt, nonce, tag, wrapped_dek, auth_verifier FROM vault_keyslot WHERE vault_id=? AND user_id=?");
        if (!$b) break;
        mysqli_stmt_bind_param($b, 'ii', $vid, $uid); mysqli_stmt_execute($b);
        $r = mysqli_stmt_get_result($b); $got = $r ? mysqli_fetch_row($r) : null;
        if (!$got || (int)$got[0] !== (int)$slot['iter'] || $got[1] !== $slot['salt'] || $got[2] !== $slot['nonce']
            || $got[3] !== $slot['tag'] || $got[4] !== $slot['ct'] || $got[5] !== $newVer) break;
        $ok = true;
    } while (false);
    if (!$ok) { mysqli_rollback($con); return $err; }
    mysqli_commit($con);
    return null;
}

/* ---- shared access: entropy floor + one-time invite codes (2026-09-03) ---- */

// Server-side mirror of the browser strength meter and kwcheck.php. Keep the three
// in step; the standalone checker exists so a keyword can be audited offline.
//
// 2026-09-03: repetition no longer inflates the score. Two ways of gaming the floor
//   were closed, both found by testing the estimator against deliberately weak input:
//     a) each copy of a repeated word scored a full 11 bits, so
//        "aaa-aaa-aaa-aaa-aaa-aaa" measured 66 and cleared the 65-bit floor. Only
//        DISTINCT words count now, compared without regard to case.
//     b) the character fallback multiplied the FULL length by the alphabet size, so a
//        single letter repeated 24 times measured 113. Length is now capped at twice
//        the number of distinct characters, which leaves ordinary keywords untouched
//        (verified: every generated keyword and every kwcheck.php test vector scores
//        exactly what it scored before) and collapses repetitive ones.
//   This only ever gates a NEW keyword. It is not used to derive any key, so no
//   existing vault is affected - an old keyword that now measures lower still opens
//   its vault, and only triggers the advisory notice on unlock.
// 2026-09-08 (internal audit F1): the keyword-strength estimator was replaced. The old
//   composition branch scored length x log2(alphabet), which is only true for a RANDOM
//   string; for a patterned one it over-scored by 40-70 bits, so the 65-bit floor admitted
//   "Password123!" (79), "qwertyuiop123!" (86) and "Tr0ub4dor&3" (72) - the very shapes a
//   cracking run tries first. Since the keyword IS the encryption key, that gate was the
//   only thing between a stolen dump and the phrase.
//   The old estimate is now an UPPER BOUND, taken as a minimum against a structural
//   ceiling: a word-shaped run costs what a word costs, not what its characters would be
//   worth if they were random. The WORD branch is unchanged on purpose - four words from a
//   2048-word list really is 44 bits - which also keeps the app's own 7-word generator
//   (~84 bits) passing its own floor. All arithmetic is integer centibits against a shared
//   table, never log(), so the PHP and JavaScript copies cannot drift and show a meter
//   value the server then refuses.
// Passwords, seasons and patterns that appear at the top of every cracking list. Lowercase, and
// compared only after leet-normalisation. Deliberately NOT a general dictionary: the structural
// rules below do the heavy lifting, so this only has to catch the outright notorious.
const CV_KW_BLOCK = [
 'password','passwort','contrasena','pass','passw0rd','p4ssword','letmein','welcome','admin',
 'administrator','root','toor','login','logon','user','guest','test','testing','demo','sample',
 'qwerty','qwertyuiop','qwertz','azerty','asdf','asdfgh','asdfghjk','zxcv','zxcvbn','wasd',
 'abc','abcd','abcde','abcdef','iloveyou','trustno','starwars','superman','batman','pokemon',
 'football','baseball','basketball','soccer','hockey','sunshine','princess','flower','butterfly',
 'chocolate','cookie','freedom','whatever','nothing','secret','private','hidden','safe','secure',
 'money','cash','bank','wallet','seed','phrase','mnemonic','recovery','backup','vault','coldvault',
 'bitcoin','satoshi','crypto','blockchain','hodl','moon','mining','miner','hash','block',
 'summer','winter','spring','autumn','fall','january','february','march','april','june','july',
 'august','september','october','november','december','monday','friday','today','tomorrow',
 'dragon','monkey','shadow','master','ninja','hunter','killer','ranger','tigger','charlie',
 'jordan','michael','jennifer','thomas','robert','daniel','matthew','george','ashley','amanda',
 'computer','internet','google','samsung','apple','windows','linux','server','database','oracle',
 'liverpool','arsenal','chelsea','barcelona','madrid','manchester','love','hello','world','yes','no',
];

const CV_LOG2 = [   // centibits: round(log2(charset) * 100)
    10 => 332, 26 => 470, 33 => 504, 36 => 517, 43 => 543, 52 => 570,
    59 => 588, 62 => 595, 69 => 611, 85 => 641, 95 => 657,
];
const CV_CB_LETTER = 470;   // log2(26) - a letter in a non-word run
const CV_CB_DIGIT  = 332;   // log2(10)
const CV_CB_SYMBOL = 450;   // a printable symbol, conservatively
const CV_CB_WORD   = 1300;  // an unknown word: ~log2(8000) common words
const CV_CB_KNOWN  = 700;   // a word from the block list above: ~log2(128)
const CV_CB_SEQ    = 700;   // a year, or a sequential/repeating digit run










// 2026-09-08 (internal audit F1): the browser-side twin of cv_entropy(), returned as text so
//   that BOTH pages that show a strength meter emit the SAME code. They used not to: the main
//   page printed it as raw output while render_redeem() built its own copy called rEnt() inside
//   a string, and when the estimator was rewritten only the first was updated - so the redeem
//   meter told a guest "~86 bits, accepted" for a keyboard walk the server then refused at ~18.
//   One source, two emissions: they cannot drift again. Must stay numerically identical to
//   cv_entropy() above - the cross-check is 3,414 candidates including multibyte and emoji.
function cv_kw_meter_js() {
    return <<<'CVJS'
var CV_KW_BLOCK=['password','passwort','contrasena','pass','passw0rd','p4ssword','letmein','welcome','admin',
'administrator','root','toor','login','logon','user','guest','test','testing','demo','sample',
'qwerty','qwertyuiop','qwertz','azerty','asdf','asdfgh','asdfghjk','zxcv','zxcvbn','wasd',
'abc','abcd','abcde','abcdef','iloveyou','trustno','starwars','superman','batman','pokemon',
'football','baseball','basketball','soccer','hockey','sunshine','princess','flower','butterfly',
'chocolate','cookie','freedom','whatever','nothing','secret','private','hidden','safe','secure',
'money','cash','bank','wallet','seed','phrase','mnemonic','recovery','backup','vault','coldvault',
'bitcoin','satoshi','crypto','blockchain','hodl','moon','mining','miner','hash','block',
'summer','winter','spring','autumn','fall','january','february','march','april','june','july',
'august','september','october','november','december','monday','friday','today','tomorrow',
'dragon','monkey','shadow','master','ninja','hunter','killer','ranger','tigger','charlie',
'jordan','michael','jennifer','thomas','robert','daniel','matthew','george','ashley','amanda',
'computer','internet','google','samsung','apple','windows','linux','server','database','oracle',
'liverpool','arsenal','chelsea','barcelona','madrid','manchester','love','hello','world','yes','no'];
var CV_LOG2={10:332,26:470,33:504,36:517,43:543,52:570,59:588,62:595,69:611,85:641,95:657};
var CV_CB_LETTER=470,CV_CB_DIGIT=332,CV_CB_SYMBOL=450,CV_CB_WORD=1300,CV_CB_KNOWN=700,CV_CB_SEQ=700;
function cvLeet(s){var m={'0':'o','1':'i','3':'e','4':'a','5':'s','7':'t','8':'b','@':'a','$':'s'},o='';s=s.toLowerCase();
  for(var i=0;i<s.length;i++)o+=(m[s[i]]||s[i]);return o;}
/* 2026-09-08 (Pass 6): twin of cv_affix() in PHP - the longest run two tokens share at the
   START or the END. ⚠️ Keep identical; the server ENFORCES the floor this feeds. */
function cvAffix(a,b){var n=Math.min(a.length,b.length),i=0,j=0;
  while(i<n&&a.charAt(i)===b.charAt(i))i++;
  while(j<n&&a.charAt(a.length-1-j)===b.charAt(b.length-1-j))j++;
  return i>j?i:j;}
function cvWordShaped(r){if(r.length<3)return false;var v=(r.match(/[aeiouy]/g)||[]).length;return v*5>=r.length;}
/* 2026-09-08: twin of cv_is_repeat_or_run() in PHP. One repeated character, or a straight run
   through the alphabet either way - neither is a word, so neither earns word credit. */
function cvRepeatOrRun(t){if(t.length<3)return false;
  var i,same=true;for(i=1;i<t.length;i++)if(t[i]!==t[0]){same=false;break;}
  if(same)return true;
  var az='abcdefghijklmnopqrstuvwxyz';
  return az.indexOf(t)>=0||az.split('').reverse().join('').indexOf(t)>=0;}
function cvIsWalk(a){var n=a.length;if(n<4)return false;
  var rows=['qwertyuiop','asdfghjkl','zxcvbnm','1234567890','abcdefghijklmnopqrstuvwxyz'];
  for(var k=0;k<rows.length;k++){var r=rows[k],rr=r.split('').reverse().join('');
    for(var len=n;len>=4;len--)for(var i=0;i+len<=n;i++){var seg=a.substr(i,len);
      if(len*10>=n*7&&(r.indexOf(seg)>=0||rr.indexOf(seg)>=0))return true;}}
  return false;}
function cvDigitsCheap(d){var n=d.length;if(n>=2){var u={},c=0;for(var i=0;i<n;i++)if(!u[d[i]]){u[d[i]]=1;c++;}if(c===1)return true;}
  if(n===4&&(d.substr(0,2)==='19'||d.substr(0,2)==='20'))return true;
  if(n>=3&&('1234567890'.indexOf(d)>=0||'0987654321'.indexOf(d)>=0))return true;return false;}
function cvPerChar(v){var cs=0;if(/[a-z]/.test(v))cs+=26;if(/[A-Z]/.test(v))cs+=26;
  if(/[0-9]/.test(v))cs+=10;if(/[^A-Za-z0-9]/.test(v))cs+=33;return CV_LOG2[cs]||100;}
function cvKwCap(v){var chars=Array.from(v),n=chars.length,u={},d=0;
  for(var i=0;i<n;i++)if(!u[chars[i]]){u[chars[i]]=1;d++;}
  var per=cvPerChar(v),leet=cvLeet(v),alnum=leet.replace(/[^a-z0-9]/g,''),letters=leet.replace(/[^a-z]/g,'');
  /* 2026-09-08 (second independent review): these three rules must stay equivalent to
     cv_kw_cap() in PHP - U+FEFF grouped with whitespace, a repeat/alphabet-run charged as a
     sequence rather than a word, and each DISTINCT symbol charged once. The symbol dedupe uses an
     ARRAY, not an object: sym["constructor"] is truthy from the prototype. */
  var cap=0,toks=leet.match(/[a-z]+|[0-9]+|[\s﻿]+|[^a-z0-9\s﻿]/gu)||[],sym=[],seen=[];
  for(var t=0;t<toks.length;t++){var tok=toks[t];
    if(/^[\s﻿]+$/.test(tok))continue;
    if(/^[a-z]+$/.test(tok)){
      /* 2026-09-08 (Pass 6): pay only for what is NEW against earlier tokens. Twin of the
         novelty note in cv_kw_cap(); min() never max(), so an affix can only lower a charge. */
      var novel=tok.length,q;
      for(q=0;q<seen.length;q++){var nv=tok.length-cvAffix(seen[q],tok);if(nv<novel)novel=nv;}
      seen.push(tok);
      var charge;
      if(cvRepeatOrRun(tok))charge=CV_CB_SEQ;
      else if(cvWordShaped(tok))charge=(CV_KW_BLOCK.indexOf(tok)>=0?CV_CB_KNOWN:CV_CB_WORD);
      else charge=tok.length*per;
      cap+=Math.min(charge,novel*per);}
    else if(/^[0-9]+$/.test(tok))cap+=(cvDigitsCheap(tok)?CV_CB_SEQ:tok.length*per);
    else if(sym.indexOf(tok)<0){sym.push(tok);cap+=per;}}
  if(letters!==''&&CV_KW_BLOCK.indexOf(letters)>=0)cap=Math.min(cap,1200);
  if(cvIsWalk(alnum))cap=Math.min(cap,1800);
  if(n>0&&d<=4)cap=Math.min(cap,1200);
  return cap;}
function cvEntropy(v){if(!v)return 0;
  var chars=Array.from(v),n=chars.length,u={},dd=0;
  for(var i=0;i<n;i++)if(!u[chars[i]]){u[chars[i]]=1;dd++;}
  var t=v.split(/[^A-Za-z0-9]+/).filter(function(x){return x.length>=3&&/^[A-Za-z]+$/.test(x);}),cb;
  if(t.length>=3){var w=[];t.forEach(function(x){var k=x.toLowerCase();if(w.indexOf(k)<0)w.push(k);});
    cb=w.length*1100;if(/[A-Z]/.test(v))cb+=200;if(/[0-9]/.test(v))cb+=300;if(/[^A-Za-z0-9 \-]/.test(v))cb+=400;}
  else{cb=Math.min(n,2*dd)*cvPerChar(v);}
  return Math.round(Math.min(cb,cvKwCap(v))/100);}
CVJS;
}



function invite_fmt($c)   { return trim(chunk_split($c, 4, ' ')); }

// Who can open this vault. Labels are APP_KEY-encrypted at rest.
function vault_keyslots($con, $vid) {
    $st = mysqli_prepare($con,
        "SELECT k.id, k.user_id, k.label_enc, k.created_at, k.last_used_at, u.username
         FROM vault_keyslot k LEFT JOIN vault_users u ON u.id = k.user_id
         WHERE k.vault_id = ? ORDER BY k.id");
    if (!$st) return [];
    mysqli_stmt_bind_param($st, 'i', $vid);
    mysqli_stmt_execute($st);
    $res = mysqli_stmt_get_result($st); $out = [];
    while ($res && ($r = mysqli_fetch_assoc($res))) {
        $r['label'] = ak_decrypt($r['label_enc'], ak_ctx_label($vid));
        if ($r['label'] === false) $r['label'] = '(unreadable)';
        unset($r['label_enc']);
        $out[] = $r;
    }
    return $out;
}

// Invites still open: not redeemed, not expired, not burned by failed attempts.
function vault_invites_pending($con, $vid) {
    $st = mysqli_prepare($con,
        "SELECT id, label_enc, created_at, expires_at, fails
         FROM vault_invite
         WHERE vault_id = ? AND used_at IS NULL AND expires_at > NOW() AND fails < ?
         ORDER BY id");
    if (!$st) return [];
    $max = INVITE_MAX_FAILS;
    mysqli_stmt_bind_param($st, 'ii', $vid, $max);
    mysqli_stmt_execute($st);
    $res = mysqli_stmt_get_result($st); $out = [];
    while ($res && ($r = mysqli_fetch_assoc($res))) {
        $r['label'] = ak_decrypt($r['label_enc'], ak_ctx_label($vid));
        if ($r['label'] === false) $r['label'] = '(unreadable)';
        unset($r['label_enc']);
        $out[] = $r;
    }
    return $out;
}

/* ================= TOTP auth gate (2026-09-01) ================= */
function auth_shell($tagline, $inner, $qrScript = null) {
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8">'
       . '<meta name="viewport" content="width=device-width, initial-scale=1">'
       . '<meta name="robots" content="noindex, nofollow">'
       . '<meta http-equiv="Cache-Control" content="no-store, no-cache, must-revalidate, max-age=0">'
       . '<title>Coldvault</title>' . '<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI+PHJlY3Qgd2lkdGg9IjI0IiBoZWlnaHQ9IjI0IiByeD0iNSIgZmlsbD0iIzBhMGMwZCIvPjxnIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzVmZTNjMyIgc3Ryb2tlLXdpZHRoPSIxLjkiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCI+PHJlY3QgeD0iNC41IiB5PSIxMC41IiB3aWR0aD0iMTUiIGhlaWdodD0iOS41IiByeD0iMiIvPjxwYXRoIGQ9Ik04IDEwLjVWN2E0IDQgMCAwIDEgOCAwdjMuNSIvPjxjaXJjbGUgY3g9IjEyIiBjeT0iMTUuNSIgcj0iMS4zIiBmaWxsPSIjNWZlM2MzIiBzdHJva2U9Im5vbmUiLz48L2c+PC9zdmc+">'
       . '<link rel="stylesheet" href="'.APP_BASE.'style.css"></head><body><div class="wrap">'
       . '<div class="top"><div class="brand"><div class="mark"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="10.5" width="16" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/><circle cx="12" cy="15.5" r="1.4"/></svg></div>'
       . '<div><h1>Cold<span class="b">vault</span><span class="cursor"></span></h1><div class="tagline">'.h($tagline).'</div></div></div></div>'
       . '<div class="card"><div class="authpane auth-narrow">'.$inner.'</div></div>'
       . '<div class="foot">coldvault &middot; authenticator required &middot; <a href="'.APP_BASE.'help/">help &amp; security</a></div></div>';
    if ($qrScript !== null) echo '<script src="'.APP_BASE.'qrcode.js"></script><script nonce="'.CSP_NONCE.'">'.$qrScript.'</script>';
    echo cv_busy_js();
    echo '<script nonce="'.CSP_NONCE.'">try{if(window.history&&history.replaceState)history.replaceState(null,"",location.pathname);}catch(e){}</script></body></html>';
}
// 2026-09-03: shared submit-feedback script. Swaps a submit button for a spinner +
//   label so a 1-4s PBKDF2 request never looks like a dead click. Skips forms whose
//   submit was already cancelled (failed validation, or an AJAX handler taking over).
function cv_busy_js() {
    // 2026-09-03: the JS body stays in a NOWDOC (no PHP interpolation, so nothing in it
    //   can be mangled), and the tag is concatenated around it to carry the nonce.
    $js = <<<'JS'
(function(){
  function busy(b,label){ if(!b||b.dataset.busy) return; b.dataset.busy='1'; b.dataset.html=b.innerHTML;
    b.classList.add('loading'); b.innerHTML='<span class="spin"></span> '+label;
    setTimeout(function(){ b.disabled=true; },0); }            // disable AFTER the form serialises
  function idle(b){ if(!b||!b.dataset.busy) return; b.disabled=false; b.classList.remove('loading');
    b.innerHTML=b.dataset.html; delete b.dataset.busy; delete b.dataset.html;
    if(b.form&&b.form.dataset.cvbusy) delete b.form.dataset.cvbusy; }
  window.cvBusy=busy; window.cvIdle=idle;

  /* 2026-09-03: every on*="..." attribute in the app now arrives here instead, as
     data-cv="<action>". Attributes cannot be nonced - that is the whole reason
     script-src had to allow 'unsafe-inline' - and one delegated listener replaces all
     23 of them. e.target is usually the <svg> inside a button, hence closest().
     ACT is an explicit allow-list, tested with ===1 so an inherited property name like
     "constructor" cannot slip through: markup injected into the page therefore gets no
     further than toggling a help panel, even though data attributes need no nonce. */
  var ACT={cvKeep:1,cvHelp:1,cvKwHelp:1,cvSeedHelp:1,cvSecHelp:1,toggleMask:1,editMode:1,
           cvGenKeyword:1,clearAll:1,idleStay:1,idleLogoutNow:1,ivCopy:1,rGen:1};
  document.addEventListener('click',function(e){
    var el=(e.target&&e.target.closest)?e.target.closest('[data-cv]'):null;
    if(!el) return;
    var a=el.getAttribute('data-cv');
    if(a==='eye'){ var i=document.getElementById(el.getAttribute('data-cv-for'));
                   if(i) i.type=(i.type==='password'?'text':'password'); return; }
    if(a==='peek'){ if(typeof window.peek==='function') window.peek(el.getAttribute('data-cv-for'),el); return; }
    if(a==='reload'){ location.reload(); return; }
    if(ACT[a]!==1) return;
    var fn=window[a]; if(typeof fn==='function') fn.call(el);
  },false);

  document.addEventListener('change',function(e){
    var el=(e.target&&e.target.closest)?e.target.closest('[data-cv-change]'):null;
    if(!el||el.getAttribute('data-cv-change')!=='cvSetCount') return;
    if(typeof window.cvSetCount==='function') window.cvSetCount(el.value);
  },false);

  /* Registered BEFORE the busy listener below, deliberately: it has to be able to
     preventDefault() first, so the spinner never starts on a form that failed
     validation. The old inline submit attribute gave that ordering for free, because an
     attribute handler runs at the element, before anything bound on document. */
  document.addEventListener('submit',function(e){
    var f=e.target;
    if(!f||!f.getAttribute) return;
    var cvv=f.getAttribute('data-cv-validate');
    /* 2026-09-08 (Pass 7): a second validator. Compared by NAME against an explicit list and
       dispatched by explicit branch - deliberately NOT window[cvv](), which is what SECURITY.md
       records as avoided so injected markup can never reach an arbitrary global. Add a branch
       here for each new validator; do not turn this into a lookup. */
    if(cvv==='validateCreate'){ if(typeof window.validateCreate==='function'&&!window.validateCreate()) e.preventDefault(); return; }
    if(cvv==='validateRekey'){  if(typeof window.validateRekey==='function' &&!window.validateRekey())  e.preventDefault(); return; }
  },false);

  document.addEventListener('submit',function(e){
    var f=e.target; if(!f||f.tagName!=='FORM') return;
    if(f.dataset.cvbusy){ e.preventDefault(); return; }   // already submitted: block Enter-key repeats
    if(e.defaultPrevented) return;                        // validation failed, or AJAX took over
    var b=f.querySelector('button[type="submit"]')||f.querySelector('button:not([type])');
    if(b){ f.dataset.cvbusy='1'; busy(b, b.getAttribute('data-busytext')||'Working\u2026'); }
  },false);
})();
JS;
    return '<script nonce="' . CSP_NONCE . '">' . $js . '</script>';
}

// 2026-09-03: send someone back where they were headed after signing in. Only a
//   whitelisted screen NAME is remembered, never a URL, so this cannot be turned
//   into an open redirect. Reading it also clears it.
function auth_after_login_url() {
    $map = ['redeem' => 'redeem/', 'security' => 'security/'];
    $w = $_SESSION['cv_after'] ?? '';
    unset($_SESSION['cv_after']);
    return APP_BASE . ($map[$w] ?? '');
}

function captcha_field() {
    return '<label class="fl" for="cap" style="margin-top:14px">Human check</label>'
        . '<div class="caprow"><img class="capimg" src="'.APP_BASE.'captcha.php?'.bin2hex(random_bytes(4)).'" alt="captcha" width="190" height="62">'
        . '<input id="cap" name="captcha" type="text" autocomplete="off" autocorrect="off" autocapitalize="characters" spellcheck="false" placeholder="type the characters"></div>';
}
function render_login($err, $needCaptcha, $prefill) {
    $e = $err ? '<div class="banner bad"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span>'.h($err).'</span></div>' : '';
    $cap = $needCaptcha ? captcha_field() : '';
    $ctx = (($_SESSION['cv_after'] ?? '') === 'redeem')
        ? '<div class="banner ok"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span>Sign in first and we will take you straight to your invite. No account yet? Use <b>Create account</b> below &mdash; it only takes a minute.</span></div>'
        : '';
    $inner = '<h2 class="at">Sign in</h2><p class="lead">Enter your username and the current 6-digit code from your authenticator app. A backup code also works.</p>'.$ctx.$e
        . '<details class="hnote"><summary>Which code? Lost your phone?</summary><div>Enter the current 6-digit code from your authenticator app (Google Authenticator, Authy, 1Password, and similar). It rotates every 30 seconds. If you do not have your phone, type one of your one-time backup codes instead.</div></details>'
        . '<form method="POST" action="" autocomplete="off"><input type="hidden" name="action" value="login">'
        . cv_csrf_field()
        . '<label class="fl" for="lu">Username</label><div class="field"><input id="lu" name="username" type="text" value="'.h($prefill).'" autocomplete="username" autocorrect="off" autocapitalize="off" spellcheck="false" autofocus></div>'
        . '<label class="fl" for="lc">Code</label><input id="lc" class="codebig" name="code" type="tel" inputmode="numeric" autocomplete="one-time-code" placeholder="000000">'
        . $cap
        . '<div class="row" style="margin-top:16px"><button class="btn btn-primary" type="submit" data-busytext="Signing in…"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M5 12h14M13 6l6 6-6 6"/></svg> Sign in</button>'
        . '<a class="btn btn-ghost" href="'.APP_BASE.'register/">Create account</a></div></form>';
    auth_shell('sign in', $inner);
}
function render_register_start($err, $prefill) {
    $e = $err ? '<div class="banner bad"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span>'.h($err).'</span></div>' : '';
    $inner = '<h2 class="at">Create account</h2><p class="lead">Pick a username and solve the check. Next you will scan a QR into your authenticator app.</p>'.$e
        . '<form method="POST" action="" autocomplete="off"><input type="hidden" name="action" value="register_start">'
        . cv_csrf_field()
        . '<label class="fl" for="ru">Username</label><div class="field"><input id="ru" name="username" type="text" value="'.h($prefill).'" placeholder="3-32 chars: letters, numbers, . _ -" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" autofocus></div>'
        . '<input type="text" name="website" value="" tabindex="-1" autocomplete="off" style="position:absolute;left:-9999px;width:1px;height:1px;opacity:0" aria-hidden="true">'
        . captcha_field()
        . '<div class="row" style="margin-top:16px"><button class="btn btn-primary" type="submit" data-busytext="Checking…"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M5 12h14M13 6l6 6-6 6"/></svg> Continue</button>'
        . '<a class="btn btn-ghost" href="'.APP_BASE.'">Have an account? Sign in</a></div></form>';
    auth_shell('create account', $inner);
}
function render_register_confirm($username, $secretB32, $err) {
    $uri = otpauth_uri($secretB32, $username);
    $e = $err ? '<div class="banner bad"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span>'.h($err).'</span></div>' : '';
    $grouped = trim(chunk_split($secretB32, 4, ' '));
    $inner = '<h2 class="at">Set up your authenticator</h2>'
        . '<ol class="steps"><li>Open Google Authenticator, Authy, 1Password, or similar.</li><li>Scan this QR (it saves as <b>'.h(OTP_ISSUER).'</b>).</li><li>Enter the 6-digit code it shows to finish.</li></ol>'
        . '<div class="qrbox" id="qrbox"></div><div class="mkey">'.h($grouped).'</div>'.$e
        . '<form method="POST" action="" autocomplete="off" style="margin-top:16px"><input type="hidden" name="action" value="register_confirm">'
        . cv_csrf_field()
        . '<input class="codebig" name="code" type="tel" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" autofocus>'
        . '<div class="row" style="margin-top:16px"><button class="btn btn-primary" type="submit" data-busytext="Verifying…"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M20 6 9 17l-5-5"/></svg> Verify &amp; activate</button></div></form>';
    $script = 'var qr=qrcode(0,"M");qr.addData('.json_encode($uri, JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT).');qr.make();document.getElementById("qrbox").innerHTML=qr.createSvgTag({cellSize:5,margin:1});';
    auth_shell('for '.h($username), $inner, $script);
}
function render_backup_codes($codes, $username) {
    $cells = '';
    foreach ($codes as $c) $cells .= '<div>'.h(fmt_backup_code($c)).'</div>';
    $inner = '<h2 class="at">Save your backup codes</h2><p class="lead">If you lose your phone, each code below logs <b>'.h($username).'</b> in <b>once</b>. Keep them somewhere safe and offline &mdash; they are shown only now.</p>'
        . '<div class="bcodes">'.$cells.'</div>'
        . '<div class="warn">These are not shown again.</div>'
        . '<div class="row" style="margin-top:18px"><a class="btn btn-primary" href="'.auth_after_login_url().'"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M5 12h14M13 6l6 6-6 6"/></svg> I saved them &mdash; continue</a></div>';
    auth_shell('backup codes', $inner);
}

// 2026-09-01: standalone public Help & security page (no secrets; readable while signed out).
function render_help() {
    $B = APP_BASE;
    $ico = 'PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI+PHJlY3Qgd2lkdGg9IjI0IiBoZWlnaHQ9IjI0IiByeD0iNSIgZmlsbD0iIzBhMGMwZCIvPjxnIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzVmZTNjMyIgc3Ryb2tlLXdpZHRoPSIxLjkiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCI+PHJlY3QgeD0iNC41IiB5PSIxMC41IiB3aWR0aD0iMTUiIGhlaWdodD0iOS41IiByeD0iMiIvPjxwYXRoIGQ9Ik04IDEwLjVWN2E0IDQgMCAwIDEgOCAwdjMuNSIvPjxjaXJjbGUgY3g9IjEyIiBjeT0iMTUuNSIgcj0iMS4zIiBmaWxsPSIjNWZlM2MzIiBzdHJva2U9Im5vbmUiLz48L2c+PC9zdmc+';
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8">'
       . '<meta name="viewport" content="width=device-width, initial-scale=1">'
       . '<meta name="robots" content="noindex, nofollow">'
       . '<meta http-equiv="Cache-Control" content="no-store, no-cache, must-revalidate, max-age=0">'
       . '<title>Coldvault &mdash; Help &amp; security</title>'
       . '<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,'.$ico.'">'
       . '<link rel="stylesheet" href="'.$B.'style.css"></head><body><div class="wrap helpwrap">'
       . '<div class="top"><div class="brand"><div class="mark"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="10.5" width="16" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/><circle cx="12" cy="15.5" r="1.4"/></svg></div>'
       . '<div><h1>Cold<span class="b">vault</span></h1><div class="tagline">help &amp; security</div></div></div>'
       . '<a class="btn btn-ghost" href="'.$B.'"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M19 12H5M11 6l-6 6 6 6"/></svg> Back to vault</a></div>';
    echo <<<'HTML'
<p class="help-intro">Plain-language notes on how Coldvault protects your seed &mdash; and what the words on the screen actually mean. Nothing here is secret; it is the same design whether or not you are signed in. Tap any question to expand it.</p>
<div class="help-toc"><a href="#s1">Seed vs keyword</a><a href="#s2">Is 84 bits enough?</a><a href="#s3">Your seed phrase</a><a href="#s4">AES-256-GCM</a><a href="#s5">PBKDF2 &amp; 450k</a><a href="#s6">Zero-trace</a><a href="#s7">PIN &amp; passphrase</a><a href="#s8">Timers &amp; logout</a><a href="#s9">Lost keyword</a><a href="#s10">Lost your phone</a><a href="#s11">Sharing a vault</a></div>

<details class="qa" id="s1">
  <summary><span class="qn">01</span><span>The two secrets people mix up: your <b>seed</b> vs your <b>keyword</b></span><svg class="chev" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg></summary>
  <div class="qa-body">
    <p>Coldvault involves two different secrets, and almost every security question comes from confusing them.</p>
    <p><b>Your seed</b> &mdash; your recovery words &mdash; is your wallet&rsquo;s real key. Whoever holds it controls the coins. Your wallet created it; Coldvault only stores an encrypted copy. It carries about <span class="m">256 bits</span> of entropy.</p>
    <p><b>Your keyword</b> is the password that encrypts that stored copy. Its only job is to stop someone who steals the encrypted database from reading your seed. It is not part of your wallet and never touches it.</p>
    <p>Why this matters: the &ldquo;you need at least 128 bits&rdquo; rule you may have read is about the <b>seed / key</b>, not the keyword. Two different jobs, two different bars &mdash; see the next section.</p>
  </div>
</details>

<details class="qa" id="s2">
  <summary><span class="qn">02</span><span>Is 84 bits low? For a keyword, no &mdash; it is very strong</span><svg class="chev" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg></summary>
  <div class="qa-body">
    <p>&ldquo;Bits&rdquo; measure how many guesses an attacker needs &mdash; each extra bit <b>doubles</b> it. 84 bits is about 1.9 &times; 10<sup>25</sup> guesses (19 septillion).</p>
    <p>The 128-bit bar you have heard of is for <b>raw cryptographic keys</b>, which an attacker can test at full hardware speed &mdash; billions per second, no slowdown &mdash; plus a safety margin for future and quantum computers. <b>Your keyword is not attacked that way.</b></p>
    <p>Before a single keyword guess can even be checked, Coldvault runs it through <b>PBKDF2 450,000 times</b> (next section). That makes every guess about 450,000&times; slower. At 84 bits, a 100-GPU cracking farm would need <b>hundreds of billions of years</b>. There is no realistic attack.</p>
    <table class="help-tt">
      <tr><th>Generated keyword</th><th>Approx. entropy</th></tr>
      <tr><td>7 words + number + symbol</td><td>~84 bits</td></tr>
      <tr><td>12 words</td><td class="ok">~143 bits</td></tr>
      <tr><td>16 words</td><td class="ok">~187 bits</td></tr>
    </table>
    <div class="help-callout"><b>Bottom line:</b> past ~100 bits with the KDF, extra keyword bits lower an already-zero real-world risk to&hellip; still zero &mdash; it is peace of mind, which is a fine reason to go longer. The secret that genuinely needs 128+ bits is your <b>seed</b>, and a 24-word phrase already has ~256.</div>
  </div>
</details>

<details class="qa" id="s3">
  <summary><span class="qn">03</span><span>Your seed phrase &mdash; the 24 words</span><svg class="chev" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg></summary>
  <div class="qa-body">
    <p>A BIP39 recovery phrase drawn from a fixed 2,048-word list. <b>24 words = 256 bits</b> of entropy; <b>12 words = 128 bits</b>, which is still far beyond brute force. Coldvault accepts every standard length &mdash; 12, 15, 18, 21 or 24 for BIP39, and 20 or 33 for the Shamir-style shares (SLIP-39) that some hardware wallets produce &mdash; so store whatever your wallet actually gave you rather than padding it. This <i>is</i> your wallet &mdash; anyone with the words (plus your passphrase, if you use one) can spend your coins.</p>
    <!-- 2026-12-07 (PQ 3f): encryption now happens in the browser, not on the server -->
    <p><b>Coldvault never generates your seed and never keeps it in the clear.</b> You bring your existing phrase; it is encrypted <b>in your browser</b> before anything is sent, so the server only ever receives and stores ciphertext, and it is wiped from the screen when you leave.</p>
    <p>The weak-wallet stories you may have read (for example &ldquo;Milk Sad&rdquo;) were about wallets that <i>generated</i> seeds with too little randomness, making them crackable. Coldvault does not generate seeds, so that whole class of bug does not apply here.</p>
  </div>
</details>

<details class="qa" id="s4">
  <summary><span class="qn">04</span><span>What is <span class="m">AES-256-GCM</span>?</span><svg class="chev" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg></summary>
  <div class="qa-body">
    <p><b>AES-256</b> is the cipher that actually encrypts your seed &mdash; the same algorithm used to protect top-secret government data, with a 256-bit key.</p>
    <p><b>GCM</b> adds tamper-detection: it can tell if the stored ciphertext was altered, and a wrong keyword <b>fails cleanly</b> &mdash; you simply get &ldquo;no vault matches,&rdquo; never a partial or garbled leak. That leaves an attacker no &ldquo;oracle&rdquo; to probe.</p>
    <p>Every vault gets its own random <b>salt</b> and <b>nonce</b>, so two vaults encrypted with the same keyword still look completely different on disk.</p>
  </div>
</details>

<details class="qa" id="s5">
  <summary><span class="qn">05</span><span>What is <span class="m">PBKDF2</span>, and why 450,000 rounds?</span><svg class="chev" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg></summary>
  <div class="qa-body">
    <p>A <b>KDF</b> (key-derivation function) turns your human keyword into the 256-bit key that AES needs. <b>PBKDF2</b> does it by hashing the keyword over and over &mdash; here, <b>450,000 times</b>.</p>
    <p>That repetition is the point: it makes <b>every guess an attacker tries about 450,000&times; more expensive</b>, while costing you only a fraction of a second once. This is exactly why an 84-bit keyword is safe &mdash; the KDF multiplies the attacker&rsquo;s cost enormously.</p>
    <p>The round count is stored <b>per vault</b>, so raising it later never breaks vaults you already saved &mdash; each keeps the number it was created with until you re-save it.</p>
  </div>
</details>

<details class="qa" id="s6">
  <summary><span class="qn">06</span><span>What &ldquo;zero-trace&rdquo; means</span><svg class="chev" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg></summary>
  <div class="qa-body">
    <p>Coldvault deliberately keeps as little as possible:</p>
    <!-- 2026-12-07 (PQ 3f): keyword and seed now never leave the browser -->
    <p>&bull; Your <b>keyword never leaves your browser.</b> It derives the key there and is then discarded; the server only receives a one-way proof of it, never the keyword itself &mdash; so there is nothing to store or log.<br>
    &bull; Only <b>ciphertext</b> reaches the database; your seed never appears in a database query or log.<br>
    &bull; Your keyword and seed are <b>never sent at all</b> &mdash; only encrypted data and that one-way proof travel, and never in the URL. Even a recording of the connection decrypted years from now (for example by a future quantum computer) would hold nothing a copy of the database does not.<br>
    &bull; Pages are served <span class="m">no-store</span>, so the browser will not cache them, and fields are wiped when you leave or switch tabs.<br>
    &bull; One small cookie stays after you sign out, for up to 180 days. It only tells Coldvault that this browser has signed in before, so you can still get in if somebody floods your account with wrong codes. It does not contain your name and cannot sign anyone in. Clear it whenever you like.</p>
  </div>
</details>

<details class="qa" id="s7">
  <summary><span class="qn">07</span><span>PIN and Passphrase (the BIP39 &ldquo;25th word&rdquo;)</span><svg class="chev" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg></summary>
  <div class="qa-body">
    <p><b>PIN</b> (optional) is just a convenient place to keep a device PIN alongside the phrase. Coldvault stores it as one more secret; it is not part of the encryption.</p>
    <p><b>Passphrase</b> (optional) is the BIP39 &ldquo;25th word.&rdquo; Combined with your recovery words it derives a <b>completely separate, hidden wallet</b>. It is a wallet feature, not a Coldvault feature.</p>
    <p>So: if your wallet uses one, store the <b>exact same</b> passphrase here &mdash; character for character, or it opens a different (empty) wallet. Storing an existing wallet? Type the passphrase it already uses, or leave the field blank. Do not invent a new one here.</p>
  </div>
</details>

<details class="qa" id="s8">
  <summary><span class="qn">08</span><span>The reveal timer and the auto-logout</span><svg class="chev" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg></summary>
  <div class="qa-body">
    <p><b>60-second reveal timer.</b> Once a vault is decrypted on screen it hides itself after 60 seconds. Tap the clock to reset it and keep it open. Switching browser tabs or reloading the page also re-locks it at once &mdash; the decrypted words are never left sitting on a page you could reload into.</p>
    <p><b>13-minute idle logout.</b> If you do not interact for 13 minutes, a &ldquo;Still there?&rdquo; prompt appears with a 60-second countdown; ignore it and you are signed out. Any click or keypress before then quietly keeps your session alive.</p>
  </div>
</details>

<details class="qa" id="s9">
  <summary><span class="qn">09</span><span>What if I lose my keyword?</span><svg class="chev" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg></summary>
  <div class="qa-body">
    <p>Because the keyword is never stored, <b>nobody &mdash; including us &mdash; can recover or reset it.</b> Lose it and that vault&rsquo;s contents are gone for good. That is the trade for zero-trace security: no backdoor, no &ldquo;forgot password&rdquo; email.</p>
    <p>So save your keyword in a password manager the moment you create it. And remember it only protects the <b>copy stored here</b> &mdash; your real backup is still your seed phrase, kept safely offline.</p>
  </div>
</details>

<details class="qa" id="s10">
  <summary><span class="qn">10</span><span>What if I lose the phone with my authenticator app?</span><svg class="chev" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg></summary>
  <div class="qa-body">
    <p><b>If you saved your backup codes</b> &mdash; the eight codes shown once when you signed up &mdash; you are fine. On the sign-in screen, type a <b>backup code</b> into the code box instead of the 6-digit number. Each code works <b>once</b>.</p>
    <p>Once you are in, open <b>Security</b> and use <b>Replace authenticator device</b> to pair a new phone. You scan a fresh QR and confirm a code from it <b>before anything changes</b>, so you cannot lock yourself out. Then use <b>New backup codes</b> to replace the set you have been eating into. Both actions ask for a current code first, so someone who finds your screen unlocked cannot quietly take the account over.</p>
    <p><b>Worth knowing:</b> each 6-digit code can only be used <b>once</b>. So if you sign in with a code and then straight away enter that same code to authorise a Security action, it will be refused. Wait for your authenticator app to roll over to the next code &mdash; up to 30 seconds &mdash; and use that one. The same goes for backup codes: each is good for a single use.</p>
    <p><b>If you have no backup codes left and no authenticator</b>, there is no automatic reset &mdash; by design there is no email or SMS recovery to attack. Your <b>vaults are still safe</b>: they are encrypted with your keyword, which has nothing to do with the authenticator. But the account cannot be opened without help from whoever runs the server.</p>
    <div class="help-callout"><b>Do this now:</b> open <b>Security</b> and check how many unused backup codes you have. If it is a low number, generate a fresh set and store them offline &mdash; not on the same phone as the authenticator.</div>
  </div>
</details>

<details class="qa" id="s11">
  <summary><span class="qn">11</span><span>Sharing a vault with someone else</span><svg class="chev" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg></summary>
  <div class="qa-body">
    <p>A vault can be opened by more than one person, and <b>each of you uses your own keyword</b>. You never learn theirs and they never learn yours &mdash; there is no shared password to pass around, and changing your own keyword does not disturb anybody else's.</p>
    <p><b>Be clear about what you are giving away.</b> Anyone you invite can open the vault <b>immediately</b> and sees the full seed phrase. This is for someone who should have access <i>today</i> &mdash; a spouse or an equal partner in the funds. It is <i>not</i> the way to leave something to an heir who should only get in later; that needs a different arrangement entirely.</p>
    <p><b>They can read it, not rewrite it.</b> Only the vault's owner can change what it contains, or invite and remove people. Everybody else can open it and read the seed, and that is all. A vault is a backup, so an accidental overwrite by somebody else would be the kind of damage you would not notice until the day you actually needed it.</p>
    <p><b>Handing a vault over.</b> If somebody else should be in charge of it &mdash; a partner taking over the finances, say &mdash; you can transfer ownership to anybody who already has access. They then decide who can open it, and they can remove you. You keep being able to read it with your own keyword. You cannot undo it yourself afterwards: only the new owner can hand it back.</p>
    <p><b>You can take access away &mdash; but not what they have seen.</b> <b>Remove</b> beside someone's name stops them opening the vault ever again, and it does so properly: the vault is re-encrypted under a brand new key, so even a saved copy of their old entry is useless. What it cannot do is un-see anything. If they ever opened the vault they already have your seed phrase, and no software can take that back &mdash; if that worries you, move the funds to a new wallet.</p>
    <p><b>One consequence to know before you remove somebody.</b> Replacing the key invalidates <i>everybody's</i> entry, and only yours can be rebuilt, because only you have typed a keyword. So if three of you share a vault and you remove one, the third person needs a fresh invite too. The app tells you exactly who will be affected before you confirm.</p>
    <p><b>The invite code is a key, not a message.</b> It opens the vault on its own for as long as it lives, which is 72 hours. So hand it over <b>in person</b> if you possibly can, and never send it by email or chat. It is shown to you exactly once, because it is not kept anywhere &mdash; if it goes astray, cancel it and make another.</p>
    <p><b>Why a guest's keyword has to be strong.</b> A shared vault is only as strong as its <b>weakest</b> keyword, since any one of them opens it. That is why a new keyword has to clear a minimum strength before it is accepted, however strong yours already is. Use the generator.</p>
  </div>
</details>
HTML;
    // 2026-09-01: open the <details> section the URL hash points to (deep-links from tooltips + TOC chips).
    echo '<div class="foot">coldvault &middot; plain-language security notes</div></div>'
       . '<script nonce="'.CSP_NONCE.'">(function(){function o(){var id=location.hash.slice(1);if(!id)return;var el=document.getElementById(id);if(el&&el.tagName==="DETAILS"){el.open=true;el.scrollIntoView();}}o();addEventListener("hashchange",o);})();</script>'
       . '</body></html>';
}

// 2026-09-01: account security screens — re-pair authenticator device, regenerate backup codes.
//   Both changes are gated by auth_stepup_check() (current code or backup code).
function sec_banner($err, $msg) {
    $o = '';
    if ($msg) $o .= '<div class="banner ok"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M20 6 9 17l-5-5"/></svg><span>'.h($msg).'</span></div>';
    if ($err) $o .= '<div class="banner bad"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span>'.h($err).'</span></div>';
    return $o;
}
function sec_stepup_field($id) {
    return '<label class="fl" for="'.$id.'">Authorize with a current code</label>'
        . '<div class="field"><input id="'.$id.'" name="stepup" type="text" inputmode="numeric" autocomplete="one-time-code" placeholder="6-digit code or backup code" autocorrect="off" autocapitalize="characters" spellcheck="false"></div>';
}
function render_security($con, $uid, $err = null, $msg = null) {
    // 2026-09-07 (security review): reaching the account page means we are NOT mid re-pair, so drop
    //   any pending new-authenticator secret. Previously "Cancel" (a plain link back here) left it
    //   in the session with no expiry, so someone who had seen the QR could later finish the swap.
    unset($_SESSION['cv_sec_secret'], $_SESSION['cv_sec_secret_ts']);
    $left = bc_unused_count($con, $uid);
    $col  = $left <= 2 ? ' style="color:var(--danger)"' : '';
    $inner = '<h2 class="at">Account security</h2>'
      . '<p class="lead">Signed in as <b>'.h(auth_uname()).'</b>. Unused backup codes: <b'.$col.'>'.$left.'</b>.</p>'
      . '<p class="hint" style="margin-top:-8px">App version <b>'.h(CV_VERSION).'</b></p>'
      . sec_banner($err, $msg)
      . '<details class="hnote"><summary>Lost the phone with your authenticator?</summary><div>Sign in with one of your one-time backup codes, then use <b>Replace authenticator device</b> below to pair a new phone. Finish by generating fresh backup codes. If you have no backup codes left and no authenticator, nobody can reset it from here &mdash; your vaults stay encrypted and safe, but the account cannot be opened.'
      . '<a class="help-more" href="'.APP_BASE.'help/#s10" target="_blank" rel="noopener">Full explanation &rarr;</a></div></details>'
      . '<div class="gridhead"><span class="t">Replace authenticator device</span></div>'
      . '<p class="lead" style="margin-bottom:14px">Pairs a new phone. You scan a fresh QR and confirm it <b>before anything changes</b>, so you cannot lock yourself out.</p>'
      . '<form method="POST" action="" autocomplete="off"><input type="hidden" name="action" value="sec_rekey_start">'
      . cv_csrf_field()
      . sec_stepup_field('su1')
      . '<div class="row"><button class="btn btn-primary" type="submit"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M5 12h14M13 6l6 6-6 6"/></svg> Start</button></div></form>'
      . '<div class="gridhead"><span class="t">New backup codes</span></div>'
      . '<p class="lead" style="margin-bottom:14px">Generates 8 fresh single-use codes and <b>invalidates every current one</b>. They are shown once.</p>'
      . '<form method="POST" action="" autocomplete="off"><input type="hidden" name="action" value="sec_backup">'
      . cv_csrf_field()
      . sec_stepup_field('su2')
      . '<div class="row"><button class="btn btn-primary" type="submit"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M20 6 9 17l-5-5"/></svg> Generate</button></div></form>'
      . '<div class="gridhead"><span class="t">Sign out everywhere else</span></div>'
      . '<p class="lead" style="margin-bottom:14px">Ends every other signed-in session at once, on every other device and browser. This one stays open. Use it if you think someone else may still be signed in as you.</p>'
      . '<form method="POST" action="" autocomplete="off"><input type="hidden" name="action" value="sec_signout_others">'
      . cv_csrf_field()
      . sec_stepup_field('su3')
      . '<div class="row"><button class="btn btn-primary" type="submit"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg> Sign out other sessions</button></div></form>'
      . '<div class="row" style="margin-top:20px"><a class="btn btn-ghost" href="'.APP_BASE.'"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M19 12H5M11 6l-6 6 6 6"/></svg> Back to vault</a></div>';
    auth_shell('account security', $inner);
}
function render_security_rekey($secretB32, $err) {
    $uri = otpauth_uri($secretB32, auth_uname());
    $grouped = trim(chunk_split($secretB32, 4, ' '));
    $inner = '<h2 class="at">Pair a new authenticator</h2>'
      . '<ol class="steps"><li>Open your authenticator app on the new phone.</li><li>Scan this QR (it saves as <b>'.h(OTP_ISSUER).'</b>).</li><li>Enter the 6-digit code it shows to finish.</li></ol>'
      . '<div class="qrbox" id="qrbox"></div><div class="mkey">'.h($grouped).'</div>'
      . sec_banner($err, null)
      . '<div class="warn" style="margin-top:14px">Nothing has changed yet &mdash; your old authenticator keeps working until you confirm below.</div>'
      . '<form method="POST" action="" autocomplete="off" style="margin-top:16px"><input type="hidden" name="action" value="sec_rekey_confirm">'
      . cv_csrf_field()
      . '<input class="codebig" name="code" type="tel" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" autofocus>'
      . '<div class="row" style="margin-top:16px"><button class="btn btn-primary" type="submit"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M20 6 9 17l-5-5"/></svg> Confirm &amp; switch</button>'
      . '<a class="btn btn-ghost" href="'.APP_BASE.'security/">Cancel</a></div></form>';
    $script = 'var qr=qrcode(0,"M");qr.addData('.json_encode($uri, JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT).');qr.make();document.getElementById("qrbox").innerHTML=qr.createSvgTag({cellSize:5,margin:1});';
    auth_shell('new authenticator', $inner, $script);
}
function render_new_backup_codes($codes) {
    $cells = '';
    foreach ($codes as $c) $cells .= '<div>'.h(fmt_backup_code($c)).'</div>';
    $inner = '<h2 class="at">Your new backup codes</h2><p class="lead">Each code signs you in <b>once</b> if you lose your authenticator. Every previous code has been invalidated. Keep these somewhere safe and offline &mdash; they are shown only now.</p>'
      . '<div class="bcodes">'.$cells.'</div>'
      . '<div class="warn">These are not shown again.</div>'
      . '<div class="row" style="margin-top:18px"><a class="btn btn-primary" href="'.APP_BASE.'"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M5 12h14M13 6l6 6-6 6"/></svg> I saved them &mdash; continue</a>'
      . '<a class="btn btn-ghost" href="'.APP_BASE.'security/">Back to security</a></div>';
    auth_shell('backup codes', $inner);
}

$__ga = $_POST['action'] ?? '';
if (($_GET['screen'] ?? '') === 'help') { render_help(); exit; }   // 2026-09-01: public Help & security page
if ($__ga === 'logout') { auth_logout(); header('Location: ' . APP_BASE); exit; }

if (!auth_is_logged_in($con)) {
    if ($__ga === 'register_start') {
        auth_session_start();
        $u = trim($_POST['username'] ?? '');
        if (($_POST['website'] ?? '') !== '') { render_register_start('Registration blocked.', ''); exit; }
        if (!captcha_check($_POST['captcha'] ?? '')) { render_register_start('Wrong CAPTCHA - try again.', $u); exit; }
        if (!username_valid($u)) { render_register_start('Username must be 3-32 chars: letters, numbers, . _ -', $u); exit; }
        if (reg_throttled($con)) { render_register_start('Too many sign-ups in the last hour - please try again later.', ''); exit; }
        if (user_exists($con, $u)) { render_register_start('That username is taken - choose another.', $u); exit; }
        $_SESSION['cv_reg_user'] = $u;
        $_SESSION['cv_reg_secret'] = base32_encode(gen_totp_secret());
        render_register_confirm($u, $_SESSION['cv_reg_secret'], null); exit;
    }
    if ($__ga === 'register_confirm') {
        auth_session_start();
        $u = $_SESSION['cv_reg_user'] ?? ''; $b32 = $_SESSION['cv_reg_secret'] ?? '';
        if ($u === '' || $b32 === '') { render_register_start('Session expired - start again.', ''); exit; }
        if (totp_verify(base32_decode($b32), $_POST['code'] ?? '', time(), 1) !== false) {
            if (user_exists($con, $u)) { unset($_SESSION['cv_reg_user'],$_SESSION['cv_reg_secret']); render_register_start('That username was just taken - choose another.', ''); exit; }
            $codes = gen_backup_codes(8);
            // 2026-09-08 (internal audit, L3): claim a sign-up slot ATOMICALLY, here rather than
            //   only at register_start - staging sessions past that advisory check used to let the
            //   hourly cap be exceeded. Must be before user_register(), which opens its own txn.
            if (!reg_reserve($con)) { render_register_start('Too many sign-ups in the last hour - please try again later.', ''); exit; }
            $uid = user_register($con, $u, base32_decode($b32), $codes);
            if ($uid) {
                unset($_SESSION['cv_reg_user'],$_SESSION['cv_reg_secret']);
                auth_login_user($uid, $u, user_secret_version($con, $uid));
                render_backup_codes($codes, $u); exit;
            }
            reg_release($con);   // 2026-09-08 (2nd review, LOW): do not burn a site-wide sign-up slot on a failed create
            render_register_confirm($u, $b32, 'Could not create account - try again.'); exit;
        }
        render_register_confirm($u, $b32, 'That code did not match - check the app and try again.'); exit;
    }
    if ($__ga === 'login') {
        $u = trim($_POST['username'] ?? '');
        // 2026-09-08 (second independent review, HIGH): validate the FORMAT before anything is
        //   recorded. login_throttle_record() below writes this string into
        //   vault_login_throttle.username_lc - the same column the keyword-failure budget keys as
        //   "kw:<uid>" - and username_valid() was only ever called on the registration path. So an
        //   anonymous client could POST username=kw:<uid> and spend that account's keyword budget,
        //   locking the owner out of their own vault with no self-service remedy. The key
        //   namespaces in auth.php are now disjoint too; this check is the second layer, not the
        //   only one. Exits through the IDENTICAL branch an unknown username takes, and a format
        //   rule is client-checkable anyway, so it leaks nothing new.
        if (!username_valid($u)) {
            $_SESSION['cv_login_fails'] = ($_SESSION['cv_login_fails'] ?? 0) + 1;
            render_login('Invalid username or code.', true, $u); exit;
        }
        $row = user_find($con, $u);
        // 2026-09-03: the human check is gated on server-side state as well as on the session,
        //   because the session counter alone could be cleared by dropping the cookie. fail_count
        //   lives in the database and cannot be reset from the client.
        // 2026-09-07 (security review): the `!$row` term was REMOVED. Forcing the CAPTCHA only for
        //   unknown usernames made the first response differ (known -> "Invalid username or code.",
        //   unknown -> "Solve the human check"), which enumerated accounts for free. An unknown
        //   name now takes exactly the same path and message as a known-but-ungated one.
        // 2026-09-08 (second independent review, MEDIUM): the second term used to be
        //   (int)$row['fail_count'] >= AUTH_CAPTCHA_AFTER, and that RE-OPENED the enumeration this
        //   block was rewritten to close. fail_count only rises inside `if ($row)`, so it exists
        //   only for real accounts: an attacker sent three wrong codes for a name, then from a
        //   FRESH session sent one more, and "Solve the human check" vs "Invalid username or code."
        //   told them whether the account was real. Removing the `!$row` term in September was
        //   necessary but not sufficient - the STATE behind the decision was still existence-only.
        //   login_fail_count() is recorded for every failed attempt whether or not the name
        //   exists, so both cases now cross the threshold at the same point. See auth.php.
        $needCap = (($_SESSION['cv_login_fails'] ?? 0) >= 1)
                || login_fail_count($con, $u) >= AUTH_CAPTCHA_AFTER;
        if ($needCap && !captcha_check($_POST['captcha'] ?? '')) {
            $_SESSION['cv_login_fails'] = ($_SESSION['cv_login_fails'] ?? 0) + 1;
            render_login('Solve the human check below, then try again.', true, $u); exit;
        }
        // 2026-09-07 (security review): per-account evaluation budget. Once LOGIN_MAX_PER_HOUR code
        //   guesses for this username have been made in the last hour, further guesses are throttled
        //   to one per LOGIN_THROTTLE_INTERVAL. This never fully locks the owner (unlike the removed
        //   five-strike lock), and is applied identically to unknown usernames so it leaks nothing.
        // 2026-12-30: a backup code skips this budget, so a new browser can still get in while somebody
        //   is spending it. 40 random bits cannot be guessed online, and the human check above still
        //   applies. Such an entry is checked ONLY as a backup code below, never as a 6-digit one.
        $code = (string)($_POST['code'] ?? '');
        $isBackup = (bool)preg_match('/^[0-9A-F]{10}$/D', bc_norm($code));
        $wait = $isBackup ? 0 : login_throttle_wait($con, $u, $row);
        if ($wait > 0) { render_login('Too many attempts - wait '.$wait.'s, then try again, or use a backup code.', $needCap, $u); exit; }
        if (!$isBackup) login_throttle_record($con, $u, $row);
        // 2026-09-03: a lockout is no longer a refusal HERE, because it was a denial of
        //   service: anyone who knew a username could hold that account shut for good with
        //   five wrong codes every five minutes, and the wait message also told an attacker
        //   which usernames existed. A CORRECT code now always signs you in - only the real
        //   owner can produce one - and the human check above is what rate-limits guessing.
        //   lock_until still brakes the step-up path in auth.php, which needs an
        //   authenticated session and so cannot be tripped by an outsider.
        $ok = false; $uid = null;
        if ($row) {
            $secret = user_secret($row); $last = ($row['last_step'] !== null) ? (int)$row['last_step'] : -1;
            $step = (!$isBackup && $secret !== false) ? totp_verify($secret, $code, time(), 1) : false;
            // user_success() is a compare-and-set on last_step; it returns false when another request
            // already consumed this step, so the loser of a same-code race is a FAILED attempt, not a
            // second session (2026-09-07, follow-up review).
            if ($step !== false && $step > $last && user_success($con, $row['id'], $step)) { $ok = true; $uid = $row['id']; }
            elseif (bc_verify_consume($con, $row['id'], $code)) { $ok = true; $uid = $row['id']; }
        }
        // $row is the pre-login snapshot, so read the version back rather than trusting it:
        // a backup code was possibly just consumed, but the version cannot have moved.
        if ($ok) {
            // 2026-09-08 (2nd review): the user_migrate_secret() call that stood here is gone. Every
            //   secret_blob is context-bound as of the 2026-09-08 migration and ak_decrypt() has no
            //   legacy fallback left, so there is nothing to migrate on login any more. See auth.php.
            $_SESSION['cv_login_fails'] = 0; $dest = auth_after_login_url(); auth_login_user($uid, $row['username'], user_secret_version($con, $uid)); header('Location: ' . $dest); exit;
        }
        // 2026-09-08 (second independent review): the sign-in path no longer touches fail_count at
        //   all. It used to call user_fail() here purely to drive the CAPTCHA, which had two bad
        //   consequences. (1) fail_count is existence-only state, so using it as the CAPTCHA
        //   trigger enumerated accounts - see $needCap above. (2) fail_count is ALSO what the
        //   step-up path reads to arm lock_until, so an outsider could sit at the login form
        //   posting wrong codes to pre-load the counter to AUTH_MAX_FAILS-1, and the owner's very
        //   next step-up slip would lock their own security controls (sign-out-others, re-pair,
        //   revoke) for AUTH_LOCK_SECS. The $armLock=false default stopped sign-in ARMING the lock
        //   but not sign-in FEEDING it. fail_count is now purely the step-up counter, which an
        //   outsider cannot reach at all, and the CAPTCHA runs off the "f:" namespace instead.
        login_fail_record($con, $u);
        $_SESSION['cv_login_fails'] = ($_SESSION['cv_login_fails'] ?? 0) + 1;
        render_login('Invalid username or code.', true, $u); exit;
    }
    auth_session_start();
    // 2026-09-03: remember where they were trying to go, so login is not a dead end
    $__want = $_GET['screen'] ?? '';
    if (in_array($__want, ['redeem','security'], true)) $_SESSION['cv_after'] = $__want;
    if ($__want === 'register') { render_register_start(null, ''); exit; }
    render_login($__csrfbad ? 'That page had gone stale, so nothing was done. Please try again.' : null,
                 (($_SESSION['cv_login_fails'] ?? 0) >= 1), ''); exit;
}
/* ================= authenticated below ================= */
$__uid = (int)auth_uid();

// 2026-09-07 (security review): an invite row holds the vault's data key wrapped under the invite
//   code. Expiry was only a SELECT filter, so an unredeemed, uncancelled invite kept that wrapped
//   key in the database forever - a leaked "expired" code plus a backup then still opened the vault.
//   Purge expired, unredeemed invites at rest on each authenticated request, the way the sign-up
//   throttle self-purges. Bounded and index-driven: k_expires on vault_invite(expires_at) serves
//   the range predicate, so this stays O(rows purged) rather than a scan of the whole table.
mysqli_query($con, "DELETE FROM vault_invite WHERE used_at IS NULL AND expires_at < NOW()");

/* ===== 2026-09-08 (internal audit, L1): ONE keyword gate for every POST =====
   The same one-gate reasoning as the CSRF check and the reference translation. TWO budgets are
   checked here, and they exist for different reasons - do not merge them:

   kw: (L1)   counts only WRONG keywords, so a stolen session cannot be used as an unlimited
              keyword oracle. A legitimate owner never meets it however much they use their
              vault, which is exactly why it cannot also serve as a cost limit.
   w:  (HIGH, 2026-09-08 second independent review)
              counts EVERY keyword-bearing POST whatever the outcome, because the expensive
              requests are the ones that SUCCEED. An `update` with a correct keyword performed up
              to 27 PBKDF2 derivations - enough to exceed PHP's default max_execution_time on a
              typical server - and recorded nothing, so any account that could
              register was an unmetered CPU amplifier against the whole hosting account. Charged
              here rather than in each handler for the same reason the gate itself is here: a new
              action cannot be added and left unmetered by accident.

   Neither ever fully locks - one operation per interval always gets through. Charging happens
   BEFORE the work, not after, so a request killed part-way still paid for itself. */
// 2026-12-07 (PQ 3a): an `authkey` is a keyword guess in disguise, so it passes the same gate.
// 2026-12-07 (PQ 3c): `new_authkey` too, so a browser-built create stays metered like `create` was.
// 2026-12-07 (PQ 3d): and `lookup` (an invite code proof), so redeeming stays metered like `redeem` was.
// 2026-12-07: `keyword` stays in the gate for the one-time transition route (unlock_upgrade); `new_keyword`
//   is gone - no handler reads it any more.
// 2026-12-07 (pre-push review): every browser flow is two gated steps (open-then-save, open-then-invite,
//   fetch-then-join ...). Charging both made each operation cost two units, and once the budget was spent
//   the one operation per interval went to the first step and the second was always refused. Now each
//   flow is charged ONCE. Two steps skip the WORK budget only (the kw: budget still applies to both):
//     unlock_open - reads, derives nothing server-side, and a wrong keyword on it is a counted kw: failure;
//     redeem_v2   - needs a live invite that redeem_fetch already paid to find. redeem_fetch itself stays
//                   charged: a wrong invite code is not a counted failure, so this budget is what meters
//                   code guessing.
//   unlock_upgrade (the transition route) DOES derive server-side, so it stays charged.
if ($action !== '' && (isset($_POST['keyword']) || isset($_POST['authkey']) || isset($_POST['new_authkey']) || isset($_POST['lookup']))) {
    $__kwMsg = null; $__kwWait = 0;
    $__kwFree = ($action === 'unlock_open' || $action === 'redeem_v2');
    if (($__kwWait = kw_fail_wait($con, $__uid)) > 0)
        $__kwMsg = 'Too many wrong keywords - wait '.$__kwWait.'s, then try again.';
    elseif (!$__kwFree && ($__kwWait = kw_work_wait($con, $__uid)) > 0)
        $__kwMsg = 'Too many vault operations - wait '.$__kwWait.'s, then try again.';
    if ($__kwMsg !== null) {
        if (($_POST['ajax'] ?? '') === '1') {
            header('Content-Type: application/json');
            echo json_encode(['ok' => false, 'err' => $__kwMsg]);
            exit;
        }
        $_SESSION['cv_flash'] = $__kwMsg;
        header('Location: ' . APP_BASE); exit;
    }
    if (!$__kwFree) kw_work_record($con, $__uid);
    unset($__kwWait, $__kwMsg, $__kwFree);
}

/* ===== 2026-09-06: opaque references -> row ids. ONE translation for every POST =====
   The same one-gate reasoning as the CSRF check: doing this in a single place means every
   handler below still reads a plain integer id and needed no change at all, which keeps this
   refactor small and auditable. Nothing here widens what a request can reach - each
   reference is resolved only against rows this account already holds, and an unrecognised
   one becomes 0, so the handler then reports "not found" exactly as before. */
if ($action !== '') {
    if (isset($_POST['vault_id'])) {
        $_POST['vault_id'] = cv_deref($_POST['vault_id'],
            array_column(vault_list_for($con, $__uid), 'id'), 'vault');
    }
    $__rvid = (int)($_POST['vault_id'] ?? 0);

    // keyslot and new-owner references always arrive with their vault, so scope them to it
    if (isset($_POST['keyslot_id'])) {
        $_POST['keyslot_id'] = ($__rvid > 0) ? cv_deref($_POST['keyslot_id'],
            array_column(vault_keyslots($con, $__rvid), 'id'), 'keyslot') : 0;
    }
    if (isset($_POST['new_owner'])) {
        $_POST['new_owner'] = ($__rvid > 0) ? cv_deref($_POST['new_owner'],
            array_column(vault_keyslots($con, $__rvid), 'user_id'), 'user') : 0;
    }
    // Cancelling an invite carries no vault, and the handler authorises it by created_by,
    // so resolve against the still-open invites THIS account issued - the same rule.
    if (isset($_POST['invite_id'])) {
        $__iids = [];
        $__ist = mysqli_prepare($con, "SELECT id FROM vault_invite WHERE created_by=? AND used_at IS NULL");
        if ($__ist) {
            mysqli_stmt_bind_param($__ist, 'i', $__uid);
            mysqli_stmt_execute($__ist);
            $__ires = mysqli_stmt_get_result($__ist);
            while ($__ires && ($__irow = mysqli_fetch_assoc($__ires))) $__iids[] = (int)$__irow['id'];
            mysqli_stmt_close($__ist);
        }
        $_POST['invite_id'] = cv_deref($_POST['invite_id'], $__iids, 'invite');
        unset($__iids, $__ist, $__ires, $__irow);
    }
    unset($__rvid);
}
// 2026-09-03: one-shot message carried across a redirect (e.g. just after redeeming an
//   invite). Only on a plain page load, so it can never overwrite a handler's own result.
if ($action === '' && !empty($_SESSION['cv_flash'])) { $msg = $_SESSION['cv_flash']; unset($_SESSION['cv_flash']); }
if ($action === 'ping') { http_response_code(204); exit; }
// 2026-09-03: step one of unlocking - the vault is chosen, the keyword comes next.
//   Only a vault id travels here, which is not a secret; the keyword is still typed
//   once and submitted once, on the next step.
if ($action === 'unlock_pick') {
    $activeTab = 'unlock';
    $pickedVault = (int)($_POST['vault_id'] ?? 0);
}   // 2026-09-01: idle keep-alive (auth_is_logged_in already refreshed the session)

/* ===== 2026-12-07 (PQ 3a): unlock WITHOUT the keyword ever reaching the server =====
   unlock_params: salt + iteration count for the caller's own keyslot (neither is secret).
   unlock_open:   the browser sends authkey = HMAC(PBKDF2(keyword), label). Only a matching
                  verifier releases the wrapped keyslot and the ciphertext, so a stolen session
                  still cannot take the vault away to guess offline: guessing stays online and is
                  metered by the keyword gate above (it fires on `authkey`), and a miss is counted
                  by kw_fail_record exactly like a wrong keyword.
   A keyslot with no verifier yet (or a format-1 vault) answers enrolled=false, and the browser uses
   the old `unlock` action ONE last time; that handler enrolls the slot. Both are JSON-only.
   2026-12-07: that one-time route now lives in `unlock_upgrade` below and only exists while
   LEGACY_UPGRADE_ROUTE is on (config.php; OFF by default). Every new keyslot is enrolled from birth,
   so a fresh install never needs it. enrolled=false explains itself: old_format=true for a format-1
   vault, upgrade_route=true when the server will accept the one-time upgrade. */
if ($action === 'unlock_params' || $action === 'unlock_open') {
    header('Content-Type: application/json');
    $__uv = (int)($_POST['vault_id'] ?? 0);
    $__ur = null;
    foreach (vault_rows_for($con, $__uid) as $r) if ((int)$r['id'] === $__uv) { $__ur = $r; break; }
    if (!$__ur) { echo json_encode(['ok' => false, 'err' => 'Vault not found.']); exit; }
    $__enr = ((int)$__ur['format'] === 2 && $__ur['k_ct'] !== null && $__ur['k_ver'] !== null);
    if ($action === 'unlock_params') {
        echo json_encode($__enr
            ? ['ok' => true, 'enrolled' => true, 'iter' => (int)$__ur['k_iter'], 'salt' => base64_encode($__ur['k_salt'])]
            : ['ok' => true, 'enrolled' => false, 'old_format' => ((int)$__ur['format'] === 1), 'upgrade_route' => (bool)LEGACY_UPGRADE_ROUTE]);   // 2026-12-07
        exit;
    }
    if (!$__enr) { echo json_encode(['ok' => false, 'err' => 'This page has gone stale. Reload it and try again.']); exit; }
    $__ak  = base64_decode((string)($_POST['authkey'] ?? ''), true);
    $__ver = cv_verifier($__ak === false ? '' : $__ak);
    if ($__ver === false || !hash_equals((string)$__ur['k_ver'], $__ver)) {
        kw_fail_record($con, $__uid);
        echo json_encode(['ok' => false, 'err' => 'That keyword does not open the vault you chose.']);
        exit;
    }
    $__lu = mysqli_prepare($con, "UPDATE vault_keyslot SET last_used_at=NOW() WHERE vault_id=? AND user_id=?");
    if ($__lu) { mysqli_stmt_bind_param($__lu, 'ii', $__uv, $__uid); mysqli_stmt_execute($__lu); }
    $__shared = true;   // unknown -> the cautious advice, same rule as the unlock handler
    $__sc = mysqli_prepare($con, "SELECT COUNT(*) FROM vault_keyslot WHERE vault_id=?");
    if ($__sc) {
        mysqli_stmt_bind_param($__sc, 'i', $__uv); mysqli_stmt_execute($__sc);
        $__scr = mysqli_stmt_get_result($__sc); $__scn = $__scr ? mysqli_fetch_row($__scr) : null;
        if ($__scn) $__shared = ((int)$__scn[0] > 1);
    }
    $b = 'base64_encode';
    echo json_encode([
        'ok'     => true,
        'slot'   => ['nonce' => $b($__ur['k_nonce']), 'tag' => $b($__ur['k_tag']), 'ct' => $b($__ur['k_ct'])],
        'body'   => ['nonce' => $b($__ur['nonce']),   'tag' => $b($__ur['tag']),   'ct' => $b($__ur['ciphertext'])],
        'shared' => $__shared,
    ]);
    exit;
}

/* 2026-12-07: the one-time TRANSITION route (see the section above vault_try_open). Accepts the keyword
   ONCE for a keyslot that has no verifier yet, or for a format-1 vault, enrolls it (upgrading format 1
   to format 2 first), and answers only ok/error - the phrase is NEVER returned; the browser opens the
   vault the normal keyword-free way afterwards. Metered by the keyword gate; a wrong keyword is counted.
   Refuses outright unless LEGACY_UPGRADE_ROUTE is on. */
if ($action === 'unlock_upgrade') {
    header('Content-Type: application/json');
    $__nope = function ($m) { echo json_encode(['ok' => false, 'err' => $m]); exit; };
    if (!LEGACY_UPGRADE_ROUTE) $__nope('This server no longer accepts keywords. Ask its administrator about the one-time upgrade.');
    $kw = (string)($_POST['keyword'] ?? '');
    if ($kw === '') $__nope('Enter a keyword.');
    $vid = (int)($_POST['vault_id'] ?? 0); $row = null;
    foreach (vault_rows_for($con, $__uid) as $r) if ((int)$r['id'] === $vid) { $row = $r; break; }
    if (!$row) $__nope('Vault not found.');
    if ((int)$row['format'] === 2 && $row['k_ver'] !== null) { echo json_encode(['ok' => true, 'msg' => '']); exit; }   // already enrolled
    $open = vault_try_open($row, $kw);
    if ($open === false) { kw_fail_record($con, $__uid); $kw = ''; $__nope('That keyword does not open the vault you chose.'); }
    if ((int)$row['format'] === 1) {
        if (!vault_upgrade_v2($con, $vid, $__uid, $kw, $open[0])) { $kw = ''; $__nope('Could not upgrade this vault; nothing was changed. Try again.'); }
        $row = null;   // re-read: it is format 2 now, with a fresh (unenrolled) owner keyslot
        foreach (vault_rows_for($con, $__uid) as $r) if ((int)$r['id'] === $vid) { $row = $r; break; }
    }
    $open = null;
    $ok = $row && vault_enroll_verifier($con, $row, $__uid, $kw);
    $kw = '';
    if (!$ok) $__nope('Could not finish the one-time upgrade. Try again.');
    echo json_encode(['ok' => true, 'msg' => 'Done: from now on your keyword stays in this browser and is no longer sent to the server.']);
    exit;
}

/* ===== 2026-12-07 (PQ 3b): save edits / change keyword WITHOUT the keyword or the phrase =====
   kw_salts: salt + iterations of the caller's OTHER enrolled keyslots, so the browser can derive an
             authkey for each under a NEW keyword and ask "does it also open one of these?" - the
             old vault_keyword_collision() warning, without the server ever holding the keyword.
             Same bound as before: more than COLLISION_CHECK_MAX other vaults -> skip the check.
   save_v2:  authorised by the CURRENT keyword's authkey (a miss is a counted wrong keyword), then
             vault_save_v2() writes what the browser encrypted. The collision answers arrive with a
             keyword CHANGE only, so this is no more of an oracle than the old Edit path was. */
if ($action === 'kw_salts') {
    header('Content-Type: application/json');
    $__kx = (int)($_POST['vault_id'] ?? 0); $__ko = [];
    foreach (vault_rows_for($con, $__uid) as $r) if ((int)$r['id'] !== $__kx) $__ko[] = $r;
    $__out = [];
    if (count($__ko) <= COLLISION_CHECK_MAX) {
        foreach ($__ko as $r) {
            if ((int)$r['format'] !== 2 || $r['k_ver'] === null) continue;   // unenrolled: cannot be compared
            $__out[] = ['ref' => cv_ref($r['id'], 'vault'), 'iter' => (int)$r['k_iter'], 'salt' => base64_encode($r['k_salt'])];
        }
    }
    echo json_encode(['ok' => true, 'slots' => $__out]);
    exit;
}
if ($action === 'save_v2') {
    header('Content-Type: application/json');
    $__fail = function ($m) { echo json_encode(['ok' => false, 'err' => $m]); exit; };
    $__d = function ($k, $n = null) { $v = base64_decode((string)($_POST[$k] ?? ''), true); return ($v === false || ($n !== null && strlen($v) !== $n)) ? false : $v; };
    $__sv = (int)($_POST['vault_id'] ?? 0); $__sr = null;
    foreach (vault_rows_for($con, $__uid) as $r) if ((int)$r['id'] === $__sv) { $__sr = $r; break; }
    if (!$__sr) $__fail('Vault not found.');
    if ((int)$__sr['owner_id'] !== $__uid) $__fail('Read-only: only the owner of this vault can change what it contains.');
    if ((int)$__sr['format'] !== 2 || $__sr['k_ver'] === null) $__fail('This page has gone stale. Reload it and try again.');
    $__ov = cv_verifier((string)$__d('authkey', 32));
    if ($__ov === false || !hash_equals((string)$__sr['k_ver'], $__ov)) { kw_fail_record($con, $__uid); $__fail('Wrong keyword — cannot update this vault.'); }
    $__mode = (string)($_POST['mode'] ?? '');
    $__body = ['nonce' => $__d('nonce', 12), 'tag' => $__d('tag', 16), 'ct' => $__d('ct', VAULT_PT_MAX)];
    if (in_array(false, $__body, true)) $__fail('The encrypted data was not the right size. Nothing was changed.');
    $__slot = null; $__nv = null;
    if ($__mode !== 'body') {
        $__slot = ['iter' => (int)($_POST['slot_iter'] ?? 0), 'salt' => $__d('slot_salt', 16), 'nonce' => $__d('slot_nonce', 12),
                   'tag' => $__d('slot_tag', 16), 'ct' => $__d('slot_ct', 32)];
        $__nv = cv_verifier((string)$__d('new_authkey', 32));
        if ($__slot['iter'] !== VAULT_ITER || in_array(false, $__slot, true) || $__nv === false)
            $__fail('The new keyword data was not the right shape. Nothing was changed.');
    }
    $__inv = 0;   // 2026-12-07 (pre-push review): pending invites a rotation cancelled
    $__e = vault_save_v2($con, $__sr, $__uid, $__mode, $__body, $__slot, $__nv, $__ov, $__inv);
    if ($__e !== null) $__fail($__e);
    // rename: owner-only, unchanged logic from the update handler
    $vname = trim((string)($_POST['vname'] ?? ''));
    if ($vname === '' || preg_match('/^[\pL\pN ._\-]{1,40}$/u', $vname)) {
        $nenc = ($vname !== '') ? ak_encrypt($vname, ak_ctx_name($__uid)) : null;
        $un = mysqli_prepare($con, "UPDATE vault SET name_enc=? WHERE id=? AND user_id=?");
        if ($un) { mysqli_stmt_bind_param($un, 'sii', $nenc, $__sv, $__uid); mysqli_stmt_execute($un); }
    }
    // duplicate-keyword note: compare the browser's authkeys for the NEW keyword against verifiers
    // 2026-12-07 (PQ 3c): moved into cv_collisions() so create_v2 shares it - same logic.
    $__clash = ($__slot !== null)
        ? cv_collisions($con, $__uid, $__sv, (array)($_POST['collide_v'] ?? []), (array)($_POST['collide_a'] ?? []))
        : 0;
    // same wording as the update handler - plain language, no internal names
    $msg = 'Vault updated.'
         . ($__mode === 'body' ? '' : ($__mode === 'rotate'
            ? ' Keyword changed - the old one no longer opens this vault. An older copy of the vault, such as a backup, still opens with the old keyword. If that keyword may have leaked, move the funds to a new wallet.'   // 2026-12-30: used to claim old copies stopped opening too
            : ' Keyword changed for you, and everyone else with access keeps theirs. Note: anyone holding an older copy of this vault can still use the old keyword to read it, including later edits. To protect later edits, remove the other people from this vault - that replaces the key - then invite them back. If the old keyword may have leaked, move the funds to a new wallet.'))
         . ($__inv > 0 ? ' Your pending invites for this vault were cancelled, because they carried the old key - create new ones if you still need them.' : '')   // 2026-12-07 (pre-push review)
         . ($__clash > 0 ? ' Note: that keyword also opens another of your vaults - if it were ever exposed, both would be.' : '');
    echo json_encode(['ok' => true, 'msg' => $msg]);
    exit;
}

/* ===== 2026-12-07 (PQ 3c): create a vault WITHOUT the keyword or the phrase =====
   The browser sends a finished format-2 vault: padded ciphertext, the owner keyslot and the
   authkey for its verifier. The server checks shapes (it can no longer check the words or the
   keyword's strength - the browser does), the name, the cap, then vault_create_v2(). The result
   is carried to the reloaded page as the usual one-shot message. Metered by the keyword gate
   (it fires on `new_authkey`), as `create` was through its `keyword` field. */
if ($action === 'create_v2') {
    header('Content-Type: application/json');
    $__fail = function ($m) { echo json_encode(['ok' => false, 'err' => $m]); exit; };
    $__d = function ($k, $n = null) { $v = base64_decode((string)($_POST[$k] ?? ''), true); return ($v === false || ($n !== null && strlen($v) !== $n)) ? false : $v; };
    $vname = trim((string)($_POST['vname'] ?? ''));
    if ($vname !== '' && !preg_match('/^[\pL\pN ._\-]{1,40}$/u', $vname)) $__fail('Vault name: up to 40 letters, numbers, spaces, dots, dashes.');
    if (vault_count_for($con, $__uid) >= MAX_VAULTS_PER_ACCOUNT)
        $__fail('You have reached the maximum of '.MAX_VAULTS_PER_ACCOUNT.' vaults for one account.');
    $__body = ['nonce' => $__d('nonce', 12), 'tag' => $__d('tag', 16), 'ct' => $__d('ct', VAULT_PT_MAX)];
    if (in_array(false, $__body, true)) $__fail('The encrypted data was not the right size. Nothing was stored.');
    $__slot = ['iter' => (int)($_POST['slot_iter'] ?? 0), 'salt' => $__d('slot_salt', 16), 'nonce' => $__d('slot_nonce', 12),
               'tag' => $__d('slot_tag', 16), 'ct' => $__d('slot_ct', 32)];
    $__nv = cv_verifier((string)$__d('new_authkey', 32));
    if ($__slot['iter'] !== VAULT_ITER || in_array(false, $__slot, true) || $__nv === false)
        $__fail('The keyword data was not the right shape. Nothing was stored.');
    $nenc = ($vname !== '') ? ak_encrypt($vname, ak_ctx_name($__uid)) : null;
    [$__nid, $__e] = vault_create_v2($con, $__uid, $__body, $__slot, $__nv, $nenc);
    if ($__e !== null) $__fail($__e);
    $__clash = cv_collisions($con, $__uid, $__nid, (array)($_POST['collide_v'] ?? []), (array)($_POST['collide_a'] ?? []));
    // same wording as the create handler
    $_SESSION['cv_flash'] = 'Vault ' . ($vname !== '' ? '"' . $vname . '" ' : '') . 'encrypted and stored.'
        . ($__clash > 0 ? ' Note: that keyword also opens another of your vaults - if it were ever exposed, both would be.' : '');
    echo json_encode(['ok' => true]);
    exit;
}

/* ===== 2026-12-07 (PQ 3d): invites WITHOUT the code or any keyword reaching the server =====
   invite_create_v2: owner proves the keyword with an authkey (a miss counts) and the authenticator
                     step-up exactly as before; the browser made the code, wrapped the data key under
                     it and sends only the lookup token. The browser shows the code itself.
   redeem_fetch:     the invitee sends the lookup token; same checks and wording as the redeem
                     handler; returns the wrapped key and the vault ciphertext so the browser can
                     unwrap with the code and PROVE it has this vault's key before joining.
   redeem_v2:        stores the invitee's browser-built keyslot with its verifier (vault_redeem_v2).
   All three are metered by the keyword gate (authkey / lookup / new_authkey). */
$__b64 = function ($k, $n = null) { $v = base64_decode((string)($_POST[$k] ?? ''), true); return ($v === false || ($n !== null && strlen($v) !== $n)) ? false : $v; };
$__jfail = function ($m) { echo json_encode(['ok' => false, 'err' => $m]); exit; };
if ($action === 'invite_create_v2') {
    header('Content-Type: application/json');
    $vid   = (int)($_POST['vault_id'] ?? 0);
    $label = trim((string)($_POST['label'] ?? ''));
    if ($label === '')                                 $__jfail('Give the invite a label, so you remember who it was for.');
    if (!preg_match('/^[\pL\pN ._-]{1,32}$/u', $label)) $__jfail('Label: up to 32 letters, numbers, spaces, dots or dashes.');
    if (!vault_is_owner($con, $vid, $__uid))           $__jfail('Only the owner of this vault can invite people to it.');
    $e = auth_stepup_check($con, $__uid, (string)($_POST['stepup'] ?? ''));
    if ($e !== '')                                     $__jfail($e);
    $row = null;
    foreach (vault_rows_for($con, $__uid) as $r) if ((int)$r['id'] === $vid) { $row = $r; break; }
    if (!$row)                                         $__jfail('Vault not found.');
    if ((int)$row['format'] !== 2 || $row['k_ver'] === null) $__jfail('This page has gone stale. Reload it and try again.');
    $ov = cv_verifier((string)$__b64('authkey', 32));
    if ($ov === false || !hash_equals((string)$row['k_ver'], $ov)) { kw_fail_record($con, $__uid); $__jfail('Wrong keyword - no invite was created.'); }
    $wrap = ['iter' => (int)($_POST['inv_iter'] ?? 0), 'salt' => $__b64('inv_salt', 16), 'nonce' => $__b64('inv_nonce', 12),
             'tag' => $__b64('inv_tag', 16), 'ct' => $__b64('inv_ct', 32)];
    $lk = $__b64('lookup', 32);
    if ($wrap['iter'] !== VAULT_ITER || in_array(false, $wrap, true) || $lk === false) $__jfail('The invite data was not the right shape. No invite was created.');
    $e = vault_invite_create_v2($con, $row, $__uid, $lk, $label, $wrap);
    if ($e !== null) $__jfail($e);
    echo json_encode(['ok' => true]);
    exit;
}
if ($action === 'redeem_fetch' || $action === 'redeem_v2') {
    header('Content-Type: application/json');
    $lk = $__b64('lookup', 32);
    if ($lk === false) $__jfail('That code is not the right shape - 24 letters and digits. Check for a typo.');
    if ($action === 'redeem_fetch') {
        [$inv, $e] = cv_invite_check($con, $lk, $__uid);
        if ($inv === null) $__jfail($e);
        $vs = mysqli_prepare($con, "SELECT nonce, tag, ciphertext, format FROM vault WHERE id=?");
        $vr = null;
        if ($vs) { $vi = (int)$inv['vault_id']; mysqli_stmt_bind_param($vs, 'i', $vi); mysqli_stmt_execute($vs); $x = mysqli_stmt_get_result($vs); $vr = $x ? mysqli_fetch_row($x) : null; }
        if (!$vr || (int)$vr[3] !== 2) $__jfail('That invite is no longer usable. Ask for a new one.');
        $b = 'base64_encode';
        echo json_encode(['ok' => true,
            'inv'  => ['iter' => (int)$inv['iterations'], 'salt' => $b($inv['salt']), 'nonce' => $b($inv['nonce']), 'tag' => $b($inv['tag']), 'ct' => $b($inv['wrapped_dek'])],
            'body' => ['nonce' => $b($vr[0]), 'tag' => $b($vr[1]), 'ct' => $b($vr[2])]]);
        exit;
    }
    $slot = ['iter' => (int)($_POST['slot_iter'] ?? 0), 'salt' => $__b64('slot_salt', 16), 'nonce' => $__b64('slot_nonce', 12),
             'tag' => $__b64('slot_tag', 16), 'ct' => $__b64('slot_ct', 32)];
    $nv = cv_verifier((string)$__b64('new_authkey', 32));
    if ($slot['iter'] !== VAULT_ITER || in_array(false, $slot, true) || $nv === false) $__jfail('The keyword data was not the right shape. Nothing was changed.');
    [$vid, $e] = vault_redeem_v2($con, $__uid, $lk, $slot, $nv);
    if ($e !== null) $__jfail($e);
    $__clash = cv_collisions($con, $__uid, $vid, (array)($_POST['collide_v'] ?? []), (array)($_POST['collide_a'] ?? []));
    // same wording as the redeem handler
    $_SESSION['cv_flash'] = 'You are in. Enter the keyword you just chose to open the vault.'
        . ($__clash > 0 ? ' Note: that keyword also opens another of your vaults - if it were ever exposed, both would be.' : '');
    echo json_encode(['ok' => true]);
    exit;
}

/* ===== 2026-12-07 (PQ 3e): rekey / revoke / transfer WITHOUT any keyword reaching the server =====
   Each keeps its old handler's checks, order and wording; the keyword proof is the authkey (a miss
   is a counted wrong keyword) and the authenticator step-up is unchanged where it existed.
   rekey_v2:    a GUEST re-wraps their own keyslot (vault_rewrap_slot_v2). Owners use Edit.
   revoke_v2:   the owner rotates the data key and every other holder is removed (vault_revoke_v2).
   transfer_v2: no cryptography changes - the authkey replaces the keyword as proof, then the
                existing vault_transfer_owner(). All three answer JSON; success goes to the flash. */
$__slot_in = function () use ($__b64) {
    $s = ['iter' => (int)($_POST['slot_iter'] ?? 0), 'salt' => $__b64('slot_salt', 16), 'nonce' => $__b64('slot_nonce', 12),
          'tag' => $__b64('slot_tag', 16), 'ct' => $__b64('slot_ct', 32)];
    return ($s['iter'] !== VAULT_ITER || in_array(false, $s, true)) ? false : $s;
};
if ($action === 'rekey_v2' || $action === 'revoke_v2' || $action === 'transfer_v2') {
    header('Content-Type: application/json');
    $vid = (int)($_POST['vault_id'] ?? 0); $row = null;
    foreach (vault_rows_for($con, $__uid) as $r) if ((int)$r['id'] === $vid) { $row = $r; break; }
    $__authok = function () use ($con, $__uid, &$row, $__b64) {
        if ((int)$row['format'] !== 2 || $row['k_ver'] === null) return null;    // not enrolled: page is stale
        $ov = cv_verifier((string)$__b64('authkey', 32));
        if ($ov === false || !hash_equals((string)$row['k_ver'], $ov)) { kw_fail_record($con, $__uid); return false; }
        return $ov;
    };
    $__stale = 'This page has gone stale. Reload it and try again.';
    if ($action === 'rekey_v2') {
        if (!$row) $__jfail('Vault not found.');
        if ((int)$row['owner_id'] === $__uid) $__jfail('You own this vault - use Edit to change its keyword, which also retires the old one.');
        $ov = $__authok(); if ($ov === null) $__jfail($__stale); if ($ov === false) $__jfail('Wrong keyword - nothing was changed.');
        $slot = $__slot_in(); $nv = cv_verifier((string)$__b64('new_authkey', 32));
        if ($slot === false || $nv === false) $__jfail('The new keyword data was not the right shape. Nothing was changed.');
        $e = vault_rewrap_slot_v2($con, $row, $__uid, $slot, $nv, $ov);
        if ($e !== null) $__jfail($e);
        $_SESSION['cv_flash'] = 'Your keyword for this vault has been changed. Your old one no longer opens it. Nobody else was affected.';
    } elseif ($action === 'revoke_v2') {
        if (!$row)                            $__jfail('That vault does not exist, or you cannot open it.');
        if ((int)$row['owner_id'] !== $__uid) $__jfail('Only the owner of this vault can remove access.');
        $kid = (int)($_POST['keyslot_id'] ?? 0); $slots = vault_keyslots($con, $vid); $target = null;
        foreach ($slots as $k) if ((int)$k['id'] === $kid) $target = $k;
        if (!$target)                             $__jfail('That access has already been removed.');
        if ((int)$target['user_id'] === $__uid)   $__jfail('You cannot remove your own access - that would leave the vault with no way in.');
        $e = auth_stepup_check($con, $__uid, (string)($_POST['stepup'] ?? ''));
        if ($e !== '') $__jfail($e);
        $ov = $__authok(); if ($ov === null) $__jfail($__stale); if ($ov === false) $__jfail('Wrong keyword - nothing was changed.');
        $body = ['nonce' => $__b64('nonce', 12), 'tag' => $__b64('tag', 16), 'ct' => $__b64('ct', VAULT_PT_MAX)];
        $slot = $__slot_in(); $nv = cv_verifier((string)$__b64('new_authkey', 32));
        if (in_array(false, $body, true) || $slot === false || $nv === false) $__jfail('The new key data was not the right shape. Nothing was changed.');
        $dropped = 0;
        foreach ($slots as $k) if ((int)$k['user_id'] !== $__uid && (int)$k['id'] !== $kid) $dropped++;
        $e = vault_revoke_v2($con, $row, $__uid, $body, $slot, $nv, $ov);
        if ($e !== null) $__jfail($e);
        $_SESSION['cv_flash'] = 'Access removed and the vault re-keyed under a new key. Your keyword is unchanged.'
            . ($dropped > 0 ? ' '.$dropped.' other '.($dropped===1?'person needs':'people need').' a fresh invite.' : '');
    } else {
        if (!$row)                            $__jfail('That vault does not exist, or you cannot open it.');
        if ((int)$row['owner_id'] !== $__uid) $__jfail('Only the owner of this vault can transfer it.');
        $nw = (int)($_POST['new_owner'] ?? 0);
        if ($nw <= 0) $__jfail('Choose who should become the owner.');
        $ov = $__authok(); if ($ov === null) $__jfail($__stale); if ($ov === false) $__jfail('Wrong keyword - nothing was changed.');
        $e = auth_stepup_check($con, $__uid, (string)($_POST['stepup'] ?? ''));
        if ($e !== '') $__jfail($e);
        $e2 = vault_transfer_owner($con, $row, $__uid, $nw);
        if ($e2 !== null) $__jfail($e2);
        $_SESSION['cv_flash'] = 'Ownership transferred. You can still open and read this vault with your keyword, but you can no longer change it, invite, or remove anyone.';
    }
    echo json_encode(['ok' => true]);
    exit;
}

/* ===== 2026-09-01: account security — step-up gated re-pairing + backup code regeneration ===== */
if ($action === 'sec_rekey_start') {
    $e = auth_stepup_check($con, $__uid, (string)($_POST['stepup'] ?? ''));
    if ($e !== '') { render_security($con, $__uid, $e); exit; }
    $_SESSION['cv_sec_secret'] = base32_encode(gen_totp_secret());
    $_SESSION['cv_sec_secret_ts'] = time();   // 2026-09-07 (security review): stamp for a TTL
    render_security_rekey($_SESSION['cv_sec_secret'], null); exit;
}
if ($action === 'sec_rekey_confirm') {
    $b32 = $_SESSION['cv_sec_secret'] ?? '';
    // 2026-09-07 (security review): the pending secret expires after 10 minutes, so a step-up
    //   authorisation to start a re-pair cannot be completed much later from a walked-up session.
    if ($b32 === '' || (time() - (int)($_SESSION['cv_sec_secret_ts'] ?? 0)) > 600) {
        unset($_SESSION['cv_sec_secret'], $_SESSION['cv_sec_secret_ts']);
        render_security($con, $__uid, 'That took too long — start again.'); exit;
    }
    if (totp_verify(base32_decode($b32), $_POST['code'] ?? '', time(), 1) === false) {
        render_security_rekey($b32, 'That code did not match — check the new app and try again.'); exit;
    }
    $__nv = user_set_secret($con, $__uid, base32_decode($b32));
    if (!$__nv) {
        render_security_rekey($b32, 'Could not save the new authenticator — nothing changed. Try again.'); exit;
    }
    // 2026-09-03: keep THIS session alive at the new version. Without this line, pairing a
    //   new authenticator would sign you out of the device you just paired it on.
    $_SESSION['cv_sver'] = (int)$__nv;
    device_issue(auth_uname(), $__nv);   // 2026-12-30: the old cookie died with the old version
    unset($_SESSION['cv_sec_secret']);
    render_security($con, $__uid, null, 'New authenticator paired. Your old device no longer works, and every other signed-in session has been ended — generate fresh backup codes below.'); exit;
}
// 2026-09-03: end every other session without changing the authenticator. Needs a current
//   code, like every other account-security action, so a walk-up at an unlocked screen
//   cannot cut off the real owner's other devices.
if ($action === 'sec_signout_others') {
    $e = auth_stepup_check($con, $__uid, (string)($_POST['stepup'] ?? ''));
    if ($e !== '') { render_security($con, $__uid, $e); exit; }
    $__nv = user_bump_secret_version($con, $__uid);
    if ($__nv === false) { render_security($con, $__uid, 'Could not do that — nothing changed.'); exit; }
    $_SESSION['cv_sver'] = (int)$__nv;
    device_issue(auth_uname(), $__nv);   // 2026-12-30: the old cookie died with the old version
    render_security($con, $__uid, null, 'Every other signed-in session has been ended. This one is still open.'); exit;
}
if ($action === 'sec_backup') {
    $e = auth_stepup_check($con, $__uid, (string)($_POST['stepup'] ?? ''));
    if ($e !== '') { render_security($con, $__uid, $e); exit; }
    $codes = gen_backup_codes(8);
    if (!user_replace_backup_codes($con, $__uid, $codes)) { render_security($con, $__uid, 'Could not generate new codes — try again.'); exit; }
    render_new_backup_codes($codes); exit;
}
if (($_GET['screen'] ?? '') === 'security') { render_security($con, $__uid); exit; }

/* ---- redeem an invite (2026-09-03) --------------------------------------
   The invitee signs in to their OWN account and chooses their OWN keyword. The
   owner never learns it, and the invitee never learns the owner's. The invite code
   is a temporary full key: single use, short-lived, and destroyed on redemption. */
// 2026-09-03: handing the vault over gets its own untimed page. Irreversible from the
//   current owner's side, so the consequences are spelled out before confirming.
function render_transfer_form($con, $vid, $actorUid, $err = null) {
    $cands = [];
    foreach (vault_keyslots($con, $vid) as $k)
        if ((int)$k['user_id'] !== (int)$actorUid) $cands[] = $k;
    if (!$cands) {
        render_generic_notice('Nobody to hand it to', 'Only you can open this vault. Invite somebody first, then you can transfer ownership to them.');
        return;
    }
    $pending = vault_invites_pending($con, $vid);
    $opts = '';
    foreach ($cands as $c)
        $opts .= '<label class="pickone"><input type="radio" name="new_owner" value="'.cv_ref($c['user_id'], 'user').'"><span><b>'.h($c['label']).'</b> &middot; <span class="m">'.h($c['username'] ?? '?').'</span></span></label>';

    $inner = '<h2 class="at">Transfer ownership</h2>'
      . '<p class="lead">Hand this vault to somebody who already has access. They take over deciding who can open it.</p>'
      . sec_banner($err, null)
      . '<div class="factlist" style="margin-top:0"><div class="lh"><svg viewBox="0 0 24 24" width="14" height="14" stroke="currentColor" fill="none" stroke-width="1.6"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg> what changes</div><ul>'
      . '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span>They will be able to <b>edit the seed, invite people and remove people</b> &mdash; including removing you.</span></li>'
      . '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span><b>You keep being able to open and read it</b> with your own keyword, but nothing more. Ask them to remove you if you want out entirely.</span></li>'
      . '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span style="color:var(--amber)"><b>You cannot undo this.</b> Only the new owner can hand it back.</span></li>';
    if ($pending) $inner .= '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span>'.count($pending).' unused invite '.(count($pending)===1?'code':'codes').' you issued will stop working.</span></li>';
    $inner .= '</ul></div>'
      . '<div id="pqmsg" style="display:none;margin-top:14px"></div>'   // 2026-12-07 (PQ 3e): in-browser errors
      . '<form method="POST" action="" autocomplete="off" style="margin-top:16px" id="tfForm">'
      . '<input type="hidden" name="action" value="transfer_confirm">'
      . cv_csrf_field()
      . '<input type="hidden" name="vault_id" value="'.cv_ref($vid, 'vault').'">'
      . '<label class="fl">Hand it to</label>' . $opts
      . '<label class="fl" for="tfk" style="margin-top:16px">Your keyword</label>'
      . '<div class="field"><input id="tfk" name="keyword" type="password" placeholder="your current keyword" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false">'
      . '<button type="button" class="eye" data-cv="eye" data-cv-for="tfk" aria-label="show"><svg viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button></div>'
      . '<label class="fl" for="tfs">Authenticator code</label>'
      . '<div class="field"><input id="tfs" name="stepup" type="text" inputmode="numeric" autocomplete="one-time-code" placeholder="6-digit code or backup code" autocorrect="off" autocapitalize="characters" spellcheck="false"></div>'
      . '<div class="hint">Nothing on this page is on a timer.</div>'
      . '<div class="row" style="margin-top:18px"><button class="btn btn-primary" type="submit" disabled data-busytext="Transferring&hellip;"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M5 12h14M13 6l6 6-6 6"/></svg> Transfer ownership</button>'
      . '<a class="btn btn-ghost" href="'.APP_BASE.'">Cancel</a></div></form>';
    /* 2026-12-07 (PQ 3e): transfer HERE. Nothing is re-encrypted; the browser only turns the keyword into
       its authkey, which is sent with the step-up code instead of the keyword. Not enrolled yet -> the
       form posts the old way, once. */
    $js = <<<'JS'
(function(){
  var f=document.getElementById("tfForm");if(!f)return;f.querySelector("button[type=submit]").disabled=false;var C=window.CVCrypto,E=function(n){return f.elements[n];};   // 2026-12-07 (PQ 3f): submit button is rendered disabled; this script enables it (JS-only)
  function msg(t){var m=document.getElementById("pqmsg");m.className="banner bad";m.textContent=t;m.style.display="flex";}
  function post(o){var b=new URLSearchParams({cvt:E("cvt").value,vault_id:E("vault_id").value,ajax:"1"});for(var k in o)b.set(k,o[k]);
    return fetch("",{method:"POST",body:b,cache:"no-store"}).then(function(r){return r.json();});}
  f.addEventListener("submit",function(e){
    e.preventDefault();if(f.dataset.cvbusy)return;   // 2026-12-07 (PQ 3f): no old-way post any more
    var nw=(E("new_owner")||{}).value||"",kw=E("keyword").value,su=E("stepup").value.trim();
    if(!nw){msg("Choose who should become the owner.");return;}
    if(!kw){msg("Enter your keyword to confirm.");return;}
    if(!C||!window.crypto||!crypto.subtle){msg("This browser cannot encrypt locally. Use a current browser over HTTPS.");return;}
    var btn=f.querySelector("button[type=submit]");f.dataset.cvbusy="1";if(window.cvBusy)cvBusy(btn,"Transferring…");
    function fail(t){delete f.dataset.cvbusy;if(window.cvIdle)cvIdle(btn);msg(t||"Could not transfer ownership; nothing was changed.");}
    (async function(){
      var p=await post({action:"unlock_params"});if(!p||!p.ok){fail(p&&p.err);return;}
      if(!p.enrolled){fail("This vault cannot be changed in the browser. Nothing was sent.");return;}   // 2026-12-07 (PQ 3f)
      var keys=await C.slotKeys(kw,C.fromB64(p.salt),p.iter);if(!keys){fail("This page has gone stale. Reload it and try again - nothing was changed.");return;}   // 2026-12-07 (pre-push review): checked, not a "Network error"
      keys.kek.fill(0);E("keyword").value="";kw="";
      var j=await post({action:"transfer_v2",new_owner:nw,authkey:C.toB64(keys.authkey),stepup:su});
      if(!j||!j.ok){fail(j&&j.err);return;}
      E("stepup").value="";location.href=HOME;
    })().catch(function(){fail("Network error - nothing was changed. Try again.");});
  });
})();
JS;
    $inner .= '<script src="'.APP_BASE.'cvcrypto.js"></script><script nonce="'.CSP_NONCE.'">var ITER='.(int)VAULT_ITER.',HOME='.json_encode(APP_BASE).';'.$js.'</script>';
    auth_shell('transfer ownership', $inner);
}

// 2026-09-03: removing access gets its own untimed page. It needs a keyword and an
//   authenticator code, and it has real consequences that must be read before
//   confirming - none of which belongs inside a 60-second self-destruct region.
function render_revoke_form($con, $vid, $targetId, $actorUid, $err = null) {
    $slots = vault_keyslots($con, $vid);
    $target = null; $others = [];
    foreach ($slots as $k) {
        if ((int)$k['id'] === (int)$targetId)      $target = $k;
        elseif ((int)$k['user_id'] !== (int)$actorUid) $others[] = $k;
    }
    if (!$target) { render_generic_notice('Nothing to remove', 'That access has already been removed.'); return; }
    $pending = vault_invites_pending($con, $vid);

    $who = h($target['label']).' ('.h($target['username'] ?? '?').')';
    $inner = '<h2 class="at">Remove access</h2>'
      . '<p class="lead">You are about to stop <b>'.$who.'</b> from being able to open this vault.</p>'
      . sec_banner($err, null)
      . '<div class="factlist" style="margin-top:0"><div class="lh"><svg viewBox="0 0 24 24" width="14" height="14" stroke="currentColor" fill="none" stroke-width="1.6"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg> what will happen</div><ul>'
      . '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span><b>'.$who.'</b> will no longer be able to open it.</span></li>'
      . '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span>The vault is <b>re-encrypted under a brand new key</b>. Simply deleting their entry would not be enough &mdash; a saved copy of it would still open the vault later.</span></li>'
      . '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span><b>Your own keyword does not change.</b> Carry on using the one you just typed.</span></li>';
    if ($others) {
        $names = [];
        foreach ($others as $o) $names[] = h($o['label']).' ('.h($o['username'] ?? '?').')';
        $inner .= '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span style="color:var(--amber)"><b>'.count($others).' other '.(count($others)===1?'person':'people').' will also lose access</b> and need a fresh invite: '.implode(', ', $names).'. There is no way round this: replacing the key invalidates every entry, and only yours can be rebuilt because only you have typed a keyword.</span></li>';
    }
    if ($pending) {
        $inner .= '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span>'.count($pending).' unused invite '.(count($pending)===1?'code':'codes').' will stop working.</span></li>';
    }
    $inner .= '</ul></div>'
      . '<div class="warn" style="margin-top:14px"><b>This cannot undo what they have already seen.</b> If they ever opened this vault, they have your seed phrase and removing access does not take it back. If that is a concern, move the funds to a new wallet.</div>'
      . '<div id="pqmsg" style="display:none;margin-top:14px"></div>'   // 2026-12-07 (PQ 3e): in-browser errors
      . '<form method="POST" action="" autocomplete="off" style="margin-top:16px" id="rvForm">'
      . '<input type="hidden" name="action" value="revoke_confirm">'
      . cv_csrf_field()
      . '<input type="hidden" name="vault_id" value="'.cv_ref($vid, 'vault').'">'
      . '<input type="hidden" name="keyslot_id" value="'.cv_ref($targetId, 'keyslot').'">'
      . '<label class="fl" for="rvk">Your keyword</label>'
      . '<div class="field"><input id="rvk" name="keyword" type="password" placeholder="your current keyword" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" autofocus>'
      . '<button type="button" class="eye" data-cv="eye" data-cv-for="rvk" aria-label="show"><svg viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button></div>'
      . '<label class="fl" for="rvs">Authenticator code</label>'
      . '<div class="field"><input id="rvs" name="stepup" type="text" inputmode="numeric" autocomplete="one-time-code" placeholder="6-digit code or backup code" autocorrect="off" autocapitalize="characters" spellcheck="false"></div>'
      . '<div class="hint">Nothing on this page is on a timer. Take as long as you need.</div>'
      . '<div class="row" style="margin-top:18px"><button class="btn btn-primary" type="submit" disabled data-busytext="Removing&hellip;"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M6 6l12 12M18 6L6 18"/></svg> Remove access &amp; re-key</button>'
      . '<a class="btn btn-ghost" href="'.APP_BASE.'">Cancel</a></div></form>';
    /* 2026-12-07 (PQ 3e): remove access HERE. The owner's keyword is proved with an authkey, the phrase
       decrypted in the browser, re-encrypted under a NEW data key, and the owner's keyslot re-wrapped
       (same keyword, new salt). Only ciphertext, the new keyslot and keyword proofs are sent. Not
       enrolled yet -> the form posts the old way, once. */
    $js = <<<'JS'
(function(){
  var f=document.getElementById("rvForm");if(!f)return;f.querySelector("button[type=submit]").disabled=false;var C=window.CVCrypto,E=function(n){return f.elements[n];};   // 2026-12-07 (PQ 3f): submit button is rendered disabled; this script enables it (JS-only)
  function msg(t){var m=document.getElementById("pqmsg");m.className="banner bad";m.textContent=t;m.style.display="flex";}
  function post(o){var b=new URLSearchParams({cvt:E("cvt").value,vault_id:E("vault_id").value,ajax:"1"});for(var k in o)b.set(k,o[k]);
    return fetch("",{method:"POST",body:b,cache:"no-store"}).then(function(r){return r.json();});}
  function rec(r){return{nonce:C.fromB64(r.nonce),tag:C.fromB64(r.tag),ct:C.fromB64(r.ct)};}
  function eq(a,b){return a&&b&&a.length===b.length&&a.every(function(x,i){return x===b[i];});}
  f.addEventListener("submit",function(e){
    e.preventDefault();if(f.dataset.cvbusy)return;   // 2026-12-07 (PQ 3f): no old-way post any more
    var kw=E("keyword").value,su=E("stepup").value.trim();
    if(!kw){msg("Enter your keyword to confirm.");return;}
    if(!C||!window.crypto||!crypto.subtle){msg("This browser cannot encrypt locally. Use a current browser over HTTPS.");return;}
    var btn=f.querySelector("button[type=submit]");f.dataset.cvbusy="1";if(window.cvBusy)cvBusy(btn,"Removing…");
    function fail(t){delete f.dataset.cvbusy;if(window.cvIdle)cvIdle(btn);msg(t||"Could not complete the removal; nothing was changed.");}
    (async function(){
      var p=await post({action:"unlock_params"});if(!p||!p.ok){fail(p&&p.err);return;}
      if(!p.enrolled){fail("This vault cannot be changed in the browser. Nothing was sent.");return;}   // 2026-12-07 (PQ 3f)
      var keys=await C.slotKeys(kw,C.fromB64(p.salt),p.iter);
      if(!keys){fail("This page has gone stale. Reload it and try again - nothing was changed.");return;}   // 2026-12-07 (pre-push review)
      var o=await post({action:"unlock_open",authkey:C.toB64(keys.authkey)});
      if(!o||!o.ok){keys.kek.fill(0);fail((o&&o.err)||"Wrong keyword - nothing was changed.");return;}
      var dek=await C.unwrapWithKek(rec(o.slot),keys.kek);keys.kek.fill(0);
      var pt=dek?await C.decryptDek(rec(o.body),dek):null;if(dek)dek.fill(0);
      if(pt===null){fail();return;}
      var dek2=C.newDek(),b=await C.encryptDek(pt,dek2);
      if(!b||await C.decryptDek(b,dek2)!==pt){dek2.fill(0);fail("Self-check failed; nothing was changed.");return;}
      var w=await C.wrap(dek2,kw,ITER),chk=w?await C.slotKeys(kw,w.salt,w.iter):null,back=chk?await C.unwrapWithKek(w,chk.kek):null;if(chk)chk.kek.fill(0);
      if(!w||!eq(back,dek2)||!eq(chk.authkey,w.authkey)){dek2.fill(0);fail("Self-check failed; nothing was changed.");return;}
      dek2.fill(0);pt=null;E("keyword").value="";kw="";
      var j=await post({action:"revoke_v2",keyslot_id:E("keyslot_id").value,authkey:C.toB64(keys.authkey),stepup:su,
        nonce:C.toB64(b.nonce),tag:C.toB64(b.tag),ct:C.toB64(b.ct),slot_iter:String(w.iter),slot_salt:C.toB64(w.salt),
        slot_nonce:C.toB64(w.nonce),slot_tag:C.toB64(w.tag),slot_ct:C.toB64(w.ct),new_authkey:C.toB64(w.authkey)});
      if(!j||!j.ok){fail(j&&j.err);return;}
      E("stepup").value="";location.href=HOME;
    })().catch(function(){fail("Network error - nothing was changed. Try again.");});
  });
})();
JS;
    $inner .= '<script src="'.APP_BASE.'cvcrypto.js"></script><script nonce="'.CSP_NONCE.'">var ITER='.(int)VAULT_ITER.',HOME='.json_encode(APP_BASE).';'.$js.'</script>';
    auth_shell('remove access', $inner);
}

// 2026-09-05: deleting a vault gets its own untimed page, for the same reasons revoke and
//   transfer do - it is irreversible, the consequences have to be read before confirming,
//   and none of that belongs inside a 60-second self-destruct region.
function render_delete_form($con, $vid, $actorUid, $err = null) {
    $me = null;
    foreach (vault_list_for($con, $actorUid) as $v) if ((int)$v['id'] === (int)$vid) $me = $v;
    if (!$me) { render_generic_notice('Vault not found', 'That vault does not exist, or you cannot open it.'); return; }
    $name    = $me['name'] !== '' ? h($me['name']) : 'this unnamed vault';
    $others  = [];
    foreach (vault_keyslots($con, $vid) as $k) if ((int)$k['user_id'] !== (int)$actorUid) $others[] = $k;
    $pending = vault_invites_pending($con, $vid);

    $inner = '<h2 class="at">Delete vault</h2>'
      . '<p class="lead">You are about to <b>permanently delete '.$name.'</b>, created '.h(substr((string)$me['created_at'],0,10)).'.</p>'
      . sec_banner($err, null)
      . '<div class="warn" style="margin-top:0"><b>This cannot be undone.</b> The stored phrase is destroyed, not archived. If this vault is the only place those words exist, they are gone for good &mdash; make sure you have another copy before you continue.</div>'
      . '<div class="factlist" style="margin-top:14px"><div class="lh"><svg viewBox="0 0 24 24" width="14" height="14" stroke="currentColor" fill="none" stroke-width="1.6"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg> what will happen</div><ul>'
      . '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span>The encrypted phrase, along with its PIN and passphrase, is <b>deleted outright</b>.</span></li>';
    if ($others) {
        $names = [];
        foreach ($others as $o) $names[] = h($o['label']).' ('.h($o['username'] ?? '?').')';
        $inner .= '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span style="color:var(--amber)"><b>'.count($others).' '.(count($others)===1?'person':'people').' this vault is shared with will lose access</b>, with no warning: '.implode(', ', $names).'. Their way in is removed along with the vault itself.</span></li>';
    } else {
        $inner .= '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span>Nobody else has access to this vault, so nobody else is affected.</span></li>';
    }
    if ($pending) {
        $inner .= '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span>'.count($pending).' unused invite '.(count($pending)===1?'code':'codes').' for this vault will stop working.</span></li>';
    }
    $inner .= '<li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span>Your other vaults and your account are untouched.</span></li>'
      . '</ul></div>';
    if ($others) {
        $inner .= '<div class="warn" style="margin-top:14px"><b>Deleting does not un-see anything.</b> Anyone who has already opened this vault knows the phrase, and removing it does not take that back. If that is a concern, move the funds to a new wallet.</div>';
    }
    $inner .= '<form method="POST" action="" autocomplete="off" style="margin-top:16px">'
      . '<input type="hidden" name="action" value="delete_confirm">'
      . cv_csrf_field()
      . '<input type="hidden" name="vault_id" value="'.cv_ref($vid, 'vault').'">'
      . '<label class="fl" for="dlc">Type DELETE to confirm</label>'
      . '<div class="field"><input id="dlc" name="confirm" type="text" placeholder="DELETE" autocomplete="off" autocorrect="off" autocapitalize="characters" spellcheck="false" autofocus></div>'
      . '<label class="fl" for="dls">Authenticator code</label>'
      . '<div class="field"><input id="dls" name="stepup" type="text" inputmode="numeric" autocomplete="one-time-code" placeholder="6-digit code or backup code" autocorrect="off" autocapitalize="characters" spellcheck="false"></div>'
      . '<div class="hint">Your vault keyword is not needed here, so a vault whose keyword you have lost can still be removed. Nothing on this page is on a timer.</div>'
      . '<div class="row" style="margin-top:18px"><button class="btn btn-primary" type="submit" data-busytext="Deleting&hellip;"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/></svg> Delete this vault permanently</button>'
      . '<a class="btn btn-ghost" href="'.APP_BASE.'">Cancel</a></div></form>';
    auth_shell('delete vault', $inner);
}
// A plain one-off notice page, for the cases where there is nothing to act on.
function render_generic_notice($title, $body) {
    auth_shell('notice', '<h2 class="at">'.h($title).'</h2><p class="lead">'.h($body).'</p>'
      . '<div class="row" style="margin-top:18px"><a class="btn btn-primary" href="'.APP_BASE.'">Back to the vault</a></div>');
}

// 2026-09-03: the invite FORM also gets its own page. It lived inside the vault
//   reveal area, which self-destructs after 60s - and filling it in means fetching a
//   code off your phone, which is exactly the kind of pause that ran the timer out
//   and threw the half-filled form away. Nothing on this page is on a timer.
function render_invite_form($vid, $label = '', $err = null) {
    $inner = '<h2 class="at">Invite someone to this vault</h2>'
      . '<p class="lead">They will get their <b>own</b> keyword &mdash; you never learn theirs, they never learn yours. Anyone you invite can open this vault <b>immediately</b> and read the seed phrase.'
      . '<a class="help-more" href="'.APP_BASE.'help/#s11" target="_blank" rel="noopener">Full explanation &rarr;</a></p>'
      . sec_banner($err, null)
      . '<div id="ivmsg" style="display:none"></div>'   // 2026-12-07 (PQ 3d): in-browser invite errors
      . '<form method="POST" action="" autocomplete="off" id="ivForm">'
      . '<input type="hidden" name="action" value="invite_create">'
      . cv_csrf_field()
      . '<input type="hidden" name="vault_id" value="'.cv_ref($vid, 'vault').'">'
      . '<label class="fl" for="ivl">Label</label>'
      . '<div class="field"><input id="ivl" name="label" type="text" value="'.h($label).'" placeholder="who is it for, e.g. spouse" maxlength="32" autocomplete="off" spellcheck="false" autofocus></div>'
      . '<label class="fl" for="ivk">Your keyword</label>'
      . '<div class="field"><input id="ivk" name="keyword" type="password" placeholder="your current keyword" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false">'
      . '<button type="button" class="eye" data-cv="eye" data-cv-for="ivk" aria-label="show"><svg viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button></div>'
      . '<label class="fl" for="ivs">Authenticator code</label>'
      . '<div class="field"><input id="ivs" name="stepup" type="text" inputmode="numeric" autocomplete="one-time-code" placeholder="6-digit code or backup code" autocorrect="off" autocapitalize="characters" spellcheck="false"></div>'
      . '<div class="warn">Take your time &mdash; <b>nothing on this page is on a timer</b>. Go and fetch the code off your phone. If you signed in with a code moments ago, wait for the next one: each code works only once.</div>'
      . '<div class="row" style="margin-top:18px"><button class="btn btn-primary" type="submit" disabled data-busytext="Creating&hellip;"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M12 5v14M5 12h14"/></svg> Create invite code</button>'
      . '<a class="btn btn-ghost" href="'.APP_BASE.'">Cancel</a></div></form>';
    /* 2026-12-07 (PQ 3d): the invite is made HERE. The browser proves the owner's keyword with an
       authkey, unwraps the data key, generates the 24-character code, wraps the key under it and sends
       only the lookup token - then shows the code itself in the panel below (same page as
       render_invite_code). The code never reaches the server. A keyslot that is not enrolled yet
       falls back to posting this form the old way, once. */
    $inner .= '<div id="ivdone" style="display:none">' . invite_code_inner('', '') . '</div>'
      . '<script src="'.APP_BASE.'cvcrypto.js"></script>'
      . '<script nonce="'.CSP_NONCE.'">(function(){'
      . 'var f=document.getElementById("ivForm");if(!f)return;f.querySelector("button[type=submit]").disabled=false;var C=window.CVCrypto,ITER='.(int)VAULT_ITER.',E=function(n){return f.elements[n];};'   // 2026-12-07 (PQ 3f): submit button is rendered disabled; this script enables it (JS-only)
      . 'function msg(t){var m=document.getElementById("ivmsg");m.className="banner bad";m.textContent=t;m.style.display="flex";}'
      . 'function post(o){var b=new URLSearchParams({cvt:E("cvt").value,vault_id:E("vault_id").value,ajax:"1"});for(var k in o)b.set(k,o[k]);'
      .   'return fetch("",{method:"POST",body:b,cache:"no-store"}).then(function(r){return r.json();});}'
      . 'function rec(r){return{nonce:C.fromB64(r.nonce),tag:C.fromB64(r.tag),ct:C.fromB64(r.ct)};}'
      . 'function eq(a,b){return a&&b&&a.length===b.length&&a.every(function(x,i){return x===b[i];});}'
      . 'f.addEventListener("submit",function(e){'
      .   'e.preventDefault();if(f.dataset.cvbusy)return;'   // 2026-12-07 (PQ 3f): no old-way post any more
      .   'var label=E("label").value.trim(),kw=E("keyword").value,su=E("stepup").value.trim();'
      .   'if(!label){msg("Give the invite a label, so you remember who it was for.");return;}'
      .   'if(!kw){msg("Enter your keyword to create an invite.");return;}'
      .   'if(!C||!window.crypto||!crypto.subtle){msg("This browser cannot encrypt locally. Use a current browser over HTTPS.");return;}'
      .   'var btn=f.querySelector("button[type=submit]");f.dataset.cvbusy="1";if(window.cvBusy)cvBusy(btn,"Creating…");'
      .   'function fail(t){delete f.dataset.cvbusy;if(window.cvIdle)cvIdle(btn);msg(t||"Could not create the invite.");}'
      .   '(async function(){'
      .     'var p=await post({action:"unlock_params"});if(!p||!p.ok){fail(p&&p.err);return;}'
      .     'if(!p.enrolled){fail("This vault cannot be changed in the browser. Nothing was sent.");return;}'   // 2026-12-07 (PQ 3f)
      .     'var keys=await C.slotKeys(kw,C.fromB64(p.salt),p.iter);if(!keys){fail("This page has gone stale. Reload it and try again - no invite was created.");return;}'   // 2026-12-07 (pre-push review)
      .     'E("keyword").value="";kw="";'
      .     'var o=await post({action:"unlock_open",authkey:C.toB64(keys.authkey)});'
      .     'if(!o||!o.ok){keys.kek.fill(0);fail((o&&o.err)||"Wrong keyword - no invite was created.");return;}'
      .     'var dek=await C.unwrapWithKek(rec(o.slot),keys.kek);keys.kek.fill(0);if(!dek){fail();return;}'
      .     'var code=C.newInviteCode(),w=await C.wrap(dek,code,ITER);'
      .     'var chk=w?await C.slotKeys(code,w.salt,w.iter):null,back=chk?await C.unwrapWithKek(w,chk.kek):null;if(chk)chk.kek.fill(0);'
      .     'if(!w||!eq(back,dek)){dek.fill(0);fail("Self-check failed; no invite was created.");return;}dek.fill(0);'
      .     'var lk=await C.inviteLookup(code);'
      .     'var j=await post({action:"invite_create_v2",authkey:C.toB64(keys.authkey),label:label,stepup:su,inv_iter:String(w.iter),'
      .       'inv_salt:C.toB64(w.salt),inv_nonce:C.toB64(w.nonce),inv_tag:C.toB64(w.tag),inv_ct:C.toB64(w.ct),lookup:C.toB64(lk)});'
      .     'if(!j||!j.ok){fail(j&&j.err);return;}'
      .     'E("stepup").value="";document.getElementById("ivlabel").textContent=label;'
      .     'document.getElementById("ivcode").textContent=code.match(/.{4}/g).join(" ");code="";'
      .     'var pane=f.closest(".authpane");Array.prototype.forEach.call(pane.children,function(c){if(c.id!=="ivdone")c.style.display="none";});'
      .     'document.getElementById("ivdone").style.display="";'
      .   '})().catch(function(){fail("Network error - no invite was created. Try again.");});'
      . '});})();</script>';
    auth_shell('invite someone', $inner);
}

// 2026-09-03: the invite code gets its OWN page, deliberately.
//   It was first shown inside the vault reveal area, which the 60s auto-lock wipes -
//   so the code could vanish before it was written down, and it can never be shown
//   again. Same one-shot handling as the backup-codes screen: no timer, no auto-lock,
//   and an explicit acknowledgement before leaving.
// 2026-12-07 (PQ 3d): markup moved into invite_code_inner() so the in-browser invite flow can show the
//   identical page with a code the server never saw (the label now sits in a span the script fills).
function invite_code_inner($code, $label) {
    return '<h2 class="at">Invite code for &ldquo;<span id="ivlabel">'.h($label).'</span>&rdquo;</h2>'
      . '<p class="lead">Shown <b>once &mdash; right now</b>. Only a fingerprint of it is stored, so this page can never be shown again. Write it down or copy it before you leave; if you lose it, cancel the invite and create another.</p>'
      . '<div class="bcodes" style="grid-template-columns:1fr;margin:16px 0 10px"><div id="ivcode" style="font-size:18px;letter-spacing:3px">'.h(invite_fmt($code)).'</div></div>'
      . '<div class="row"><button class="btn btn-ghost" type="button" id="ivcopy" data-cv="ivCopy" style="padding:10px 16px;font-size:11px">Copy to clipboard</button></div>'
      . '<div class="warn" style="margin-top:16px">For the next '.(int)INVITE_TTL_HOURS.' hours this code is a <b>full key to this vault</b> &mdash; whoever holds it can open it and read the seed. Hand it over <b>in person</b> if you possibly can, and never send it by email or chat. Copying places it on your clipboard, where other apps can read it.</div>'
      . '<div class="row" style="margin-top:20px"><a class="btn btn-primary" href="'.APP_BASE.'"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M20 6 9 17l-5-5"/></svg> I have saved it &mdash; continue</a></div>'
      . '<script nonce="'.CSP_NONCE.'">function ivCopy(){var t=document.getElementById("ivcode").textContent.trim(),b=document.getElementById("ivcopy");'
      . 'function done(){b.textContent="Copied";setTimeout(function(){b.textContent="Copy to clipboard";},2500);}'
      . 'if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(t).then(done).catch(function(){b.textContent="Copy failed - select it by hand";});}'
      . 'else{var r=document.createRange();r.selectNodeContents(document.getElementById("ivcode"));var sel=getSelection();sel.removeAllRanges();sel.addRange(r);b.textContent="Selected - press Cmd/Ctrl+C";}}</script>';
}

function render_redeem($err = null, $msg = null, $code = '') {
    $min = MIN_KEYSLOT_BITS;
    $inner = '<h2 class="at">Redeem an invite</h2>'
      . '<p class="lead">Someone has shared a vault with you. Enter the code they gave you and choose <b>your own</b> keyword &mdash; they never learn yours, and you never learn theirs.</p>'
      . sec_banner($err, $msg)
      . '<div id="rdmsg" style="display:none"></div>'   // 2026-12-07 (PQ 3d): in-browser redeem errors
      . '<form method="POST" action="" autocomplete="off" id="rdForm"><input type="hidden" name="action" value="redeem">'
      . cv_csrf_field()
      . '<label class="fl" for="ic">Invite code</label>'
      . '<div class="field"><input id="ic" name="code" type="text" value="'.h($code).'" placeholder="XXXX XXXX XXXX XXXX XXXX XXXX" autocomplete="off" autocorrect="off" autocapitalize="characters" spellcheck="false" autofocus></div>'
      . '<label class="fl" for="rk">Choose your keyword</label>'
      . '<div class="field"><input id="rk" name="keyword" type="password" placeholder="needs ~'.$min.'+ bits" autocomplete="new-password" autocorrect="off" autocapitalize="off" spellcheck="false">'
      . '<button type="button" class="eye" data-cv="eye" data-cv-for="rk" aria-label="show"><svg viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button></div>'
      . '<label class="fl" for="rk2">Confirm keyword</label>'
      . '<div class="field"><input id="rk2" name="keyword2" type="password" placeholder="repeat" autocomplete="new-password" autocorrect="off" autocapitalize="off" spellcheck="false"></div>'
      . '<div class="hint" id="rstrength">strength &mdash; enter a keyword</div>'
      . '<div class="row" style="margin-top:10px;gap:8px"><button type="button" class="btn btn-ghost" data-cv="rGen" style="padding:10px 16px;font-size:11px">Generate strong keyword</button></div>'
      . '<div id="rgennote" class="warn" style="display:none;margin-top:10px">Generated a strong keyword and filled both boxes. <b>Copy it somewhere safe now</b> &mdash; it is never stored and cannot be recovered.</div>'
      . '<div class="warn" style="margin-top:14px">This keyword is yours alone. Lose it and your access to the vault is gone &mdash; the owner cannot recover it for you, though they can send a fresh invite.</div>'
      . '<div class="row" style="margin-top:16px"><button class="btn btn-primary" type="submit" disabled data-busytext="Joining&hellip;"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M5 12h14M13 6l6 6-6 6"/></svg> Join vault</button>'
      . '<a class="btn btn-ghost" href="'.APP_BASE.'">Cancel</a></div></form>'
      . '<script src="'.APP_BASE.'words.js"></script>'
      . '<script nonce="'.CSP_NONCE.'">'
      // 2026-09-03: same repetition fix as cvEntropy() and cv_entropy() - distinct words,
      //   and a repetition cap on the character fallback. Keep all three in step.
      . cv_kw_meter_js()
      . 'var MIN='.$min.';'
      . 'function rShow(){var v=document.getElementById("rk").value,s=document.getElementById("rstrength"),b=cvEntropy(v),ok=b>=MIN;'
      . 's.innerHTML=v.length?("strength &mdash; <span style=\"color:"+(ok?"var(--accent)":"var(--danger)")+"\">~"+b+" bits</span> &middot; "+(ok?"accepted":"too weak, needs ~"+MIN)):"strength &mdash; enter a keyword";}'
      . 'document.getElementById("rk").addEventListener("input",rShow);'
      // 2026-12-30: seven DIFFERENT words, like cvDice() - a repeat could score under the app's own floor.
      . 'function rGen(){var W=window.CV_WORDS,kw;if(W&&W.length){var o=[],r=new Uint32Array(1);while(o.length<7){crypto.getRandomValues(r);var w=W[r[0]%W.length];if(o.indexOf(w)<0)o.push(w);}kw=o.join("-");}else{var c="abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789",r2=new Uint32Array(24);crypto.getRandomValues(r2);kw=[].map.call(r2,function(x){return c[x%c.length];}).join("");}'
      . 'var sy="!@#$%^&*?_+=",rr=new Uint32Array(2);crypto.getRandomValues(rr);kw=kw+"-"+(10+rr[0]%90)+sy[rr[1]%sy.length];'
      . 'var a=document.getElementById("rk"),b=document.getElementById("rk2");a.type="text";a.value=kw;b.type="text";b.value=kw;document.getElementById("rgennote").style.display="block";rShow();}'
      . '</script>'
    /* 2026-12-07 (PQ 3d): redeem HERE. The browser sends only the lookup token, gets the wrapped key and
       the vault ciphertext, unwraps with the code, PROVES the key decrypts this vault, wraps it under
       the new keyword and sends the finished keyslot. Neither the code nor the keyword is sent. Same
       checks and wording as the redeem handler. */
      . '<script src="'.APP_BASE.'cvcrypto.js"></script>'
      . '<script nonce="'.CSP_NONCE.'">(function(){'
      . 'var f=document.getElementById("rdForm");if(!f)return;f.querySelector("button[type=submit]").disabled=false;var C=window.CVCrypto,ITER='.(int)VAULT_ITER.',HOME='.json_encode(APP_BASE).',E=function(n){return f.elements[n];};'   // 2026-12-07 (PQ 3f): submit button is rendered disabled; this script enables it (JS-only)
      . 'function msg(t){var m=document.getElementById("rdmsg");m.className="banner bad";m.textContent=t;m.style.display="flex";}'
      . 'function post(o){var b=new URLSearchParams({cvt:E("cvt").value,ajax:"1"});for(var k in o){if(Array.isArray(o[k]))o[k].forEach(function(x){b.append(k,x);});else b.set(k,o[k]);}'
      .   'return fetch("",{method:"POST",body:b,cache:"no-store"}).then(function(r){return r.json();});}'
      . 'function rec(r){return{nonce:C.fromB64(r.nonce),tag:C.fromB64(r.tag),ct:C.fromB64(r.ct)};}'
      . 'function eq(a,b){return a&&b&&a.length===b.length&&a.every(function(x,i){return x===b[i];});}'
      . 'f.addEventListener("submit",function(e){'
      .   'e.preventDefault();if(f.dataset.cvbusy)return;'
      .   'if(!C||!window.crypto||!crypto.subtle){msg("This browser cannot encrypt locally. Use a current browser over HTTPS.");return;}'
      .   'var code=C.normInviteCode(E("code").value),kw=E("keyword").value,kw2=E("keyword2").value;'
      .   'if(!code){msg("That code is not the right shape - 24 letters and digits. Check for a typo.");return;}'
      .   'if(!kw||kw!==kw2){msg("Your two keywords are empty or do not match.");return;}'
      .   'var bits=cvEntropy(kw);if(bits<MIN){msg("That keyword is too weak (~"+bits+" bits; this vault needs ~"+MIN+"). A shared vault is only as strong as its weakest keyword - use Generate.");return;}'
      .   'var btn=f.querySelector("button[type=submit]");f.dataset.cvbusy="1";if(window.cvBusy)cvBusy(btn,"Joining…");'
      .   'function fail(t){delete f.dataset.cvbusy;if(window.cvIdle)cvIdle(btn);msg(t||"Could not join that vault; nothing was changed. Try again.");}'
      .   '(async function(){'
      .     'var lk=C.toB64(await C.inviteLookup(code));'
      .     'var p=await post({action:"redeem_fetch",lookup:lk});if(!p||!p.ok){fail(p&&p.err);return;}'
      .     'var ik=await C.slotKeys(code,C.fromB64(p.inv.salt),p.inv.iter);code="";'
      .     'var dek=ik?await C.unwrapWithKek(rec(p.inv),ik.kek):null;if(ik)ik.kek.fill(0);if(!dek){fail("That code did not work.");return;}'
      .     'var pt=await C.decryptDek(rec(p.body),dek),d=null;try{d=pt?JSON.parse(pt):null;}catch(x){}pt=null;'
      .     'if(!d||!Array.isArray(d.w)){dek.fill(0);fail("That invite does not match its vault. Ask for a new one.");return;}d=null;'
      .     'var w=await C.wrap(dek,kw,ITER),chk=w?await C.slotKeys(kw,w.salt,w.iter):null,back=chk?await C.unwrapWithKek(w,chk.kek):null;if(chk)chk.kek.fill(0);'
      .     'if(!w||!eq(back,dek)||!eq(chk.authkey,w.authkey)){dek.fill(0);fail("Self-check failed; nothing was changed. Try again.");return;}dek.fill(0);'
      .     'var o={action:"redeem_v2",lookup:lk,slot_iter:String(w.iter),slot_salt:C.toB64(w.salt),slot_nonce:C.toB64(w.nonce),slot_tag:C.toB64(w.tag),'
      .       'slot_ct:C.toB64(w.ct),new_authkey:C.toB64(w.authkey),"collide_v[]":[],"collide_a[]":[]};'   // 2026-12-07 (pre-push review): [] names, or PHP keeps only the LAST entry
      .     'var s=await post({action:"kw_salts",vault_id:"0"});'
      .     'for(var x of ((s&&s.slots)||[])){var kx=await C.slotKeys(kw,C.fromB64(x.salt),x.iter);if(kx){kx.kek.fill(0);o["collide_v[]"].push(x.ref);o["collide_a[]"].push(C.toB64(kx.authkey));}}'
      .     'var j=await post(o);if(!j||!j.ok){fail(j&&j.err);return;}'
      .     'E("code").value="";E("keyword").value="";E("keyword2").value="";location.href=HOME;'
      .   '})().catch(function(){fail("Network error - nothing was changed. Try again.");});'
      . '});})();</script>';
    auth_shell('redeem invite', $inner);
}

// 2026-12-07 (PQ 3f): the old `redeem` handler (code + keyword in the request) was removed - see redeem_fetch / redeem_v2.
if (($_GET['screen'] ?? '') === 'redeem') { render_redeem(); exit; }

// 2026-09-03: invite creation lives on its own pages, so a slow form fill or an
//   error can never be wiped by the vault's 60s auto-lock.
if ($action === 'transfer_form') {   // 2026-12-07 (PQ 3f): page only; the change itself is transfer_v2
    $vid = (int)($_POST['vault_id'] ?? 0);
    $row = null;
    foreach (vault_rows_for($con, $__uid) as $r) if ((int)$r['id'] === $vid) $row = $r;
    if (!$row)                            { render_generic_notice('Vault not found', 'That vault does not exist, or you cannot open it.'); exit; }
    if ((int)$row['owner_id'] !== $__uid) { render_generic_notice('Not allowed', 'Only the owner of this vault can transfer it.'); exit; }
    render_transfer_form($con, $vid, $__uid); exit;   // 2026-12-07 (PQ 3f): transfer_confirm removed - see transfer_v2
}
if ($action === 'revoke_form') {   // 2026-12-07 (PQ 3f): page only; the change itself is revoke_v2
    $vid = (int)($_POST['vault_id'] ?? 0);
    $kid = (int)($_POST['keyslot_id'] ?? 0);
    $row = null;
    foreach (vault_rows_for($con, $__uid) as $r) if ((int)$r['id'] === $vid) $row = $r;
    // Only the vault's owner may remove people, and never their own entry - that would
    // orphan the vault. A guest must not be able to lock the owner out.
    if (!$row)                                  { render_generic_notice('Vault not found', 'That vault does not exist, or you cannot open it.'); exit; }
    if ((int)$row['owner_id'] !== $__uid)       { render_generic_notice('Not allowed', 'Only the owner of this vault can remove access.'); exit; }
    $slots = vault_keyslots($con, $vid);
    $target = null;
    foreach ($slots as $k) if ((int)$k['id'] === $kid) $target = $k;
    if (!$target)                               { render_generic_notice('Nothing to remove', 'That access has already been removed.'); exit; }
    if ((int)$target['user_id'] === $__uid)     { render_generic_notice('Not allowed', 'You cannot remove your own access - that would leave the vault with no way in.'); exit; }

    render_revoke_form($con, $vid, $kid, $__uid); exit;   // 2026-12-07 (PQ 3f): revoke_confirm removed - see revoke_v2
}
// 2026-09-05: delete a vault. Owner only, and gated on the authenticator step-up plus a
//   typed confirmation rather than the vault keyword - see vault_delete() for why.
if ($action === 'delete_form' || $action === 'delete_confirm') {
    $vid = (int)($_POST['vault_id'] ?? 0);
    $row = null;
    foreach (vault_rows_for($con, $__uid) as $r) if ((int)$r['id'] === $vid) $row = $r;
    if (!$row)                            { render_generic_notice('Vault not found', 'That vault does not exist, or you cannot open it.'); exit; }
    if ((int)$row['owner_id'] !== $__uid) { render_generic_notice('Not allowed', 'Only the owner of this vault can delete it.'); exit; }

    if ($action === 'delete_form') { render_delete_form($con, $vid, $__uid); exit; }

    $typed = strtoupper(trim((string)($_POST['confirm'] ?? '')));
    if ($typed !== 'DELETE') { render_delete_form($con, $vid, $__uid, 'Type DELETE in the box to confirm.'); exit; }
    $e = auth_stepup_check($con, $__uid, (string)($_POST['stepup'] ?? ''));
    if ($e !== '')           { render_delete_form($con, $vid, $__uid, $e); exit; }

    // count who loses access BEFORE the row - and its keyslots - disappear
    $lost = 0;
    foreach (vault_keyslots($con, $vid) as $k) if ((int)$k['user_id'] !== $__uid) $lost++;

    $err2 = vault_delete($con, $row, $__uid);
    if ($err2 !== null) { render_delete_form($con, $vid, $__uid, $err2); exit; }
    $_SESSION['cv_flash'] = 'Vault deleted permanently. The phrase it held is gone.'
        . ($lost > 0 ? ' '.$lost.' other '.($lost === 1 ? 'person has' : 'people have').' lost access to it.' : '');
    header('Location: ' . APP_BASE); exit;
}
if ($action === 'invite_form') {
    // 2026-09-03: SECURITY - only the owner decides who else gets in. Previously any
    //   keyslot holder could issue invites to a vault that was not theirs.
    $vid = (int)($_POST['vault_id'] ?? 0);
    if (!vault_is_owner($con, $vid, $__uid)) { render_generic_notice('Not allowed', 'Only the owner of this vault can invite people to it.'); exit; }
    render_invite_form($vid); exit;
}
/* 2026-12-07 (PQ 3f): the old keyword-carrying handlers were removed here - invite_create, rekey_slot,
   create, unlock (its keyword path) and update. Their replacements (invite_create_v2,
   rekey_v2, create_v2, unlock_params/unlock_open, save_v2) never receive a keyword or a phrase, and
   keyslots from before are enrolled once through unlock_upgrade (LEGACY_UPGRADE_ROUTE), so nothing
   needs the old routes. A stale page posting one of them now just re-renders. */
if ($action === 'invite_cancel') {
    // Cancelling only ever removes access, so it does not need step-up.
    $activeTab = 'unlock';
    $iid = (int)($_POST['invite_id'] ?? 0);
    $d = mysqli_prepare($con, "DELETE FROM vault_invite WHERE id=? AND created_by=? AND used_at IS NULL");
    if ($iid > 0 && $d) {
        mysqli_stmt_bind_param($d, 'ii', $iid, $__uid);
        $msg = (mysqli_stmt_execute($d) && mysqli_stmt_affected_rows($d) === 1)
             ? 'Invite cancelled - that code no longer works.'
             : 'That invite was already used or cancelled.';
    } else $err = 'Could not cancel that invite.';
}
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta http-equiv="Cache-Control" content="no-store, no-cache, must-revalidate, max-age=0">
<title>Coldvault</title>
<link rel="stylesheet" href="style.css">
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI+PHJlY3Qgd2lkdGg9IjI0IiBoZWlnaHQ9IjI0IiByeD0iNSIgZmlsbD0iIzBhMGMwZCIvPjxnIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzVmZTNjMyIgc3Ryb2tlLXdpZHRoPSIxLjkiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCI+PHJlY3QgeD0iNC41IiB5PSIxMC41IiB3aWR0aD0iMTUiIGhlaWdodD0iOS41IiByeD0iMiIvPjxwYXRoIGQ9Ik04IDEwLjVWN2E0IDQgMCAwIDEgOCAwdjMuNSIvPjxjaXJjbGUgY3g9IjEyIiBjeT0iMTUuNSIgcj0iMS4zIiBmaWxsPSIjNWZlM2MzIiBzdHJva2U9Im5vbmUiLz48L2c+PC9zdmc+">
</head>
<body>
<script src="<?php echo APP_BASE;?>words.js"></script>
<script src="<?php echo APP_BASE;?>cvcrypto.js"></script><!-- 2026-12-07 (PQ 3a): in-browser unlock -->

<div class="wrap">
  <div class="top">
    <div class="brand">
      <div class="mark"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="10.5" width="16" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/><circle cx="12" cy="15.5" r="1.4"/></svg></div>
      <div><h1>Cold<span class="b">vault</span><span class="cursor"></span></h1><div class="tagline">offline-grade seed custody</div></div>
    </div>
    <div class="badges"><span class="badge" style="color:var(--accent)"><span class="dot"></span> <?php echo h(auth_uname());?></span><span class="badge"><span class="dot"></span> zero-trace</span><span class="badge"><span class="dot"></span> aes-256-gcm</span><span class="badge"><span class="dot"></span> pbkdf2 kdf</span><button class="infobtn" type="button" data-cv="cvSecHelp" aria-label="About the security" title="What do these mean?" style="margin:0 2px"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><circle cx="12" cy="7.8" r="1" fill="currentColor" stroke="none"/></svg></button><a class="btn btn-ghost" href="<?php echo APP_BASE;?>security/" style="padding:8px 13px;font-size:10px;letter-spacing:1px;margin:0 0 0 4px">Security</a><a class="btn btn-ghost" href="<?php echo APP_BASE;?>help/" style="padding:8px 13px;font-size:10px;letter-spacing:1px;margin:0 0 0 4px">Help</a><form method="POST" action="" style="margin:0 0 0 4px"><input type="hidden" name="action" value="logout"><?php echo cv_csrf_field();?><button class="btn btn-ghost" type="submit" style="padding:8px 13px;font-size:10px;letter-spacing:1px">Lock</button></form></div>
  </div>

  <div id="sechelp" class="helpnote" style="display:none">
    <svg viewBox="0 0 24 24" stroke-width="1.7"><path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"/></svg>
    <div><b>AES-256-GCM</b> is the encryption that locks your seed — the same cipher used to protect top-secret data. The “GCM” part also detects tampering, so a wrong keyword fails cleanly instead of leaking anything. <b>PBKDF2 KDF</b> turns your keyword into the encryption key by hashing it 450,000 times, which makes every password guess ~450,000&times; slower — so brute-forcing your keyword is enormously expensive. <b>Zero-trace</b>: your keyword and seed are never stored or logged, the page is never cached, and only ciphertext ever reaches the database. <a class="help-more" href="<?php echo APP_BASE;?>help/#s4" target="_blank" rel="noopener">Full explanation &rarr;</a></div>
  </div>
  <div class="card">
    <div class="tabs" role="tablist">
      <button class="tab" role="tab" data-pane="unlock"  aria-selected="<?php echo $activeTab==='unlock'?'true':'false';?>"><span class="n">01</span>Unlock</button>
      <button class="tab" role="tab" data-pane="create"  aria-selected="<?php echo $activeTab==='create'?'true':'false';?>"><span class="n">02</span>New vault</button>
    </div>

    <!-- UNLOCK -->
    <section class="pane <?php echo $activeTab==='unlock'?'on':'';?>" id="unlock">
      <?php if($activeTab==='unlock' && $msg): ?><div class="banner ok"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M20 6 9 17l-5-5"/></svg><span><?php echo h($msg);?></span></div><?php endif; ?>
      <?php if($activeTab==='unlock' && $err): ?><div class="banner bad"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span><?php echo h($err);?></span></div><?php endif; ?>
      <?php if(!empty($notice)): ?><div class="warn" style="margin-bottom:18px"><?php echo h($notice);?></div><?php endif; ?>
      <?php
        $__vl = vault_list_for($con, $__uid);
        // 2026-09-03: two-step unlock. With one vault there is nothing to choose, so it
        //   goes straight to the keyword. With several, you pick first and the keyword
        //   step then targets exactly that vault - one key derivation, whatever you own.
        $__target = null;
        if (count($__vl) === 1)      $__target = $__vl[0];
        elseif ($pickedVault > 0)    { foreach($__vl as $vv) if ((int)$vv['id'] === $pickedVault) $__target = $vv; }
        elseif ($revealedId)         { foreach($__vl as $vv) if ((int)$vv['id'] === (int)$revealedId) $__target = $vv; }
        $__vname = function($v){ return $v['name'] !== '' ? h($v['name']) : 'Unnamed vault'; };
      ?>
      <?php if(count($__vl) === 0): ?>
      <p class="lead">Nothing stored yet.</p>
      <div class="warn">You have no vaults. Open <b>New vault</b> to store your first recovery phrase.</div>

      <?php elseif($__target === null): ?>
      <!-- STEP 1: choose a vault -->
      <p class="lead">You have <b><?php echo count($__vl);?></b> vaults. Choose the one to open, then enter its keyword.</p>
      <?php foreach($__vl as $vv): ?>
      <form method="POST" action="" style="margin:0 0 9px">
        <input type="hidden" name="action" value="unlock_pick">
        <?php echo cv_csrf_field();?>
        <input type="hidden" name="vault_id" value="<?php echo cv_ref($vv['id'], 'vault');?>">
        <button type="submit" class="vaultpick" data-busytext="Opening&hellip;">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><rect x="4" y="10.5" width="16" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/><circle cx="12" cy="15.5" r="1.3" fill="currentColor" stroke="none"/></svg>
          <span class="vp-main"><?php echo $__vname($vv);?></span>
          <span class="vp-meta">created <?php echo h(substr((string)$vv['created_at'],0,10));?><?php if((int)$vv['holders'] > 1): ?> &middot; <span style="color:var(--amber)">shared with <?php echo (int)$vv['holders']-1;?></span><?php endif; ?><?php if((int)$vv['owner_id'] !== $__uid): ?> &middot; not yours<?php endif; ?></span>
          <svg class="vp-go" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M9 6l6 6-6 6"/></svg>
        </button>
      </form>
      <?php endforeach; ?>

      <?php else: ?>
      <!-- STEP 2: the keyword, for that vault only -->
      <?php if(count($__vl) > 1): ?>
      <form method="POST" action="" style="margin:0 0 16px">
        <input type="hidden" name="action" value="unlock_pick">
        <?php echo cv_csrf_field();?>
        <input type="hidden" name="vault_id" value="0">
        <button type="submit" class="btn btn-ghost" style="padding:8px 13px;font-size:10px;letter-spacing:1px"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M19 12H5M11 6l-6 6 6 6"/></svg> All vaults</button>
      </form>
      <?php endif; ?>
      <div class="gridhead" style="margin-top:0"><span class="t">Opening <?php echo $__vname($__target);?></span></div>
      <!-- 2026-12-07 (PQ 3f): the key is now derived in the browser -->
      <p class="lead">The key is derived in this browser &mdash; your keyword never leaves it, and is never saved or logged.</p>
      <div id="unlockmsg"></div>
      <form method="POST" action="" autocomplete="off" id="unlockForm">
        <input type="hidden" name="action" value="unlock">
        <?php echo cv_csrf_field();?>
        <input type="hidden" name="vault_id" value="<?php echo cv_ref($__target['id'], 'vault');?>">
        <label class="fl" for="uk">Keyword</label>
        <div class="field">
          <input id="uk" name="keyword" type="password" placeholder="••••••••••••••••" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"<?php echo $revealed===null?' autofocus':'';?>>
          <button type="button" class="eye" data-cv="peek" data-cv-for="uk" aria-label="show"><svg viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button>
        </div>
        <div class="row"><button class="btn btn-primary" type="submit" disabled data-busytext="Decrypting&hellip;"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M5 12h14M13 6l6 6-6 6"/></svg> Decrypt</button></div>
      </form>
      <?php if((int)$__target['owner_id'] === $__uid): ?>
      <!-- 2026-09-05: reachable WITHOUT unlocking, deliberately: a vault whose keyword has
           been lost is exactly the one you most need to remove. Opens its own untimed page. -->
      <form method="POST" action="" style="margin-top:22px;padding-top:14px;border-top:1px solid var(--line)">
        <input type="hidden" name="action" value="delete_form">
        <?php echo cv_csrf_field();?>
        <input type="hidden" name="vault_id" value="<?php echo cv_ref($__target['id'], 'vault');?>">
        <button class="btn btn-ghost" type="submit" data-busytext="Opening&hellip;" style="padding:9px 14px;font-size:10.5px;letter-spacing:1px;color:var(--danger);border-color:var(--accent-dim)"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/></svg> Delete this vault</button>
      </form>
      <?php endif; ?>
      <?php endif; ?>
      <?php if($__target !== null):
        $revealedId = (int)$__target['id'];          // everything below already keys off this
        $__ownerId  = vault_owner_id($con, $revealedId);
        $__isOwner  = ($__ownerId === $__uid);
      ?>
      <!-- 2026-09-03: rendered EMPTY and hidden. The phrase arrives as JSON from the AJAX
           unlock and is written in by script, so this document never contains it. -->
      <div id="revealbox" style="display:none">
      <form method="POST" action="" autocomplete="off" id="editForm">
        <input type="hidden" name="action" value="update">
        <?php echo cv_csrf_field();?>
        <input type="hidden" name="vault_id" value="<?php echo cv_ref($revealedId, 'vault');?>">
        <div class="gridhead"><span class="t" id="seedcount">phrase + PIN + passphrase</span>
          <div style="display:flex;gap:8px">
            <button class="clock" type="button" data-cv="cvKeep" id="cvclock" title="Tap to keep it open"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7.5V12l3 2"/></svg><span class="tt">1:00</span></button><button class="infobtn" type="button" data-cv="cvHelp" id="cvinfo" aria-label="About the timer" title="What is this?"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><circle cx="12" cy="7.8" r="1" fill="currentColor" stroke="none"/></svg></button><button class="btn btn-ghost" type="button" data-cv="toggleMask" id="maskbtn">Show</button>
            <?php if($__isOwner): ?><button class="btn btn-ghost" type="button" data-cv="editMode" id="editbtn">Edit</button><?php endif; ?>
          </div>
        </div>
        <div id="cvhelp" class="helpnote" style="display:none">
          <svg viewBox="0 0 24 24" stroke-width="1.7"><circle cx="12" cy="12" r="9"/><path d="M12 7.5V12l3 2"/></svg>
          <div><b>Auto-hide timer.</b> For your security the decrypted vault hides itself after 60 seconds. <b>Tap the clock</b> to reset it and keep the vault open. At 0:00 — or if you switch tabs or reload — it re-locks and you'll need your keyword again to view it. <a class="help-more" href="<?php echo APP_BASE;?>help/#s8" target="_blank" rel="noopener">Full explanation &rarr;</a></div>
        </div>
        <div class="seed reveal-anim masked" id="useed"></div>
        <?php if($__isOwner): ?>
        <div id="editbox" style="display:none">
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:16px">
            <div><label class="fl" for="ek">Keyword (required to save)</label><div class="field"><input id="ek" name="keyword" type="password" placeholder="current keyword" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"></div></div>
            <div><label class="fl" for="evn">Vault name (optional)</label><div class="field"><input id="evn" name="vname" type="text" value="<?php echo h($__target['name']);?>" placeholder="blank = no name" maxlength="40" autocomplete="off" spellcheck="false"></div></div>
            <div><label class="fl" for="enk">New keyword (optional)</label><div class="field"><input id="enk" name="new_keyword" type="password" placeholder="blank = keep current; needs ~<?php echo (int)MIN_KEYSLOT_BITS;?>+ bits" autocomplete="new-password" autocorrect="off" autocapitalize="off" spellcheck="false"></div></div>
          </div>
          <div id="editmsg" class="banner" style="display:none;margin:14px 0 0"></div>
          <div class="row"><button class="btn btn-primary" type="submit" disabled data-busytext="Saving…"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M20 6 9 17l-5-5"/></svg> Save changes</button><button class="btn btn-ghost" type="button" data-cv="reload">Cancel</button></div>
        </div>
        <?php endif; ?>
      </form>
      <?php
        $__ks  = vault_keyslots($con, (int)$revealedId);
        $__inv = vault_invites_pending($con, (int)$revealedId);
      ?>
      <div id="sharedbox">
        <div class="gridhead"><span class="t">Shared access</span>
          <span class="hint" style="margin:0"><?php echo count($__ks);?> keyword<?php echo count($__ks)===1?'':'s';?> can open this vault</span>
        </div>
        <div class="factlist">
          <div class="lh"><svg viewBox="0 0 24 24" width="14" height="14" stroke="currentColor" fill="none" stroke-width="1.6"><path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"/></svg> who can open it</div>
          <ul>
            <?php
              // 2026-09-07 (security review): a GUEST no longer sees every other holder's private
              //   label, username and join date - only their own row. Those labels are notes the
              //   OWNER wrote about third parties ("wife", "lawyer"), so showing the full sharing
              //   graph to every guest leaked the owner's and co-holders' identities.
              foreach($__ks as $k): if(!$__isOwner && (int)$k['user_id'] !== $__uid) continue;
                // A guest sees a neutral label for their own row, never the owner's private note.
                $__klabel = $__isOwner ? $k['label'] : 'Your access';
              ?>
            <li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span><b><?php echo h($__klabel);?></b> &middot; <span class="m"><?php echo h($k['username'] ?? '?');?></span> &middot; added <?php echo h(substr((string)$k['created_at'],0,10));?><?php if((int)$k['user_id'] === $__ownerId): ?> &middot; <span class="m" style="color:var(--amber)">owner</span><?php endif; ?><?php echo $k['last_used_at']?' &middot; last used '.h(substr((string)$k['last_used_at'],0,10)):'';?><?php if($__isOwner && (int)$k['user_id'] !== $__uid): ?>
              <form method="POST" action="" style="display:inline;margin-left:8px"><input type="hidden" name="action" value="revoke_form"><?php echo cv_csrf_field();?><input type="hidden" name="vault_id" value="<?php echo cv_ref($revealedId, 'vault');?>"><input type="hidden" name="keyslot_id" value="<?php echo cv_ref($k['id'], 'keyslot');?>"><button class="btn btn-ghost" type="submit" data-busytext="Opening&hellip;" style="padding:4px 10px;font-size:9.5px;letter-spacing:1px">Remove</button></form>
            <?php endif; ?></span></li>
            <?php endforeach; ?>
            <?php foreach($__isOwner ? $__inv : [] as $iv): ?>
            <li><svg viewBox="0 0 24 24" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M12 7.5V12l3 2"/></svg><span><b><?php echo h($iv['label']);?></b> &middot; invite pending, expires <?php echo h(substr((string)$iv['expires_at'],0,16));?>
              <form method="POST" action="" style="display:inline;margin-left:8px"><input type="hidden" name="action" value="invite_cancel"><?php echo cv_csrf_field();?><input type="hidden" name="invite_id" value="<?php echo cv_ref($iv['id'], 'invite');?>"><button class="btn btn-ghost" type="submit" data-busytext="Cancelling&hellip;" style="padding:4px 10px;font-size:9.5px;letter-spacing:1px">Cancel</button></form>
            </span></li>
            <?php endforeach; ?>
          </ul>
        </div>
        <?php if(!$__isOwner): ?>
        <div class="hint" style="margin-top:12px">You can open and read this vault, and change your own keyword for it. Only its owner can change its contents, or invite and remove people.</div>
        <!-- 2026-09-08 (Pass 7): a guest can now rotate their own keyword. This used to say only
             that the owner could change things, which read as "you can change nothing" - so
             somebody who thought their keyword had leaked had to ask the owner to remove and
             re-invite them. Its own form, because nesting a form inside #editForm is invalid HTML
             and #editForm posts action=update. -->
        <!-- 2026-12-07 (PQ 3e): data-cv-validate removed - the in-browser rekey script runs validateRekey() itself. -->
        <form method="POST" action="" autocomplete="off" style="margin-top:14px" id="rkForm">
          <input type="hidden" name="action" value="rekey_slot">
          <?php echo cv_csrf_field();?>
          <input type="hidden" name="vault_id" value="<?php echo cv_ref($revealedId, 'vault');?>">
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:14px">
            <div><label class="fl" for="rkcur">Your current keyword</label><div class="field"><input id="rkcur" name="keyword" type="password" placeholder="the one you just used" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"></div></div>
            <div><label class="fl" for="rknew">Your new keyword</label><div class="field"><input id="rknew" name="new_keyword" type="password" placeholder="needs ~<?php echo (int)MIN_KEYSLOT_BITS;?>+ bits" autocomplete="new-password" autocorrect="off" autocapitalize="off" spellcheck="false"></div></div>
          </div>
          <div class="row" style="margin-top:12px"><button class="btn btn-ghost" type="submit" disabled data-busytext="Changing&hellip;" style="padding:11px 18px;font-size:11px"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M4 4v6h6M20 20v-6h-6"/><path d="M20 9a8 8 0 0 0-14-3M4 15a8 8 0 0 0 14 3"/></svg> Change my keyword</button></div>
          <div class="hint" style="margin-top:10px">This changes only <b>your own</b> way in. The vault's contents are untouched, and the owner and anyone else with access keep their own keywords.</div>
        </form>
        <?php else: ?>
        <form method="POST" action="" style="margin-top:14px">
          <input type="hidden" name="action" value="invite_form">
          <?php echo cv_csrf_field();?>
          <input type="hidden" name="vault_id" value="<?php echo cv_ref($revealedId, 'vault');?>">
          <button class="btn btn-ghost" type="submit" data-busytext="Opening&hellip;" style="padding:11px 18px;font-size:11px"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M12 5v14M5 12h14"/></svg> Invite someone to this vault</button>
        </form>
        <?php if(count($__ks) > 1): ?>
        <form method="POST" action="" style="margin-top:8px">
          <input type="hidden" name="action" value="transfer_form">
          <?php echo cv_csrf_field();?>
          <input type="hidden" name="vault_id" value="<?php echo cv_ref($revealedId, 'vault');?>">
          <button class="btn btn-ghost" type="submit" data-busytext="Opening&hellip;" style="padding:11px 18px;font-size:11px"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M5 12h14M13 6l6 6-6 6"/></svg> Transfer ownership</button>
        </form>
        <?php endif; ?>
        <?php endif; ?>
      </div>
      </div><!-- /revealbox -->
      <p class="hint" id="revealhint" style="display:none;margin-top:14px">Fetched just now and held only in this tab — nothing here is cached; leaving or reloading wipes it.<?php echo $__isOwner ? ' Use <b>Edit</b> to fix a word, the PIN, or the passphrase.' : ' This vault is <b>read-only</b> for you: only its owner can change what it contains.';?></p>
      <div class="banner ok" id="relocknote" style="display:none;margin-top:14px"><svg viewBox="0 0 24 24" stroke-width="1.8"><rect x="4" y="10.5" width="16" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/></svg><span>Auto-locked — enter your keyword above to view it again.</span></div>
      <?php endif; ?>
    </section>

    <!-- CREATE -->
    <section class="pane <?php echo $activeTab==='create'?'on':'';?>" id="create">
      <?php if($activeTab==='create' && $msg): ?><div class="banner ok"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M20 6 9 17l-5-5"/></svg><span><?php echo h($msg);?></span></div><?php endif; ?>
      <?php if($activeTab==='create' && $err): ?><div class="banner bad"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/></svg><span><?php echo h($err);?></span></div><?php endif; ?>
      <p class="lead">Create a new vault. Everything is encrypted <b>server-side</b> before it reaches the database.</p>
      <!-- 2026-12-07 (PQ 3c): data-cv-validate removed - the in-browser create script runs validateCreate() itself. -->
      <form method="POST" action="" autocomplete="off" id="createForm">
        <input type="hidden" name="action" value="create">
        <?php echo cv_csrf_field();?>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:14px">
          <div><label class="fl" for="ck">Keyword</label><div class="field"><input id="ck" name="keyword" type="password" placeholder="needs ~<?php echo (int)MIN_KEYSLOT_BITS;?>+ bits — use Generate" autocomplete="new-password" autocorrect="off" autocapitalize="off" spellcheck="false"><button type="button" class="eye" data-cv="peek" data-cv-for="ck" aria-label="show"><svg viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button></div></div>
          <div><label class="fl" for="ck2">Confirm keyword</label><div class="field"><input id="ck2" name="keyword2" type="password" placeholder="repeat" autocomplete="new-password" autocorrect="off" autocapitalize="off" spellcheck="false"></div></div>
        </div>
        <label class="fl" for="vn" style="margin-top:4px">Vault name (optional)</label>
        <div class="field"><input id="vn" name="vname" type="text" placeholder="e.g. main backup - helps you pick it later" maxlength="40" autocomplete="off" spellcheck="false"></div>
        <div class="hint" id="strength">strength — enter a keyword · random &gt; passphrase &gt; words</div>
        <div class="row" style="margin-top:10px;gap:8px">
          <button type="button" class="btn btn-ghost" data-cv="cvGenKeyword" style="padding:10px 16px;font-size:11px"><svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M4 4v6h6M20 20v-6h-6"/><path d="M20 9a8 8 0 0 0-14-3M4 15a8 8 0 0 0 14 3"/></svg> Generate strong keyword</button>
          <button class="infobtn" type="button" data-cv="cvKwHelp" aria-label="About the keyword" title="What is the keyword?"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><circle cx="12" cy="7.8" r="1" fill="currentColor" stroke="none"/></svg></button>
        </div>
        <div id="kwhelp" class="helpnote" style="display:none"><svg viewBox="0 0 24 24" stroke-width="1.7"><path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"/></svg><div><b>The keyword encrypts this vault</b> — it is Coldvault's master password for your seed (it never touches your wallet). Pick something strong, or hit <b>Generate</b> for a random 7-word passphrase. It is stretched with PBKDF2 and <b>never stored</b>; lose it and the vault cannot be decrypted, so save it somewhere safe. <a class="help-more" href="<?php echo APP_BASE;?>help/#s1" target="_blank" rel="noopener">Full explanation &rarr;</a></div></div>
        <div id="gennote" class="warn" style="display:none;margin-top:10px">Generated a strong random keyword (7 words + a number and symbol) and filled both boxes. <b>Copy it somewhere safe now</b> (a password manager) — it is not stored anywhere and cannot be recovered.</div>
        <div class="gridhead"><span class="t">Seed phrase <button class="infobtn" type="button" data-cv="cvSeedHelp" aria-label="About these fields" title="What are these?" style="margin-left:5px;vertical-align:middle"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><circle cx="12" cy="7.8" r="1" fill="currentColor" stroke="none"/></svg></button></span><span class="hint" style="margin:0;display:flex;align-items:center;gap:8px">
          <label for="wcount" style="margin:0">length</label>
          <select id="wcount" name="wcount" data-cv-change="cvSetCount" style="background:var(--slot);border:1px solid var(--line2);color:var(--text);font-family:var(--mono);font-size:11px;border-radius:7px;padding:5px 7px">
            <?php foreach(SEED_LENGTHS as $L): ?><option value="<?php echo (int)$L;?>"<?php echo $L===SEED_LENGTH_DEFAULT?' selected':'';?>><?php echo (int)$L;?> words</option><?php endforeach; ?>
          </select>
          &middot; or just paste the whole phrase into slot 01</span></div>
        <div id="seedhelp" class="helpnote" style="display:none"><svg viewBox="0 0 24 24" stroke-width="1.7"><rect x="4" y="10.5" width="16" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/></svg><div><b>The words</b> = your wallet recovery phrase, whatever length your wallet gave you (12, 15, 18, 21 or 24 for BIP39; 20 or 33 for SLIP-39 Shamir shares). Pick the length above, or just paste the phrase into slot 01 and it will size itself. <b>PIN</b> (optional) = a device PIN to keep alongside it. <b>Passphrase</b> (optional) = a human-chosen extra password (BIP39 “25th word”) that opens a <b>separate hidden wallet</b>. Only fill it if your wallet uses one — and it must match your wallet <b>exactly</b>. If you're storing an existing wallet, type its existing passphrase (or leave blank). <a class="help-more" href="<?php echo APP_BASE;?>help/#s7" target="_blank" rel="noopener">Full explanation &rarr;</a></div></div>
        <div class="seed" id="cseed">
          <?php for($i=1;$i<=SEED_LENGTH_MAX;$i++): ?>
          <div class="slot" data-i="<?php echo $i;?>"<?php echo $i>SEED_LENGTH_DEFAULT?' style="display:none"':'';?>><span class="idx"><?php echo str_pad((string)$i,2,'0',STR_PAD_LEFT);?></span><input type="password" name="w[]" placeholder="word <?php echo $i;?>" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"></div>
          <?php endfor; ?>
          <div class="slot pin"><span class="idx">PIN</span><input type="password" name="pin" placeholder="PIN (optional)" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"></div>
          <div class="slot pass"><span class="idx">PASS</span><input type="password" name="pass" placeholder="Passphrase / 25th word (optional)" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"></div>
        </div>
        <div class="row" style="margin-top:20px"><button class="btn btn-primary" type="submit" disabled data-busytext="Encrypting…"><svg viewBox="0 0 24 24" stroke-width="1.8"><rect x="4" y="10.5" width="16" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/></svg> Encrypt &amp; store</button><button class="btn btn-ghost" type="button" data-cv="clearAll">Clear all</button></div>
      </form>
      <div class="factlist">
        <div class="lh"><svg viewBox="0 0 24 24" width="14" height="14" stroke="currentColor" fill="none" stroke-width="1.6"><path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"/></svg> no-trace guarantees</div>
        <ul>
          <!-- 2026-12-07 (PQ 3f): was "PBKDF2 · 100k" (out of date) and implied server-side use -->
          <li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span><b>Keyword never leaves this browser.</b> Used here to derive the key with <span class="m">PBKDF2 · 450k</span>, then discarded.</span></li>
          <li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span><b>Seed encrypted with <span class="m">AES-256-GCM</span></b>, random salt + nonce per vault. Wrong keyword fails cleanly — no oracle.</span></li>
          <li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span><b>Database sees ciphertext only.</b> Plaintext never appears in a database query.</span></li>
          <li><svg viewBox="0 0 24 24" stroke-width="1.8"><path d="M20 6 9 17l-5-5"/></svg><span><b>No browser residue.</b> <span class="m">POST</span> only, <span class="m">no-store</span> headers, autofill off, fields wiped on leave.</span></li>
        </ul>
      </div>
    </section>

  </div>
  <div class="foot">coldvault · encrypted at rest · nothing cached</div>
</div>
<?php echo cv_busy_js(); ?>
<div class="toast" id="toast"><svg viewBox="0 0 24 24" stroke-width="2"><path d="M20 6 9 17l-5-5"/></svg><span id="toastmsg">wiped</span></div>
<div class="modal" id="idleModal">
  <div class="modal-card">
    <div class="mc-ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 7.5V12l3 2"/></svg></div>
    <h3>Still there?</h3>
    <p>You've been inactive. For your security this vault will lock and sign you out in <b id="idleLeft">1:00</b>.</p>
    <div class="mc-row"><button class="btn btn-primary" type="button" data-cv="idleStay">Stay logged in</button><button class="btn btn-ghost" type="button" data-cv="idleLogoutNow">Log out now</button></div>
  </div>
</div>
<script nonce="<?php echo CSP_NONCE;?>">
  // 2026-09-01: a reload must NOT resubmit the unlock POST (that would re-decrypt after auto-lock).
  //             Convert this history entry to a plain GET so Cmd+R reloads locked, no resubmission prompt.
  try{ if(window.history&&history.replaceState) history.replaceState(null,'',location.pathname); }catch(e){}
  const tabs=[...document.querySelectorAll('.tab')];
  tabs.forEach(t=>t.onclick=()=>{if(t.dataset.pane!=='unlock'&&document.getElementById('editForm'))cvRelock();tabs.forEach(x=>x.setAttribute('aria-selected',x===t));document.querySelectorAll('.pane').forEach(p=>p.classList.remove('on'));document.getElementById(t.dataset.pane).classList.add('on');});
  function peek(id,btn){const el=document.getElementById(id);el.type=el.type==='password'?'text':'password';btn.style.color=el.type==='text'?'var(--accent)':'';}
  let masked=true;
  const CVMASK='••••••••';
  // 2026-09-03: the phrase lives HERE, in memory, and nowhere in the document. It is
  //   written into the inputs only while visible, and wiped on re-lock. Values are set
  //   through .value (never innerHTML), so no word is ever HTML-parsed.
  var CV_SEED = null;
  function cvSeedVals(){ return CV_SEED ? CV_SEED.words.concat([CV_SEED.pin, CV_SEED.pass]) : []; }
  function cvWipeSeed(){ if(CV_SEED){ CV_SEED.words = []; CV_SEED.pin = ''; CV_SEED.pass = ''; } CV_SEED = null; }
  function cvBuildGrid(d){
    var g = document.getElementById('useed'); if(!g) return;
    var h = '', n = d.words.length;
    for (var i = 0; i < n; i++)
      h += '<div class="slot" style="animation-delay:'+(i*24)+'ms"><span class="idx">'
         + ('0'+(i+1)).slice(-2) + '</span><input class="vfld" type="text" name="w[]" readonly spellcheck="false"></div>';
    h += '<div class="slot pin"><span class="idx">PIN</span><input class="vfld" type="text" name="pin" readonly spellcheck="false" placeholder="(none)"></div>';
    h += '<div class="slot pass"><span class="idx">PASS</span><input class="vfld" type="text" name="pass" readonly spellcheck="false" placeholder="(none)"></div>';
    g.innerHTML = h;
    var sc = document.getElementById('seedcount');
    if (sc) sc.textContent = n + ' words + PIN + passphrase';
  }
  function cvFlds(){return document.querySelectorAll('#useed .vfld');}
  function applyMask(on){var v=cvSeedVals();cvFlds().forEach((i,ix)=>{i.value = on ? CVMASK : (v[ix]||'');});const g=document.getElementById('useed');if(g)g.classList.toggle('masked',on);}
  function toggleMask(){masked=!masked;applyMask(masked);const b=document.getElementById('maskbtn');if(b)b.textContent=masked?'Show':'Hide';}
  function editMode(){masked=false;applyMask(false);cvFlds().forEach(i=>i.readOnly=false);const b=document.getElementById('maskbtn');if(b)b.style.display='none';const eb=document.getElementById('editbox');if(eb)eb.style.display='block';const btn=document.getElementById('editbtn');if(btn)btn.style.display='none';const fst=cvFlds()[0];if(fst)fst.focus();}
  function prepEdit(){var v=cvSeedVals();cvFlds().forEach((i,ix)=>{if(i.value===CVMASK)i.value=(v[ix]||'');});return true;}
  // client-side banner, since a successful unlock no longer reloads the page
  function cvBanner(kind,text){
    var c=document.getElementById('unlockmsg'); if(!c||!text) return;
    var ok = (kind==='ok');
    c.innerHTML = '<div class="banner '+(ok?'ok':'bad')+'"><svg viewBox="0 0 24 24" stroke-width="2">'
      + (ok?'<path d="M20 6 9 17l-5-5"/>':'<path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/>')
      + '</svg><span></span></div>';
    c.querySelector('span').textContent = text;      // textContent: server text is never parsed as HTML
    if (ok) setTimeout(function(){ var b=c.querySelector('.banner'); if(b){b.classList.add('fading'); setTimeout(function(){c.innerHTML='';},550);} }, 10000);
  }
  function cvNotice(text){
    var c=document.getElementById('unlockmsg'); if(!c||!text) return;
    var d=document.createElement('div'); d.className='warn'; d.style.marginBottom='18px'; d.textContent=text;
    c.appendChild(d);
  }
  // 2026-09-03: :not([type=hidden]) — the wipe used to clear the form's own hidden fields
  //   too, including the action, so a submit after "wipe fields" silently did nothing.
  //   Hidden fields here hold no secret (an action name, a vault id, the request token).
  function clearAll(){
    document.querySelectorAll('#createForm input:not([type=hidden])').forEach(i=>i.value='');
    // 2026-09-03: the strength meter only redraws on an 'input' event, and setting .value
    //   does not fire one - so it went on showing the bit count of the keyword that had
    //   just been wiped. Same dispatch cvGenKeyword() already uses below.
    var k=document.getElementById('ck'); if(k)k.dispatchEvent(new Event('input'));
    // 2026-09-03: and hide the "generated a keyword" note, which otherwise went on
    //   announcing a keyword that had just been wiped.
    var g=document.getElementById('gennote'); if(g)g.style.display='none';
    toast('fields wiped',true);
  }
  function toast(m,ok){const t=document.getElementById('toast');document.getElementById('toastmsg').textContent=m;t.style.borderColor=ok?'var(--accent-dim)':'var(--danger)';t.style.color=ok?'var(--accent)':'var(--danger)';t.classList.add('show');clearTimeout(window._tt);window._tt=setTimeout(()=>t.classList.remove('show'),1900);}
  // 2026-09-03: phrase length is selectable - BIP39 uses 12/15/18/21/24, and SLIP-39
  //   Shamir shares are 20 or 33. Slots beyond the chosen length are hidden AND cleared,
  //   so nothing stray is ever submitted.
  const CV_LENS = <?php echo json_encode(SEED_LENGTHS, JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT);?>;
  function cvSetCount(n){
    n = parseInt(n,10) || <?php echo (int)SEED_LENGTH_DEFAULT;?>;
    document.querySelectorAll('#cseed .slot[data-i]').forEach(function(d){
      var i = parseInt(d.getAttribute('data-i'),10), on = (i <= n);
      d.style.display = on ? '' : 'none';
      var inp = d.querySelector('input');
      if (inp && !on) inp.value = '';
    });
  }
  function cvWordCount(){ var s=document.getElementById('wcount'); return s ? parseInt(s.value,10) : <?php echo (int)SEED_LENGTH_DEFAULT;?>; }
  // paste the whole phrase into slot 01 -> detect its length and distribute
  const cseed=document.getElementById('cseed');
  if(cseed){const first=cseed.querySelector('input[name="w[]"]');
    first.addEventListener('paste',e=>{
      const t=(e.clipboardData||window.clipboardData).getData('text').trim().split(/\s+/);
      if(t.length>=12){
        e.preventDefault();
        if(CV_LENS.indexOf(t.length)>=0){ const sel=document.getElementById('wcount'); if(sel){ sel.value=String(t.length); } cvSetCount(t.length); }
        else { toast(t.length+' words is not a valid phrase length',false); }
        const ins=[...cseed.querySelectorAll('input[name="w[]"]')];
        t.slice(0,<?php echo (int)SEED_LENGTH_MAX;?>).forEach((w,i)=>{if(ins[i])ins[i].value=w;});
      }});}
  // client-side gate so a server rejection never wipes the 24 words
  function validateCreate(){const kw=document.getElementById('ck').value,kw2=document.getElementById('ck2').value;
    if(!kw||kw!==kw2){toast('keywords must match',false);return false;}
    // check the floor BEFORE submitting, so a rejection never costs you the 24 words
    var kb=cvEntropy(kw); if(kb<CV_MIN){toast('keyword too weak: ~'+kb+' bits, needs ~'+CV_MIN,false);document.getElementById('ck').focus();return false;}
    const n=cvWordCount();
    if(CV_LENS.indexOf(n)<0){toast('pick a valid phrase length',false);return false;}
    const ws=[...document.querySelectorAll('#cseed input[name="w[]"]')].slice(0,n);
    if(ws.some(i=>!i.value.trim())){toast('fill all '+n+' words',false);return false;}return true;}
  /* 2026-09-08 (Pass 7): a keyslot holder changing their own keyword. Checks the floor in the
     browser first for the same reason the create form does - a server rejection here would send
     them back to a re-locked vault, having to unlock and retype everything. */
  function validateRekey(){
    var cur=document.getElementById('rkcur'),nw=document.getElementById('rknew');
    if(!cur||!nw) return true;
    if(!cur.value){toast('enter your current keyword',false);cur.focus();return false;}
    if(!nw.value){toast('enter your new keyword',false);nw.focus();return false;}
    if(nw.value===cur.value){toast('that is the keyword you already have',false);nw.focus();return false;}
    var nb=cvEntropy(nw.value);
    if(nb<CV_MIN){toast('new keyword too weak: ~'+nb+' bits, needs ~'+CV_MIN,false);nw.focus();return false;}
    return true;}
  // strength meter
  const CV_MIN = <?php echo (int)MIN_KEYSLOT_BITS;?>;   // 2026-09-03: same floor as the server
  // 2026-09-03: distinct words only, and the character fallback caps length at twice the
  //   number of distinct characters, so repetition cannot inflate the meter. Mirrors
  //   cv_entropy() in PHP exactly - cross-checked over 3,414 inputs including multibyte
  //   and emoji, zero disagreements (2026-09-08).
  // 2026-09-08 (internal audit F1): see cv_entropy() in PHP. Integer centibits, shared
  //   table, no Math.log2 - this copy must return the SAME number as the server.
<?php echo cv_kw_meter_js();?>
  const ck=document.getElementById('ck');
  if(ck)ck.addEventListener('input',e=>{const v=e.target.value,s=document.getElementById('strength');var b=cvEntropy(v),label,col;if(!v.length){label='enter a keyword';col='var(--faint)';}else if(b<36){label='weak';col='var(--danger)';}else if(b<56){label='fair';col='var(--amber)';}else if(b<75){label='strong';col='var(--accent)';}else{label='very strong';col='var(--accent)';}s.innerHTML='strength — <span style="color:'+col+'">'+label+'</span>'+(v.length?' · ~'+b+' bits · '+v.length+' chars · '+(b>=CV_MIN?'<span style="color:var(--accent)">accepted</span>':'<span style="color:var(--danger)">below the ~'+CV_MIN+'-bit minimum</span>'):'');});
  // 2026-09-03: success banners auto-dismiss after 10s, or on click. Errors
  //   (.banner.bad) deliberately stay put - you may still need to act on them.
  //   #relocknote is EXCLUDED: it is state, not a confirmation, and is revealed by
  //   cvRelock() at 60s - fading it here would leave it invisible when it matters.
  //   #editmsg is excluded too; the AJAX save handler owns it.
  (function(){
    var skip={relocknote:1,editmsg:1};
    var list=[].filter.call(document.querySelectorAll('.banner.ok'),function(b){return !skip[b.id];});
    if(!list.length) return;
    function hide(b){ b.classList.add('fading'); setTimeout(function(){ b.style.display='none'; },550); }
    list.forEach(function(b){
      b.classList.add('dismissable');
      b.title='Click to dismiss';
      b.addEventListener('click',function(){ hide(b); });
      setTimeout(function(){ hide(b); },10000);
    });
  })();

  // wipe inputs when leaving/hiding the page (defeats bfcache retention)
  // 2026-09-07 (security review): wipe the revealed phrase on leave AND on tab-switch. The old
  //   handler skipped readonly inputs - which is exactly what the reveal grid uses while "Show" is
  //   active - and never cleared the CV_SEED variable, and there was no visibilitychange handler at
  //   all despite the UI promising that switching tabs re-locks.
  function cvIsRevealed(){var rb=document.getElementById('revealbox');return rb&&rb.style.display!=='none';}
  function cvWipeAllInputs(){document.querySelectorAll('input:not([type=hidden])').forEach(function(i){i.value='';});}
  window.addEventListener('pagehide',function(){ if(typeof cvWipeSeed==='function')cvWipeSeed(); cvWipeAllInputs(); });
  document.addEventListener('visibilitychange',function(){ if(document.visibilityState==='hidden' && cvIsRevealed() && typeof cvRelock==='function') cvRelock(); });
  // 2026-09-01: auto-hide — a decrypted vault re-locks (wipes) after 60s unless you tap the clock
  const CV_DUR=60; let cvLeft=CV_DUR, cvT=null;
  function cvClockShow(){const c=document.getElementById('cvclock');if(!c)return;const t=c.querySelector('.tt');if(t)t.textContent=Math.floor(cvLeft/60)+':'+String(cvLeft%60).padStart(2,'0');c.classList.toggle('warn',cvLeft<=15&&cvLeft>5);c.classList.toggle('crit',cvLeft<=5);}
  function cvKeep(){cvLeft=CV_DUR;cvClockShow();}
  function cvHelp(){const h=document.getElementById('cvhelp');if(h)h.style.display=(h.style.display==='none'||!h.style.display)?'flex':'none';}
  function cvKwHelp(){const h=document.getElementById('kwhelp');if(h)h.style.display=(h.style.display==='none'||!h.style.display)?'flex':'none';}
  function cvSeedHelp(){const h=document.getElementById('seedhelp');if(h)h.style.display=(h.style.display==='none'||!h.style.display)?'flex':'none';}
  function cvSecHelp(){const h=document.getElementById('sechelp');if(h)h.style.display=(h.style.display==='none'||!h.style.display)?'flex':'none';}
  function cvDice(n){var W=window.CV_WORDS;if(W&&W.length){/* 2026-09-08 (Pass 6): draw WITHOUT replacement. This used to push W[r[i]%W.length] straight
     in, so a repeated word was possible - and the estimator counts DISTINCT words, so two
     repeats left 5 distinct and scored 62, under the app's own 65-bit floor. About 1 in 20,000
     Generate clicks handed the user a keyword the form then refused. Measured, not guessed. */
    var o=[],guard=0;
    while(o.length<n&&guard<n*40){var r=new Uint32Array(1);crypto.getRandomValues(r);
      var w=W[r[0]%W.length];if(o.indexOf(w)<0)o.push(w);guard++;}
    return o.join('-');}var c='abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789',r2=new Uint32Array(20);crypto.getRandomValues(r2);return [].map.call(r2,function(x){return c[x%c.length];}).join('');}
  function cvGenKeyword(){var kw=cvDice(7);var sy='!@#$%^&*?_+=',rr=new Uint32Array(2);crypto.getRandomValues(rr);kw=kw+'-'+(10+rr[0]%90)+sy[rr[1]%sy.length];var a=document.getElementById('ck'),b=document.getElementById('ck2');if(a){a.type='text';a.value=kw;}if(b){b.type='text';b.value=kw;}var g=document.getElementById('gennote');if(g)g.style.display='block';if(a)a.dispatchEvent(new Event('input'));}
  function cvStart(){cvLeft=CV_DUR;cvClockShow();if(cvT)clearInterval(cvT);cvT=setInterval(()=>{cvLeft--;cvClockShow();if(cvLeft<=0)cvRelock();},1000);}
  // 2026-09-03: re-lock now WIPES the in-memory phrase and empties the grid, rather than
  //   removing a form whose attributes held the words. There is no copy left behind.
  function cvRelock(){
    if(cvT){clearInterval(cvT);cvT=null;}
    cvWipeSeed();
    var g=document.getElementById('useed'); if(g)g.innerHTML='';
    var rb=document.getElementById('revealbox'); if(rb)rb.style.display='none';
    var rh=document.getElementById('revealhint'); if(rh)rh.style.display='none';
    var n=document.getElementById('relocknote'); if(n)n.style.display='flex';
    /* 2026-09-08 (owner, during the second review): clear the unlock notices too. The
       keyword-strength nudge is appended to #unlockmsg and SURVIVED the auto-lock, so a locked
       screen kept announcing "your keyword measures about N bits" - telling anyone who walks up
       that this vault's keyword is weak, in exactly the state the 60-second lock exists to
       protect. Same class as the strength meter that used to linger after "Clear all". */
    var um=document.getElementById('unlockmsg'); if(um)um.innerHTML='';
    masked=true;
  }
  // bind the keep-alive, but do NOT start the timer on load: the box exists (hidden)
  // before anything is revealed, so the clock must start only after a successful fetch.
  (function(){const f=document.getElementById('editForm');if(f)f.addEventListener('input',cvKeep);})();

  // ---- the AJAX unlock itself ----
  /* 2026-12-07 (PQ 3a): the keyword is turned into a key HERE, in the browser, and never sent.
     1) unlock_params gives this keyslot's salt + iteration count;
     2) CVCrypto derives the KEK and authkey (one PBKDF2 run) - only the authkey is posted;
     3) unlock_open returns the wrapped keyslot + ciphertext only if the authkey checks out;
     4) the data key is unwrapped and the phrase decrypted here, then both keys are zeroed.
     A keyslot that is not enrolled yet (or a format-1 vault) takes the old route ONE last time -
     that request carries the keyword and the server enrolls the slot. Recorded traffic from the
     new route holds nothing a database copy would not already hold. */
  (function(){
    var uf=document.getElementById('unlockForm'); if(!uf) return; uf.querySelector('button[type="submit"]').disabled=false;   // 2026-12-07 (PQ 3f): rendered disabled; JS-only
    var C=window.CVCrypto;
    function post(fields){
      var b=new URLSearchParams();
      b.set('cvt',uf.querySelector('input[name="cvt"]').value);
      b.set('vault_id',uf.querySelector('input[name="vault_id"]').value);
      b.set('ajax','1');
      for(var k in fields) b.set(k,fields[k]);
      return fetch('',{method:'POST',body:b,cache:'no-store'}).then(function(r){ return r.json(); });
    }
    function rec(r){ return {nonce:C.fromB64(r.nonce),tag:C.fromB64(r.tag),ct:C.fromB64(r.ct)}; }
    // same words as the server-side notice in the unlock handler
    function weakNotice(bits,shared){
      if(bits>=CV_MIN) return null;
      return 'Your keyword measures about '+bits+' bits. New keywords now need ~'+CV_MIN+'. '
        +(shared
          ? 'Because other people can open this vault, changing your keyword here does not retire the old one. To replace it properly, remove the other people from this vault, set a strong new keyword, then invite them back.'
          : 'Use Edit and set a strong new keyword - on this vault that fully replaces the old one, which will stop opening it.');
    }
    uf.addEventListener('submit',function(e){
      e.preventDefault();
      var btn=uf.querySelector('button[type="submit"]');
      var kwEl=document.getElementById('uk');
      if(!kwEl || !kwEl.value){ cvBanner('bad','Enter a keyword.'); if(kwEl)kwEl.focus(); return; }
      if(!C || !window.crypto || !crypto.subtle){ cvBanner('bad','This browser cannot decrypt locally. Use a current browser over HTTPS.'); return; }
      if(window.cvBusy)cvBusy(btn,'Decrypting\u2026');
      var kw=kwEl.value, bits=cvEntropy(kw);
      kwEl.value='';                                       // the keyword leaves the page at once
      function settle(){ if(window.cvIdle)cvIdle(btn); var c=document.getElementById('unlockmsg'); if(c)c.innerHTML=''; }
      function fail(m){ kw=''; settle(); cvBanner('bad',m||'Could not open that vault.'); kwEl.focus(); }
      post({action:'unlock_params'}).then(async function(p){
        if(!p || !p.ok){ fail(p&&p.err); return; }
        // 2026-12-07: a keyslot from before in-browser encryption (or a format-1 vault) needs the server's
        //   one-time upgrade: the keyword is sent ONCE to unlock_upgrade, which enrolls it and returns only
        //   ok/error; then the vault is opened the normal keyword-free way below. If the server has the
        //   route switched off, nothing is sent and the vault explains itself.
        var upgradeMsg='';
        if(!p.enrolled){
          if(!p.upgrade_route){
            fail(p.old_format
              ? 'This vault uses an old format. Ask the administrator to enable the one-time upgrade, then open it again. Nothing was sent.'
              : 'This vault needs a one-time upgrade. Ask the administrator to enable it, then open it again. Nothing was sent.');
            return;
          }
          var u=await post({action:'unlock_upgrade',keyword:kw});
          if(!u || !u.ok){ fail(u&&u.err); return; }
          upgradeMsg=u.msg||'';
          p=await post({action:'unlock_params'});
          if(!p || !p.ok || !p.enrolled){ fail((p&&p.err)||'Could not finish the one-time upgrade. Try again.'); return; }
        }
        var keys=await C.slotKeys(kw,C.fromB64(p.salt),p.iter); kw='';
        if(!keys){ fail(); return; }
        var o=await post({action:'unlock_open',authkey:C.toB64(keys.authkey)});
        if(!o || !o.ok){ keys.kek.fill(0); fail(o&&o.err); return; }
        var dek=await C.unwrapWithKek(rec(o.slot),keys.kek); keys.kek.fill(0);
        var pt=dek ? await C.decryptDek(rec(o.body),dek) : null; if(dek) dek.fill(0);
        var d=null; try{ d=pt ? JSON.parse(pt) : null; }catch(x){} pt=null;
        if(!d || !Array.isArray(d.w)){ fail('The vault could not be decrypted in this browser. Nothing was changed.'); return; }
        settle();
        showSeed({words:d.w.map(String),pin:String(d.pin||''),pass:String(d.pass||''),notice:weakNotice(bits,o.shared),msg:upgradeMsg});
      }).catch(function(){ kw=''; settle(); cvBanner('bad','Network error - nothing was revealed. Try again.'); });
    });
    function showSeed(j){
          CV_SEED={words:j.words||[],pin:j.pin||'',pass:j.pass||''};
          cvBuildGrid(CV_SEED);
          masked=true; applyMask(true);
          var mb=document.getElementById('maskbtn'); if(mb){mb.style.display='';mb.textContent='Show';}
          var eb=document.getElementById('editbox');  if(eb)eb.style.display='none';
          var ebt=document.getElementById('editbtn'); if(ebt)ebt.style.display='';
          var rb=document.getElementById('revealbox'); if(rb)rb.style.display='';
          var rh=document.getElementById('revealhint'); if(rh)rh.style.display='';
          var rn=document.getElementById('relocknote'); if(rn)rn.style.display='none';
          cvStart();
          if(j.msg)    cvBanner('ok',j.msg);
          if(j.notice) cvNotice(j.notice);
    }
  })();

  // 2026-09-01: save edits via AJAX so validation errors show INLINE (no reload, no lost edits)
  (function(){
    const ef=document.getElementById('editForm'); if(!ef) return; ef.querySelector('button[type="submit"]').disabled=false;   // 2026-12-07 (PQ 3f): rendered disabled; JS-only
    function em(msg,ok){ const e=document.getElementById('editmsg'); if(!e)return; e.textContent=msg; e.className='banner '+(ok?'ok':'bad'); e.style.display='flex'; }
    function editDone(){ var w=[],f=cvFlds();
      for(var i=0;i<f.length;i++){ if(i<f.length-2) w.push(f[i].value); f[i].readOnly=true; }
      if(CV_SEED){ CV_SEED.words=w; CV_SEED.pin=f[f.length-2].value; CV_SEED.pass=f[f.length-1].value; } if(typeof applyMask==='function')applyMask(true); masked=true; const eb=document.getElementById('editbox'); if(eb)eb.style.display='none'; const mb=document.getElementById('maskbtn'); if(mb){mb.style.display='';mb.textContent='Show';} const ebt=document.getElementById('editbtn'); if(ebt)ebt.style.display=''; const k=document.getElementById('ek'); if(k)k.value=''; const nk=document.getElementById('enk'); if(nk)nk.value=''; const eg=document.getElementById('editmsg'); if(eg)eg.style.display='none'; }
    ef.addEventListener('submit',function(e){
      e.preventDefault();
      if(typeof prepEdit==='function') prepEdit();
      const k=document.getElementById('ek'); const kw=k?k.value:'';
      if(!kw){ em('Enter your keyword to save.',false); if(k)k.focus(); return; }
      const ws=[...ef.querySelectorAll('input[name="w[]"]')];
      if(ws.some(i=>!i.value.trim())){ em('Every word slot must be filled.',false); return; }
      const nk=document.getElementById('enk'); const nkv=nk?nk.value:'';
      if(nkv){ var nb=cvEntropy(nkv); if(nb<CV_MIN){ em('That new keyword is too weak (~'+nb+' bits; needs ~'+CV_MIN+'). Nothing was changed.',false); nk.focus(); return; } }
      /* 2026-12-07 (PQ 3b): encrypt HERE and send only ciphertext + keyword proofs. The checks the
         server used to make on the plaintext (seed_normalise, lengths, PIN/passphrase caps) are made
         here instead - same rules, same messages; the server still enforces the exact padded size.
         Modes: no new keyword -> 'body'; new keyword + sole holder -> 'rotate' (new data key, old
         keyword fully retired); new keyword + shared -> 'rewrap' (others keep access). The server
         locks the keyslot count and refuses a mode that does not match it. Not enrolled yet -> the
         old update request one last time. */
      const C=window.CVCrypto, SEED_LENS=<?php echo json_encode(SEED_LENGTHS);?>, ITER=<?php echo (int)VAULT_ITER;?>;
      const words=ws.map(i=>i.value.trim()); while(words.length && words[words.length-1]==='') words.pop();
      const pin=((ef.querySelector('[name="pin"]')||{}).value||'').trim(), pass=((ef.querySelector('[name="pass"]')||{}).value||'').trim();
      const blen=s=>new TextEncoder().encode(s).length;
      if(!SEED_LENS.includes(words.length)){ em('A recovery phrase must be '+SEED_LENS.join(', ')+' words - this one has '+words.length+'.',false); return; }
      if(blen(pin)>128){ em('PIN is too long (max 128 characters). Nothing was changed.',false); return; }
      if(blen(pass)>512){ em('Passphrase is too long (max 512 characters). Nothing was changed.',false); return; }
      if(!C || !window.crypto || !crypto.subtle){ em('This browser cannot encrypt locally. Use a current browser over HTTPS.',false); return; }
      const cvt=ef.querySelector('input[name="cvt"]').value, vref=ef.querySelector('input[name="vault_id"]').value;
      const vname=((ef.querySelector('[name="vname"]')||{}).value||'');
      if(k)k.value=''; if(nk)nk.value='';                 // keywords leave the form at once
      function post(fields){
        const b=new URLSearchParams({cvt:cvt,vault_id:vref,ajax:'1'});
        for(const [key,val] of Object.entries(fields)) Array.isArray(val) ? val.forEach(x=>b.append(key,x)) : b.set(key,val);
        return fetch('',{method:'POST',body:b,cache:'no-store'}).then(r=>r.json());
      }
      const rec=r=>({nonce:C.fromB64(r.nonce),tag:C.fromB64(r.tag),ct:C.fromB64(r.ct)});
      const eq=(a,b)=>a&&b&&a.length===b.length&&a.every((x,i)=>x===b[i]);
      const sbtn=ef.querySelector('button[type="submit"]');
      if(window.cvBusy)cvBusy(sbtn,'Saving\u2026');
      em('Saving…',true);
      function finish(j){ if(window.cvIdle)cvIdle(sbtn); if(j&&j.ok){ if(typeof toast==='function')toast(j.msg||'Saved.',true); if(typeof cvKeep==='function')cvKeep(); editDone(); } else em((j&&j.err)||'Could not save.',false); }
      (async function(){
        const p=await post({action:'unlock_params'});
        if(!p || !p.ok){ finish(p); return; }
        if(!p.enrolled){ finish({ok:false,err:'This vault cannot be changed in the browser. Nothing was sent.'}); return; }   // 2026-12-07 (PQ 3f): no keyword fallback
        const keys=await C.slotKeys(kw,C.fromB64(p.salt),p.iter);
        if(!keys){ finish({ok:false,err:'This page has gone stale. Reload it and try again - nothing was changed.'}); return; }   // 2026-12-07 (pre-push review)
        const o=await post({action:'unlock_open',authkey:C.toB64(keys.authkey)});
        if(!o || !o.ok){ keys.kek.fill(0); finish({ok:false,err:(o&&o.err)||'Wrong keyword — cannot update this vault.'}); return; }
        const dek=await C.unwrapWithKek(rec(o.slot),keys.kek); keys.kek.fill(0);
        if(!dek){ finish({ok:false,err:'Could not read this vault. Nothing was changed.'}); return; }
        const mode=nkv ? (o.shared ? 'rewrap' : 'rotate') : 'body';
        const dekOut=(mode==='rotate') ? C.newDek() : dek;
        const payload=JSON.stringify({w:words,pin:pin,pass:pass});
        const b=await C.encryptDek(payload,dekOut);
        if(!b || await C.decryptDek(b,dekOut)!==payload){ dek.fill(0); dekOut.fill(0); finish({ok:false,err:'Update self-check failed; nothing changed.'}); return; }
        const f={action:'save_v2',authkey:C.toB64(keys.authkey),mode:mode,nonce:C.toB64(b.nonce),tag:C.toB64(b.tag),ct:C.toB64(b.ct),vname:vname};
        if(mode!=='body'){
          const w=await C.wrap(dekOut,nkv,ITER);
          const chk=w ? await C.slotKeys(nkv,w.salt,w.iter) : null;     // self-check the new keyslot
          const back=chk ? await C.unwrapWithKek(w,chk.kek) : null; if(chk) chk.kek.fill(0);
          if(!w || !eq(back,dekOut) || !eq(chk.authkey,w.authkey)){ dek.fill(0); dekOut.fill(0); finish({ok:false,err:'Update self-check failed; nothing changed.'}); return; }
          Object.assign(f,{slot_iter:String(w.iter),slot_salt:C.toB64(w.salt),slot_nonce:C.toB64(w.nonce),slot_tag:C.toB64(w.tag),slot_ct:C.toB64(w.ct),new_authkey:C.toB64(w.authkey)});
          const s=await post({action:'kw_salts'});           // "does the new keyword also open another vault?"
          f['collide_v[]']=[]; f['collide_a[]']=[];   // 2026-12-07 (pre-push review): [] names, or PHP keeps only the LAST entry
          for(const x of ((s&&s.slots)||[])){ const kx=await C.slotKeys(nkv,C.fromB64(x.salt),x.iter); if(kx){ kx.kek.fill(0); f['collide_v[]'].push(x.ref); f['collide_a[]'].push(C.toB64(kx.authkey)); } }
        }
        dek.fill(0); dekOut.fill(0);
        finish(await post(f));
      })().catch(()=>{ if(window.cvIdle)cvIdle(sbtn); em('Network error — try again.',false); });
    });
  })();

  /* 2026-12-07 (PQ 3c): create the vault HERE. The browser builds a finished format-2 vault - new data
     key, padded ciphertext, owner keyslot, its authkey - so the keyword and the phrase never leave
     this page, and the vault opens keyword-free on its first unlock. Same checks as before:
     validateCreate() (match, strength, length, gaps) plus the PIN / passphrase / name limits the
     server used to apply to the plaintext. On any failure the typed words stay in the form. */
  (function(){
    const cf=document.getElementById('createForm'); if(!cf) return; cf.querySelector('button[type="submit"]').disabled=false;   // 2026-12-07 (PQ 3f): rendered disabled; JS-only
    const C=window.CVCrypto, ITER=<?php echo (int)VAULT_ITER;?>, NAME_RE=/^[\p{L}\p{N} ._\-]{1,40}$/u;
    const eq=(a,b)=>a&&b&&a.length===b.length&&a.every((x,i)=>x===b[i]);
    const blen=s=>new TextEncoder().encode(s).length;
    cf.addEventListener('submit',function(e){
      e.preventDefault();
      if(cf.dataset.cvbusy) return;                       // Enter-key repeat while working
      if(typeof validateCreate==='function' && !validateCreate()) return;
      const n=cvWordCount();
      const words=[...cf.querySelectorAll('#cseed input[name="w[]"]')].slice(0,n).map(i=>i.value.trim());
      const pin=((cf.querySelector('[name="pin"]')||{}).value||'').trim(), pass=((cf.querySelector('[name="pass"]')||{}).value||'').trim();
      const vname=((document.getElementById('vn')||{}).value||'').trim();
      if(blen(pin)>128){ toast('PIN is too long (max 128 characters).',false); return; }
      if(blen(pass)>512){ toast('Passphrase is too long (max 512 characters).',false); return; }
      if(vname!=='' && !NAME_RE.test(vname)){ toast('Vault name: up to 40 letters, numbers, spaces, dots, dashes.',false); return; }
      if(!C || !window.crypto || !crypto.subtle){ toast('This browser cannot encrypt locally. Use a current browser over HTTPS.',false); return; }
      const kw=document.getElementById('ck').value, cvt=cf.querySelector('input[name="cvt"]').value;
      const btn=cf.querySelector('button[type="submit"]');
      cf.dataset.cvbusy='1'; if(window.cvBusy)cvBusy(btn,'Encrypting…');
      function post(fields){
        const b=new URLSearchParams({cvt:cvt,ajax:'1'});
        for(const [key,val] of Object.entries(fields)) Array.isArray(val) ? val.forEach(x=>b.append(key,x)) : b.set(key,val);
        return fetch('',{method:'POST',body:b,cache:'no-store'}).then(r=>r.json());
      }
      function fail(m){ delete cf.dataset.cvbusy; if(window.cvIdle)cvIdle(btn); toast(m||'Could not store vault.',false); }
      (async function(){
        const dek=C.newDek(), payload=JSON.stringify({w:words,pin:pin,pass:pass});
        const b=await C.encryptDek(payload,dek);
        if(!b || await C.decryptDek(b,dek)!==payload){ dek.fill(0); fail('Encryption self-check failed. Nothing was stored.'); return; }
        const w=await C.wrap(dek,kw,ITER);
        const chk=w ? await C.slotKeys(kw,w.salt,w.iter) : null;          // self-check the keyslot
        const back=chk ? await C.unwrapWithKek(w,chk.kek) : null; if(chk) chk.kek.fill(0);
        if(!w || !eq(back,dek) || !eq(chk.authkey,w.authkey)){ dek.fill(0); fail('Encryption self-check failed. Nothing was stored.'); return; }
        dek.fill(0);
        const f={action:'create_v2',vname:vname,nonce:C.toB64(b.nonce),tag:C.toB64(b.tag),ct:C.toB64(b.ct),
                 slot_iter:String(w.iter),slot_salt:C.toB64(w.salt),slot_nonce:C.toB64(w.nonce),slot_tag:C.toB64(w.tag),slot_ct:C.toB64(w.ct),
                 new_authkey:C.toB64(w.authkey),'collide_v[]':[],'collide_a[]':[]};   // 2026-12-07 (pre-push review): [] names, or PHP keeps only the LAST entry
        const s=await post({action:'kw_salts',vault_id:'0'});     // "does this keyword also open another vault?"
        for(const x of ((s&&s.slots)||[])){ const kx=await C.slotKeys(kw,C.fromB64(x.salt),x.iter); if(kx){ kx.kek.fill(0); f['collide_v[]'].push(x.ref); f['collide_a[]'].push(C.toB64(kx.authkey)); } }
        const j=await post(f);
        if(!j || !j.ok){ fail(j&&j.err); return; }
        if(typeof cvWipeAllInputs==='function') cvWipeAllInputs();
        location.replace(location.pathname);                     // the one-shot message shows the result
      })().catch(function(){ fail('Network error - nothing was stored. Try again.'); });
    });
  })();

  /* 2026-12-07 (PQ 3e): a guest changes THEIR OWN keyword here. The current keyword is proved with an
     authkey, the data key unwrapped, then re-wrapped under the new keyword - only this one keyslot
     changes. Neither keyword is sent. Not enrolled yet -> the form posts the old way, once. */
  (function(){
    const f=document.getElementById('rkForm'); if(!f) return; f.querySelector('button[type="submit"]').disabled=false;   // 2026-12-07 (PQ 3f): rendered disabled; JS-only
    const C=window.CVCrypto, ITER=<?php echo (int)VAULT_ITER;?>, E=n=>f.elements[n];
    const eq=(a,b)=>a&&b&&a.length===b.length&&a.every((x,i)=>x===b[i]);
    f.addEventListener('submit',function(e){
      e.preventDefault(); if(f.dataset.cvbusy) return;    // 2026-12-07 (PQ 3f): no old-way post any more
      if(typeof validateRekey==='function' && !validateRekey()) return;
      if(!C || !window.crypto || !crypto.subtle){ toast('This browser cannot encrypt locally. Use a current browser over HTTPS.',false); return; }
      const cur=E('keyword').value, nw=E('new_keyword').value;
      const btn=f.querySelector('button[type="submit"]');
      f.dataset.cvbusy='1'; if(window.cvBusy)cvBusy(btn,'Changing…');
      function post(o){ const b=new URLSearchParams({cvt:E('cvt').value,vault_id:E('vault_id').value,ajax:'1'}); for(const k in o) b.set(k,o[k]);
        return fetch('',{method:'POST',body:b,cache:'no-store'}).then(r=>r.json()); }
      function fail(m){ delete f.dataset.cvbusy; if(window.cvIdle)cvIdle(btn); toast(m||'Could not change your keyword.',false); }
      (async function(){
        const p=await post({action:'unlock_params'}); if(!p || !p.ok){ fail(p&&p.err); return; }
        if(!p.enrolled){ fail('This vault cannot be changed in the browser. Nothing was sent.'); return; }   // 2026-12-07 (PQ 3f): no keyword fallback
        const keys=await C.slotKeys(cur,C.fromB64(p.salt),p.iter);
        if(!keys){ fail('This page has gone stale. Reload it and try again - nothing was changed.'); return; }   // 2026-12-07 (pre-push review)
        const o=await post({action:'unlock_open',authkey:C.toB64(keys.authkey)});
        if(!o || !o.ok){ keys.kek.fill(0); fail((o&&o.err)||'Wrong keyword - nothing was changed.'); return; }
        const dek=await C.unwrapWithKek({nonce:C.fromB64(o.slot.nonce),tag:C.fromB64(o.slot.tag),ct:C.fromB64(o.slot.ct)},keys.kek); keys.kek.fill(0);
        if(!dek){ fail(); return; }
        const w=await C.wrap(dek,nw,ITER), chk=w ? await C.slotKeys(nw,w.salt,w.iter) : null, back=chk ? await C.unwrapWithKek(w,chk.kek) : null;
        if(chk) chk.kek.fill(0);
        if(!w || !eq(back,dek) || !eq(chk.authkey,w.authkey)){ dek.fill(0); fail('Self-check failed; nothing was changed.'); return; }
        dek.fill(0);
        const j=await post({action:'rekey_v2',authkey:C.toB64(keys.authkey),slot_iter:String(w.iter),slot_salt:C.toB64(w.salt),slot_nonce:C.toB64(w.nonce),
                            slot_tag:C.toB64(w.tag),slot_ct:C.toB64(w.ct),new_authkey:C.toB64(w.authkey)});
        if(!j || !j.ok){ fail(j&&j.err); return; }
        E('keyword').value=''; E('new_keyword').value=''; location.replace(location.pathname);   // the one-shot message shows the result
      })().catch(()=>fail('Network error - nothing was changed. Try again.'));
    });
  })();

  // 2026-09-01: idle auto-logout with an in-page prompt (no alert/confirm)
  (function(){
    const modal=document.getElementById('idleModal'); if(!modal) return;
    const WARN_AFTER=13*60*1000, GRACE=60, PING_EVERY=60*1000;
    // 2026-09-03: these three POST without a form, so they carry the token explicitly.
    const CV_T=<?php echo json_encode(cv_csrf(), JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT);?>;
    let last=Date.now(), lastPing=Date.now(), warnOpen=false, grace=GRACE;
    const fmt=s=>Math.floor(Math.max(s,0)/60)+':'+String(Math.max(s,0)%60).padStart(2,'0');
    const leftEl=()=>document.getElementById('idleLeft');
    function bgPing(){ try{fetch('',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'action=ping&cvt='+encodeURIComponent(CV_T),keepalive:true});}catch(e){} lastPing=Date.now(); }
    function bump(){ if(warnOpen) return; last=Date.now(); if(Date.now()-lastPing>=PING_EVERY) bgPing(); }
    ['mousemove','keydown','click','scroll','touchstart'].forEach(ev=>document.addEventListener(ev,bump,{passive:true}));
    function openWarn(){ warnOpen=true; grace=GRACE; const e=leftEl(); if(e)e.textContent=fmt(grace); modal.classList.add('show'); }
    function closeWarn(){ warnOpen=false; last=Date.now(); modal.classList.remove('show'); }
    function doLogout(){ const f=document.createElement('form'); f.method='POST'; f.action=''; f.innerHTML='<input type="hidden" name="action" value="logout"><input type="hidden" name="cvt" value="'+CV_T+'">'; document.body.appendChild(f); f.submit(); }
    window.idleStay=function(){ fetch('',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'action=ping&cvt='+encodeURIComponent(CV_T)}).then(r=>{ if(r.status===204){ lastPing=Date.now(); closeWarn(); } else doLogout(); }).catch(()=>doLogout()); };
    window.idleLogoutNow=function(){ doLogout(); };
    setInterval(()=>{ if(warnOpen){ grace--; const e=leftEl(); if(e)e.textContent=fmt(grace); if(grace<=0){ warnOpen=false; doLogout(); } } else if(Date.now()-last>=WARN_AFTER){ openWarn(); } },1000);
  })();
</script>
</body>
</html>
