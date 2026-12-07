// cvcrypto.js - Coldvault in-browser crypto (WebCrypto mirror of crypto.php, format 2 only).
// 2026-12-07: created (quantum-safety Plan B, Phase 1). Byte-compatible with crypto.php:
//   PBKDF2-HMAC-SHA256 -> 32-byte KEK; AES-256-GCM, 12-byte nonce, 16-byte tag stored SEPARATELY
//   (WebCrypto appends it, so it is split/joined here); AAD 'coldvault-kek-v1' for keyslots and
//   'coldvault-v2' for payloads; payload NUL-padded to exactly VAULT_PT_MAX bytes.
//   Adds one thing crypto.php does not have: authkey = HMAC-SHA256(KEK, 'coldvault-auth-v1'),
//   which proves the keyword to the server without sending it (the server stores only
//   HMAC(authkey, APP_KEY)). The KEK itself never leaves this file's callers.
// ⚠️ The keyword is encoded as UTF-8 with NO Unicode normalisation, exactly as PHP received the
//   bytes from the form. Normalising here would silently stop every existing keyslot opening.
// Format 1 (keyword-is-the-key, AAD 'coldvault-v1') is deliberately absent: the only format-1
//   vault left cannot be opened, and new vaults are written as format 2.
(function (root) {
    'use strict';
    var subtle = root.crypto && root.crypto.subtle;
    var enc = new TextEncoder();
    var dec = new TextDecoder('utf-8', { fatal: true });

    var PT_MAX   = 1900;      // crypto.php VAULT_PT_MAX
    var ITER_MAX = 2000000;   // crypto.php VAULT_ITER_MAX
    var AAD_KEK  = enc.encode('coldvault-kek-v1');
    var AAD_V2   = enc.encode('coldvault-v2');
    var AUTH_LBL = enc.encode('coldvault-auth-v1');

    function isBytes(b, n) { return b instanceof Uint8Array && (n === undefined || b.length === n); }
    function rand(n) { var b = new Uint8Array(n); root.crypto.getRandomValues(b); return b; }
    function join(a, b) { var o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; }

    async function gcmEncrypt(keyBytes, pt, aad) {
        var k = await subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
        var nonce = rand(12);
        var out = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, k, pt));
        return { nonce: nonce, tag: out.slice(out.length - 16), ct: out.slice(0, out.length - 16) };
    }
    // Returns plaintext bytes, or null on a wrong key / tampering / malformed record.
    async function gcmDecrypt(keyBytes, rec, aad) {
        if (!rec || !isBytes(rec.nonce, 12) || !isBytes(rec.tag, 16) || !isBytes(rec.ct)) return null;
        try {
            var k = await subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
            return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: rec.nonce, additionalData: aad, tagLength: 128 }, k, join(rec.ct, rec.tag)));
        } catch (e) { return null; }
    }

    // crypto.php v_derive(): same bounds, so a hostile iteration count fails closed here too.
    async function deriveKek(keyword, salt, iter) {
        iter = Number(iter);
        if (typeof keyword !== 'string' || !Number.isInteger(iter) || iter < 1 || iter > ITER_MAX
            || !isBytes(salt) || salt.length === 0) return null;
        var base = await subtle.importKey('raw', enc.encode(keyword), 'PBKDF2', false, ['deriveBits']);
        return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: salt, iterations: iter }, base, 256));
    }
    async function authKey(kek) {
        if (!isBytes(kek, 32)) return null;
        var k = await subtle.importKey('raw', kek, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
        return new Uint8Array(await subtle.sign('HMAC', k, AUTH_LBL));
    }
    // One PBKDF2 run gives both: the authkey to send, and the KEK to keep.
    async function slotKeys(keyword, salt, iter) {
        var kek = await deriveKek(keyword, salt, iter);
        if (!kek) return null;
        return { kek: kek, authkey: await authKey(kek) };
    }

    // crypto.php v_unwrap(), split so the derivation is shared with the authkey.
    async function unwrapWithKek(slot, kek) {
        if (!isBytes(kek, 32)) return null;
        var dek = await gcmDecrypt(kek, slot, AAD_KEK);
        return (dek && dek.length === 32) ? dek : null;
    }
    // crypto.php v_wrap(): returns {iter, salt, nonce, tag, ct, authkey} - authkey for the verifier.
    async function wrap(dek, keyword, iter) {
        if (!isBytes(dek, 32)) return null;
        var salt = rand(16);
        var keys = await slotKeys(keyword, salt, iter);
        if (!keys) return null;
        var r = await gcmEncrypt(keys.kek, dek, AAD_KEK);
        keys.kek.fill(0);
        return { iter: Number(iter), salt: salt, nonce: r.nonce, tag: r.tag, ct: r.ct, authkey: keys.authkey };
    }

    // crypto.php v_encrypt_dek(): plaintext is a JS string (the JSON payload). JSON.stringify
    //   escapes NUL as \u0000, so a literal 0x00 never occurs in it and the NUL pad is exactly invertible.
    async function encryptDek(plaintext, dek) {
        if (typeof plaintext !== 'string' || !isBytes(dek, 32)) return null;
        var pt = enc.encode(plaintext);
        if (pt.length > PT_MAX) return null;                       // refuse, never truncate
        var padded = new Uint8Array(PT_MAX); padded.set(pt);
        return gcmEncrypt(dek, padded, AAD_V2);
    }
    // crypto.php v_decrypt_dek(): strips trailing NULs (a no-op on old unpadded rows).
    async function decryptDek(rec, dek) {
        if (!isBytes(dek, 32)) return null;
        var pt = await gcmDecrypt(dek, rec, AAD_V2);
        if (!pt) return null;
        var n = pt.length; while (n > 0 && pt[n - 1] === 0) n--;
        try { return dec.decode(pt.subarray(0, n)); } catch (e) { return null; }
    }

    function newDek() { return rand(32); }

    // 2026-12-07 (PQ 3d): invites made in the browser. Same 24-character code over the same 32-symbol
    //   alphabet as index.php invite_alphabet(); 32 divides 256, so `byte & 31` is exactly uniform
    //   (120 bits). The code never leaves the browser - the server only ever sees the lookup token,
    //   HMAC-SHA256(key = the code, msg = 'coldvault-invite-lookup-v1'), and stores HMAC(token, APP_KEY).
    var INVITE_AL = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    var LOOKUP_LBL = enc.encode('coldvault-invite-lookup-v1');
    function newInviteCode() { var r = rand(24), s = ''; for (var i = 0; i < 24; i++) s += INVITE_AL[r[i] & 31]; return s; }
    // index.php invite_norm() + invite_shape_ok(): uppercase, drop everything else, exactly 24 alphabet chars.
    function normInviteCode(s) {
        var c = String(s).toUpperCase().replace(/[^A-Z0-9]/g, '');
        if (c.length !== 24) return null;
        for (var i = 0; i < 24; i++) if (INVITE_AL.indexOf(c[i]) < 0) return null;
        return c;
    }
    async function inviteLookup(code) {
        var k = await subtle.importKey('raw', enc.encode(code), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
        return new Uint8Array(await subtle.sign('HMAC', k, LOOKUP_LBL));
    }

    // Transport helpers (base64 of raw bytes).
    function toB64(b) { var s = ''; for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return root.btoa(s); }
    function fromB64(s) {
        try { var r = root.atob(String(s)), b = new Uint8Array(r.length); for (var i = 0; i < r.length; i++) b[i] = r.charCodeAt(i); return b; }
        catch (e) { return null; }
    }

    root.CVCrypto = Object.freeze({
        PT_MAX: PT_MAX, ITER_MAX: ITER_MAX,
        slotKeys: slotKeys, unwrapWithKek: unwrapWithKek, wrap: wrap,
        encryptDek: encryptDek, decryptDek: decryptDek, newDek: newDek,
        newInviteCode: newInviteCode, normInviteCode: normInviteCode, inviteLookup: inviteLookup,   // 2026-12-07 (PQ 3d)
        toB64: toB64, fromB64: fromB64
    });
})(typeof window !== 'undefined' ? window : globalThis);
