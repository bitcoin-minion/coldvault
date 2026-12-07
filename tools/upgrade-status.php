<?php
/**
 * tools/upgrade-status.php — how much of the one-time transition to in-browser encryption is left.
 * 2026-12-07: added with in-browser encryption (MIT).
 *
 *   php tools/upgrade-status.php     read-only report; writes nothing
 *
 * Exit code 0 = nothing left (you can switch LEGACY_UPGRADE_ROUTE off), 3 = work remains, 1 = error.
 *
 * WHAT IT CHECKS
 *   Since 2026-12-07 the keyword and the phrase never reach the server: the browser derives the
 *   key and the server checks a one-way proof against a per-keyslot verifier. Two kinds of data
 *   from older versions cannot be opened that way until the server has seen the keyword ONCE:
 *     - keyslots with no verifier yet (vault_keyslot.auth_verifier IS NULL)
 *     - vaults still in format 1 (keyword-is-the-key, from the oldest versions)
 *   With LEGACY_UPGRADE_ROUTE on, each user opening each of their vaults once clears both. This
 *   tool counts what is left, per account, so you know whom to ask. It prints usernames only -
 *   never a keyword, a phrase, a ciphertext or a key.
 *
 * WHEN IT REPORTS NOTHING LEFT
 *   Set LEGACY_UPGRADE_ROUTE to false in public/config.php. From then on no request to this server
 *   can carry a keyword at all.
 */

if (PHP_SAPI !== 'cli') {
    if (!headers_sent()) { header('HTTP/1.1 403 Forbidden'); }
    exit("upgrade-status.php is a command-line tool and refuses to run over the web.\n");
}
foreach (array_slice($argv, 1) as $a) { fwrite(STDERR, "Unknown option: $a\nUsage: php tools/upgrade-status.php\n"); exit(2); }

// The app's own bootstrap, so this tool reads exactly the same database the app uses.
$_SERVER['HTTPS']          = 'on';
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['REQUEST_URI']    = '/';
$_SERVER['SCRIPT_NAME']    = '/index.php';
$root = dirname(__DIR__);

// Same guard as tools/migrate-aad.php: config.php exits with a terse web-shaped line on any startup
// problem, which would otherwise look like success here.
$us_booted = false;
register_shutdown_function(function () use (&$us_booted, $root) {
    if ($us_booted) return;
    $buf = '';
    while (ob_get_level() > 0) { $buf .= (string)ob_get_clean(); }
    $buf = trim(preg_replace('/\s+/', ' ', strip_tags($buf)));
    fwrite(STDERR, "\n  Could not start: the app's own bootstrap refused to load"
        . ($buf !== '' ? " (\"$buf\")" : '') . ".\n"
        . "  Check that " . $root . "/coldvault.env exists, is readable, and has valid\n"
        . "  database settings. Nothing was written.\n\n");
    exit(1);
});
if (!is_readable($root . '/coldvault.env')) {
    fwrite(STDERR, "\n  No readable coldvault.env at " . $root . "/coldvault.env\n  Run this from an installed instance.\n\n");
    $us_booted = true;
    exit(1);
}
ob_start();
require $root . '/public/config.php';
ob_end_clean();
$us_booted = true;

mysqli_report(MYSQLI_REPORT_OFF);
mysqli_query($con, 'SET SESSION TRANSACTION READ ONLY');
if (!mysqli_query($con, "SELECT auth_verifier FROM vault_keyslot LIMIT 0")) {
    fwrite(STDERR, "\n  vault_keyslot has no auth_verifier column yet. Run the ALTER TABLE in UPGRADING.md first.\n\n");
    exit(1);
}
$rows = function ($sql) use ($con) { $r = mysqli_query($con, $sql); $o = []; while ($r && ($x = mysqli_fetch_row($r))) $o[] = $x; return $o; };
$slots = $rows("SELECT u.username, COUNT(*) FROM vault_keyslot k JOIN vault_users u ON u.id = k.user_id
                WHERE k.auth_verifier IS NULL GROUP BY u.username ORDER BY u.username");
$fmt1  = $rows("SELECT u.username, COUNT(*) FROM vault v JOIN vault_users u ON u.id = v.user_id
                WHERE v.format = 1 GROUP BY u.username ORDER BY u.username");
$nSlots = array_sum(array_map(fn($x) => (int)$x[1], $slots));
$nFmt1  = array_sum(array_map(fn($x) => (int)$x[1], $fmt1));

echo "\n  Keyslots without a verifier : $nSlots\n";
foreach ($slots as [$u, $n]) echo "      $u: $n\n";
echo "  Vaults still in format 1    : $nFmt1\n";
foreach ($fmt1 as [$u, $n]) echo "      $u: $n\n";
echo "  LEGACY_UPGRADE_ROUTE        : " . (LEGACY_UPGRADE_ROUTE ? 'ON' : 'off') . "\n\n";

if ($nSlots === 0 && $nFmt1 === 0) {
    echo LEGACY_UPGRADE_ROUTE
        ? "  Nothing left. Set LEGACY_UPGRADE_ROUTE to false in public/config.php.\n\n"
        : "  Nothing left, and the route is off. Done.\n\n";
    exit(0);
}
echo LEGACY_UPGRADE_ROUTE
    ? "  Ask each account listed to open each of its vaults once, then run this again.\n\n"
    : "  These vaults cannot be opened until LEGACY_UPGRADE_ROUTE is switched on (see UPGRADING.md).\n\n";
exit(3);
