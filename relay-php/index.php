<?php
/**
 * berid relay for shared hosting: the same protocol as berid-server, in one PHP file.
 *
 * It keeps encrypted messages until their recipient collects them and cannot read
 * them. Shared hosting has no long-running processes, so a poll is answered at once
 * (max_wait is 0) and clients simply ask again. See protocol/PROTOCOL.md.
 *
 * Needs PHP 8.1 or newer with the sodium and pdo_sqlite extensions.
 */

declare(strict_types=1);

const VERSION = '0.0.3';
const PROTOCOL = 1;
const MAX_BODY = 256 * 1024;
const MAX_MESSAGE = 160 * 1024;
const MAX_PACKAGE = 4 * 1024;
const MAX_KEYS = 100;
const MAX_MAILBOX = 1000;
const MAX_BATCH = 100;
const MAX_RECIPIENTS = 64;
const MAX_BATCH_BYTES = 4 * 1024 * 1024;
const CLOCK_SKEW = 300;
const MESSAGE_AGE = 30 * 86400;
const DEFAULT_RATE = 240;

final class Failure extends Exception
{
}

function reply(int $status, mixed $data): never
{
    http_response_code($status);
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($data, JSON_UNESCAPED_SLASHES), "\n";
    exit;
}

function unb64(mixed $s, int $limit): ?string
{
    if (!is_string($s) || $s === '' || strlen($s) > $limit) {
        return null;
    }
    try {
        return sodium_base642bin($s, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    } catch (SodiumException) {
        return null;
    }
}

function address_of(string $key): string
{
    $alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
    $bits = '';
    foreach (str_split(substr(hash('sha256', 'berid-address-v1' . $key, true), 0, 20)) as $c) {
        $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
    }
    return implode('', array_map(fn ($g) => $alphabet[bindec($g)], str_split($bits, 5)));
}

function is_match(string $pattern, mixed $s): bool
{
    return is_string($s) && preg_match($pattern, $s) === 1;
}

const ADDRESS = '/\A[a-z2-7]{32}\z/';
const ID = '/\A[A-Za-z0-9_-]{22}\z/';

/** The database lives next to the web root, never inside it. */
function database(): PDO
{
    $dir = getenv('BERID_DATA') ?: dirname((string) realpath($_SERVER['DOCUMENT_ROOT'])) . '/berid-data';
    if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
        throw new RuntimeException("cannot create $dir");
    }
    $db = new PDO("sqlite:$dir/relay.sqlite", options: [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_TIMEOUT => 10,
    ]);
    if ((int) $db->query('PRAGMA user_version')->fetchColumn() < 1) {
        $db->exec(<<<'SQL'
            BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS boxes (address TEXT PRIMARY KEY, last_resort TEXT);
            CREATE TABLE IF NOT EXISTS keys (n INTEGER PRIMARY KEY AUTOINCREMENT, address TEXT NOT NULL, package TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS keys_address ON keys (address);
            CREATE TABLE IF NOT EXISTS messages (n INTEGER PRIMARY KEY AUTOINCREMENT, address TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL, time INTEGER NOT NULL, UNIQUE (address, id));
            CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, time INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS hits (bucket TEXT PRIMARY KEY, count INTEGER NOT NULL, time INTEGER NOT NULL);
            PRAGMA user_version = 1;
            COMMIT;
            SQL);
    }
    return $db;
}

function run(PDO $db, string $sql, array $args = []): PDOStatement
{
    $q = $db->prepare($sql);
    $q->execute($args);
    return $q;
}

/** Runs $f in one write transaction, so two requests never get the same key package. */
function atomic(PDO $db, callable $f): mixed
{
    $db->exec('BEGIN IMMEDIATE');
    try {
        $out = $f();
        $db->exec('COMMIT');
        return $out;
    } catch (Throwable $e) {
        $db->exec('ROLLBACK');
        throw $e;
    }
}

/** Requests per minute for one IP address; an eighth of it may start new chats. */
function rate(): int
{
    return (int) (getenv('BERID_RATE') ?: DEFAULT_RATE);
}

function limit(PDO $db, string $what, int $max): void
{
    // The address is hashed: the relay does not need to keep a list of visitors.
    $minute = intdiv(time(), 60);
    $bucket = $what . ':' . $minute . ':' . substr(hash('sha256', $_SERVER['REMOTE_ADDR'] ?? ''), 0, 16);
    $n = run($db, 'INSERT INTO hits VALUES (?, 1, ?) ON CONFLICT (bucket) DO UPDATE SET count = count + 1 RETURNING count', [$bucket, time()])->fetchColumn();
    if ($n > $max) {
        throw new Failure('too many requests, try again in a minute', 429);
    }
}

/** Checks the signature and returns the caller's address. */
function authenticate(PDO $db, string $path, string $body): string
{
    $key = unb64($_SERVER['HTTP_X_BERID_KEY'] ?? null, 100);
    $sig = unb64($_SERVER['HTTP_X_BERID_SIGNATURE'] ?? null, 100);
    $time = $_SERVER['HTTP_X_BERID_TIME'] ?? '';
    $nonce = $_SERVER['HTTP_X_BERID_NONCE'] ?? '';
    if ($key === null || strlen($key) !== 32 || $sig === null || strlen($sig) !== 64
        || !is_match('/\A[0-9]{1,12}\z/', $time) || !is_match(ID, $nonce)) {
        throw new Failure('the request is not signed correctly', 401);
    }
    $text = implode("\n", ['berid-request-v1', strtolower($_SERVER['HTTP_HOST'] ?? ''), $path, $time, $nonce, hash('sha256', $body)]);
    if (!sodium_crypto_sign_verify_detached($sig, $text, $key)) {
        throw new Failure('the signature does not match', 401);
    }
    if (abs(time() - (int) $time) > CLOCK_SKEW) {
        throw new Failure('the clock of this device is wrong by more than 5 minutes', 401);
    }
    $address = address_of($key);
    if (run($db, 'INSERT OR IGNORE INTO nonces VALUES (?, ?)', [$address . $nonce, time()])->rowCount() === 0) {
        throw new Failure('this request was already used', 401);
    }
    return $address;
}

function cleanup(PDO $db): void
{
    run($db, 'DELETE FROM nonces WHERE time < ?', [time() - 2 * CLOCK_SKEW]);
    run($db, 'DELETE FROM hits WHERE time < ?', [time() - 120]);
    run($db, 'DELETE FROM messages WHERE time < ?', [time() - MESSAGE_AGE]);
}

function registered(PDO $db, string $address): void
{
    if (!run($db, 'SELECT 1 FROM boxes WHERE address = ?', [$address])->fetchColumn()) {
        throw new Failure('this address is not registered here', 404);
    }
}

function keys(PDO $db, string $me, array $q): object
{
    $packages = $q['packages'] ?? [];
    $last = $q['last_resort'] ?? null;
    $ok = is_array($packages) && count($packages) <= MAX_KEYS && ($last === null || unb64($last, MAX_PACKAGE) !== null);
    foreach ($ok ? $packages : [] as $p) {
        $ok = $ok && unb64($p, MAX_PACKAGE) !== null;
    }
    if (!$ok) {
        throw new Failure('the key packages are not valid', 400);
    }
    atomic($db, function () use ($db, $me, $packages, $last) {
        run($db, 'INSERT INTO boxes VALUES (?, ?) ON CONFLICT (address) DO UPDATE SET last_resort = COALESCE(excluded.last_resort, last_resort)', [$me, $last]);
        foreach ($packages as $p) {
            run($db, 'INSERT INTO keys (address, package) VALUES (?, ?)', [$me, $p]);
        }
        run($db, 'DELETE FROM keys WHERE address = ? AND n NOT IN (SELECT n FROM keys WHERE address = ? ORDER BY n DESC LIMIT ' . MAX_KEYS . ')', [$me, $me]);
    });
    return (object) [];
}

function claim(PDO $db, string $me, array $q): array
{
    $address = $q['address'] ?? null;
    if (!is_match(ADDRESS, $address)) {
        throw new Failure('the address is not valid', 400);
    }
    limit($db, 'claim', max(1, intdiv(rate(), 8)));
    $package = atomic($db, function () use ($db, $address) {
        $row = run($db, 'SELECT n, package FROM keys WHERE address = ? ORDER BY n LIMIT 1', [$address])->fetch();
        if ($row) {
            run($db, 'DELETE FROM keys WHERE n = ?', [$row['n']]);
            return $row['package'];
        }
        return run($db, 'SELECT last_resort FROM boxes WHERE address = ?', [$address])->fetchColumn();
    });
    if (!$package) {
        throw new Failure('this address is not registered here', 404);
    }
    return ['package' => $package];
}

function send(PDO $db, string $me, array $q): array
{
    [$to, $id, $body] = [$q['to'] ?? null, $q['id'] ?? null, $q['body'] ?? null];
    $to = is_array($to) ? array_values($to) : [$to];
    $ok = count($to) >= 1 && count($to) <= MAX_RECIPIENTS && is_match(ID, $id) && unb64($body, MAX_MESSAGE) !== null;
    foreach ($to as $address) {
        $ok = $ok && is_match(ADDRESS, $address);
    }
    if (!$ok) {
        throw new Failure('the message is not valid', 400);
    }
    $failed = atomic($db, function () use ($db, $to, $id, $body) {
        $failed = [];
        foreach ($to as $address) {
            try {
                store($db, $address, $id, $body);
            } catch (Failure $e) {
                if (count($to) === 1) {
                    throw $e;
                }
                $failed[] = $address;
            }
        }
        return $failed;
    });
    return ['failed' => $failed];
}

function store(PDO $db, string $to, string $id, string $body): void
{
    registered($db, $to);
    if (run($db, 'SELECT 1 FROM messages WHERE address = ? AND id = ?', [$to, $id])->fetchColumn()) {
        return; // the client sends again when it missed our answer
    }
    if (run($db, 'SELECT COUNT(*) FROM messages WHERE address = ?', [$to])->fetchColumn() >= MAX_MAILBOX) {
        throw new Failure('the mailbox of this address is full', 507);
    }
    run($db, 'INSERT INTO messages (address, id, body, time) VALUES (?, ?, ?, ?)', [$to, $id, $body, time()]);
}

function poll(PDO $db, string $me, array $q): array
{
    $out = [];
    $size = 0;
    foreach (run($db, 'SELECT id, body FROM messages WHERE address = ? ORDER BY n LIMIT ' . MAX_BATCH, [$me]) as $row) {
        $size += strlen($row['body']);
        if ($out && $size > MAX_BATCH_BYTES) {
            break;
        }
        $out[] = $row;
    }
    $left = (int) run($db, 'SELECT COUNT(*) FROM keys WHERE address = ?', [$me])->fetchColumn();
    return ['messages' => $out, 'keys_left' => $left];
}

function ack(PDO $db, string $me, array $q): object
{
    $ids = $q['ids'] ?? null;
    if (!is_array($ids)) {
        throw new Failure('the ids are not valid', 400);
    }
    atomic($db, function () use ($db, $me, $ids) {
        foreach (array_filter($ids, fn ($id) => is_match(ID, $id)) as $id) {
            run($db, 'DELETE FROM messages WHERE address = ? AND id = ?', [$me, $id]);
        }
    });
    return (object) [];
}

function main(): never
{
    $path = (string) parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
    $handlers = ['keys' => keys(...), 'claim' => claim(...), 'send' => send(...), 'poll' => poll(...), 'ack' => ack(...)];
    if (!preg_match('#/v1/([a-z]+)\z#', $path, $m)) {
        reply(404, ['message' => 'not found']);
    }
    $method = $_SERVER['REQUEST_METHOD'] ?? '';
    if ($m[1] === 'info' && $method === 'GET') {
        // The last two let clients compare this file with the published one. They are a
        // claim, not a proof, and clients present them as such.
        reply(200, [
            'name' => 'berid-relay-php', 'version' => VERSION, 'protocol' => PROTOCOL, 'max_wait' => 0,
            'asset' => 'berid-relay-php-v' . VERSION . '.php', 'source' => hash_file('sha256', __FILE__),
        ]);
    }
    if (!isset($handlers[$m[1]]) || $method !== 'POST') {
        reply(404, ['message' => 'not found']);
    }
    try {
        $body = (string) file_get_contents('php://input', length: MAX_BODY + 1);
        if (strlen($body) > MAX_BODY) {
            throw new Failure('the request is too large', 413);
        }
        $db = database();
        limit($db, 'all', rate());
        $me = authenticate($db, $path, $body);
        if (random_int(1, 200) === 1) {
            cleanup($db);
        }
        $q = json_decode($body, true, 8);
        if (!is_array($q)) {
            throw new Failure('the request is not valid JSON', 400);
        }
        reply(200, $handlers[$m[1]]($db, $me, $q));
    } catch (Failure $e) {
        reply($e->getCode(), ['message' => $e->getMessage()]);
    } catch (Throwable $e) {
        error_log('berid relay: ' . $e->getMessage());
        reply(500, ['message' => 'internal error']);
    }
}

if (!defined('BERID_TEST')) {
    main();
}
