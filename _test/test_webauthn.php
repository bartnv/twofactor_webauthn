<?php
/**
 * Offline test harness for the twofactor_webauthn adapter.
 * Simulates a WebAuthn authenticator (ES256) and exercises:
 *  1. fresh registration (packed/none attestation)
 *  2. assertion with the newly registered key (counter tracking)
 *  3. legacy-format stored key hydration (davidearl style: id array + PEM, no counter)
 *  4. challenge replay rejection
 * Run: php -d error_reporting=E_ALL _test/test_webauthn.php
 */

require(__DIR__ . '/../webauthn_adapter.php');

$failures = 0;
function check($name, $cond) {
    global $failures;
    echo ($cond ? "PASS" : "FAIL") . "  $name\n";
    if (!$cond) $failures++;
}

// --- minimal CBOR encoder -----------------------------------------------------
function cbor_int($n) {
    if ($n >= 0) return $n < 24 ? chr($n) : chr(0x18) . pack('C', $n);
    $m = -$n - 1;
    return $m < 24 ? chr(0x20 | $m) : chr(0x38) . pack('C', $m);
}
function cbor_bstr($b) {
    $len = strlen($b);
    if ($len < 24) return chr(0x40 | $len) . $b;
    return chr(0x58) . pack('C', $len) . $b;
}
function cbor_tstr($s) {
    $len = strlen($s);
    if ($len < 24) return chr(0x60 | $len) . $s;
    return chr(0x78) . pack('C', $len) . $s;
}
function cbor_map($pairs) {
    $out = chr(0xA0 | count($pairs));
    foreach ($pairs as $k => $v) $out .= $k . $v;
    return $out;
}

function b64u($bin) { return rtrim(strtr(base64_encode($bin), '+/', '-_'), '='); }

// --- fake authenticator --------------------------------------------------------
function make_es256_key() {
    $res = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
    openssl_pkey_export($res, $privPem);
    $det = openssl_pkey_get_details($res);
    return [$privPem, $det['key'], $det['ec']['x'], $det['ec']['y']];
}

function cose_es256($x, $y) {
    // {1: 2 (kty EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
    return cbor_map([
        cbor_int(1)  => cbor_int(2),
        cbor_int(3)  => cbor_int(-7),
        cbor_int(-1) => cbor_int(1),
        cbor_int(-2) => cbor_bstr($x),
        cbor_int(-3) => cbor_bstr($y),
    ]);
}

// builds a packed/none attestation for a fresh credential
function make_registration($rpId, $challengeB64u, $credId, $coseKey, $signCount = 5) {
    $authData = hash('sha256', $rpId, true)
        . chr(0x41)                    // UP | AT
        . pack('N', $signCount)
        . str_repeat("\x00", 16)       // AAGUID
        . pack('n', strlen($credId))
        . $credId
        . $coseKey;
    $attestationObject = cbor_map([
        cbor_tstr('fmt')      => cbor_tstr('none'),
        cbor_tstr('attStmt')  => cbor_map([]),
        cbor_tstr('authData') => cbor_bstr($authData),
    ]);
    $clientDataJSON = json_encode([
        'type' => 'webauthn.create',
        'challenge' => $challengeB64u,
        'origin' => 'https://localhost',
    ]);
    return [
        'rawId' => b64u($credId),
        'response' => [
            'attestationObject' => b64u($attestationObject),
            'clientDataJSON' => b64u($clientDataJSON),
        ],
    ];
}

// builds a signed assertion for an existing credential
function make_assertion($rpId, $challengeB64u, $credId, $privPem, $signCount) {
    $authData = hash('sha256', $rpId, true)
        . chr(0x01)                    // UP
        . pack('N', $signCount);
    $clientDataJSON = json_encode([
        'type' => 'webauthn.get',
        'challenge' => $challengeB64u,
        'origin' => 'https://localhost',
    ]);
    openssl_sign($authData . hash('sha256', $clientDataJSON, true), $sig, $privPem, OPENSSL_ALGO_SHA256);
    return [
        'rawId' => b64u($credId),
        'response' => [
            'authenticatorData' => b64u($authData),
            'clientDataJSON' => b64u($clientDataJSON),
            'signature' => b64u($sig),
            'userHandle' => null,
        ],
    ];
}

$_SESSION = [];

// =========================================================================
echo "=== 1. registration ceremony ===\n";
$adapter = new twofactor_webauthn_adapter('Roundcube Test', 'localhost');
$options = json_decode($adapter->prepareChallengeForRegistration('user123', 'user@example.org'));
check('create args have base64url challenge', is_string($options->publicKey->challenge) && !preg_match('/[+\/=]/', $options->publicKey->challenge));
$challengeReg = $_SESSION['twofactor_webauthn_challenge_create'];
check('challenge stored in session', strlen($challengeReg) === 32);

[$priv1, $pub1Pem, $x1, $y1] = make_es256_key();
$credId1 = random_bytes(32);
$regResp = json_encode(make_registration('localhost', b64u($challengeReg), $credId1, cose_es256($x1, $y1)));
[$keys, $newkey] = $adapter->register($regResp, '', 'Test Key');
$stored = json_decode($keys);
check('register returns the blob and the new key entry', count($stored) === 1
    && $newkey->name === 'Test Key' && $newkey->counter === 5
    && json_encode($newkey) === json_encode($stored[0]));
check('one key registered', count($stored) === 1);
check('stored id is uint8 array', is_array($stored[0]->id) && count($stored[0]->id) === 32 && $stored[0]->id[0] === ord($credId1[0]));
check('stored key is PEM', str_starts_with($stored[0]->key, '-----BEGIN PUBLIC KEY-----'));
check('counter recorded from attestation', $stored[0]->counter === 5);
check('name stored', $stored[0]->name === 'Test Key');
check('challenge consumed after register', empty($_SESSION['twofactor_webauthn_challenge_create']));
// fingerprint must match the plugin's legacy crc32 convention
check('fingerprint convention', dechex(crc32(implode('', $stored[0]->id))) === dechex(crc32(implode('', array_values(unpack('C*', $credId1))))));

// =========================================================================
echo "=== 2. assertion with registered key (counter tracking) ===\n";
$adapter = new twofactor_webauthn_adapter('Roundcube Test', 'localhost');
$getOpts = json_decode($adapter->prepareForLogin($keys));
check('login args allow the registered credential', count($getOpts->publicKey->allowCredentials) === 1);
$challengeGet = $_SESSION['twofactor_webauthn_challenge_get'];
$assert1 = json_encode(make_assertion('localhost', b64u($challengeGet), $credId1, $priv1, 6));
$result = $adapter->authenticate($assert1, $keys);
check('assertion valid', $result !== false);
$stored = json_decode($keys);
check('counter updated after assertion', $stored[0]->counter === 6);
check('challenge consumed after assertion', empty($_SESSION['twofactor_webauthn_challenge_get']));

// replay with same challenge must fail
$adapter = new twofactor_webauthn_adapter('Roundcube Test', 'localhost');
$adapter->prepareForLogin($keys);
$replay = $adapter->authenticate($assert1, $keys);
check('replay of same challenge rejected', $replay === false);

// wrong key must fail
$adapter = new twofactor_webauthn_adapter('Roundcube Test', 'localhost');
$adapter->prepareForLogin($keys);
[$priv2, $pub2Pem, $x2, $y2] = make_es256_key();
$assertWrongKey = json_encode(make_assertion('localhost', b64u($_SESSION['twofactor_webauthn_challenge_get']), $credId1, $priv2, 7));
check('wrong private key rejected', $adapter->authenticate($assertWrongKey, $keys) === false);

// =========================================================================
echo "=== 3. legacy stored key (davidearl format, no counter) ===\n";
// legacy blob: id array, PEM key, name; no counter field
$legacyKeys = json_encode([[ 'id' => array_values(unpack('C*', $credId1)), 'key' => $pub1Pem, 'name' => 'Old Yubikey' ]]);
$adapter = new twofactor_webauthn_adapter('Roundcube Test', 'localhost');
$adapter->prepareForLogin($legacyKeys);
$assertLegacy = json_encode(make_assertion('localhost', b64u($_SESSION['twofactor_webauthn_challenge_get']), $credId1, $priv1, 7));
$result = $adapter->authenticate($assertLegacy, $legacyKeys);
check('legacy key validates', $result !== false);
$legacyStored = json_decode($legacyKeys);
check('counter added to legacy entry on first use', isset($legacyStored[0]->counter) && $legacyStored[0]->counter === 7);
check('legacy name preserved', $legacyStored[0]->name === 'Old Yubikey');

// second use must enforce counter
$adapter = new twofactor_webauthn_adapter('Roundcube Test', 'localhost');
$adapter->prepareForLogin($legacyKeys);
$assertStale = json_encode(make_assertion('localhost', b64u($_SESSION['twofactor_webauthn_challenge_get']), $credId1, $priv1, 7));
check('stale counter rejected on second use', $adapter->authenticate($assertStale, $legacyKeys) === false);

// =========================================================================
echo "=== 4. tamper checks ===\n";
$adapter = new twofactor_webauthn_adapter('Roundcube Test', 'localhost');
$adapter->prepareForLogin($keys);
$bad = make_assertion('localhost', b64u($_SESSION['twofactor_webauthn_challenge_get']), $credId1, $priv1, 8);
$ad = base64_decode(strtr($bad['response']['authenticatorData'], '-_', '+/'));
$bad['response']['authenticatorData'] = b64u($ad ^ str_repeat("\x01", strlen($ad)));
$badResp = json_encode($bad);
check('tampered authenticatorData rejected', $adapter->authenticate($badResp, $keys) === false);

echo $failures === 0 ? "\nALL TESTS PASSED\n" : "\n$failures TEST(S) FAILED\n";
exit($failures === 0 ? 0 : 1);
