<?php
/**
 * Adapter between the twofactor_webauthn plugin and the lbuchs/WebAuthn library.
 *
 * Wraps https://github.com/lbuchs/WebAuthn with the call semantics the plugin
 * historically used (davidearl/webauthn style), so the plugin's storage format
 * can be preserved for backwards compatibility.
 *
 * Stored key format (in the user's 'twofactor_webauthn' preference, key 'keys'):
 *
 *   [ { "id": [uint8, ...],       credential ID as an array of uint8 values
 *       "key": "-----BEGIN ...",  PEM encoded public key
 *       "name": "...",            optional, display name
 *       "counter": 1234 }, ... ]  optional, signature counter; legacy entries
 *                                 registered with the old library don't have
 *                                 it and start counting on first use
 *
 * Unlike the old library, challenges are kept in the PHP session rather than
 * inside the stored blob, which also removes the old replay vulnerability.
 */

use lbuchs\WebAuthn\Binary\ByteBuffer;

require_once(__DIR__ . '/3rdparty/lbuchs/src/WebAuthn.php');

class twofactor_webauthn_adapter {

  const CHALLENGE_GET = 'twofactor_webauthn_challenge_get';
  const CHALLENGE_CREATE = 'twofactor_webauthn_challenge_create';

  private $webauthn;

  /**
   * @param string $rpName the relying party name shown by authenticators
   * @param string $rpId the relying party ID, i.e. the domain name without scheme
   */
  public function __construct($rpName, $rpId) {
    // Use base64url encoding for binary data in the JSON passed to the browser
    $this->webauthn = new \lbuchs\WebAuthn\WebAuthn($rpName, $rpId, null, true);
  }

  /**
   * generates the options for a login (assertion) ceremony, to pass to
   * navigator.credentials.get in the browser
   * @param string $userwebauthn the stored keys JSON for the user
   * @return string JSON to hand to the browser
   */
  public function prepareForLogin($userwebauthn) {
    $credentialIds = [];
    foreach (json_decode($userwebauthn) ?: [] as $key) {
      $credentialIds[] = self::idArrayToBinary($key->id);
    }
    $args = $this->webauthn->getGetArgs($credentialIds, 60, true, true, true, true, true, 'discouraged');
    $this->storeChallenge(self::CHALLENGE_GET);
    return json_encode($args);
  }

  /**
   * generates the options for a registration ceremony, to pass to
   * navigator.credentials.create in the browser
   * @param string $userId opaque binary user handle (e.g. a hash of the username)
   * @param string $userName the user name to display on the authenticator
   * @return string JSON to hand to the browser
   */
  public function prepareChallengeForRegistration($userId, $userName) {
    $args = $this->webauthn->getCreateArgs($userId, $userName, $userName, 60, 'discouraged', 'discouraged');
    $this->storeChallenge(self::CHALLENGE_CREATE);
    return json_encode($args);
  }

  /**
   * validates a registration response and adds the new key to the stored keys
   * @param string $response JSON from the browser (rawId, response.clientDataJSON,
   *        response.attestationObject, base64url encoded)
   * @param string $userwebauthn the existing stored keys JSON for the user ('' if none)
   * @param string $name optional display name for the new key
   * @return array the modified stored keys JSON, and the registered key entry
   * @throws \Exception on invalid response
   */
  public function register($response, $userwebauthn, $name) {
    $resp = json_decode($response);
    if (empty($resp) || empty($resp->response->clientDataJSON) || empty($resp->response->attestationObject)) {
      throw new \Exception('invalid registration response');
    }
    $data = $this->webauthn->processCreate(
      self::b64urlToBinary($resp->response->clientDataJSON),
      self::b64urlToBinary($resp->response->attestationObject),
      $this->takeChallenge(self::CHALLENGE_CREATE)
    );

    $publicKey = (object)[
      'id' => self::binaryToIdArray($data->credentialId),
      'key' => $data->credentialPublicKey,
      'counter' => (int)$data->signatureCounter,
    ];
    if (!empty($name) && is_string($name)) {
      $publicKey->name = $name;
    }

    if (empty($userwebauthn)) {
      $keys = [$publicKey];
    } else {
      $keys = json_decode($userwebauthn);
      $found = false;
      foreach ($keys as $idx => $key) {
        if (implode('', $key->id) != implode('', $publicKey->id)) {
          continue;
        }
        $keys[$idx]->key = $publicKey->key;
        $keys[$idx]->counter = $publicKey->counter;
        if (isset($publicKey->name)) {
          $keys[$idx]->name = $publicKey->name;
        }
        $found = true;
        break;
      }
      if (!$found) {
        $keys[] = $publicKey;
      }
    }
    return [json_encode($keys), $publicKey];
  }

  /**
   * validates a login (assertion) response against the stored keys
   * @param string $response JSON from the browser (rawId, response.clientDataJSON,
   *        response.authenticatorData, response.signature, base64url encoded)
   * @param string &$userwebauthn the stored keys JSON; updated with the new
   *        signature counter on success and must be saved back by the caller
   * @return mixed the matching key entry on success, false on failure
   */
  public function authenticate($response, &$userwebauthn) {
    try {
      $resp = json_decode($response);
      if (empty($resp) || empty($resp->rawId) || empty($resp->response)) {
        return false;
      }
      $keys = empty($userwebauthn) ? [] : (json_decode($userwebauthn) ?: []);
      $rawId = self::b64urlToBinary($resp->rawId);

      $key = null;
      foreach ($keys as $candkey) {
        if (self::idArrayToBinary($candkey->id) === $rawId) {
          $key = $candkey;
          break;
        }
      }
      if (empty($key)) {
        return false;
      }

      $this->webauthn->processGet(
        self::b64urlToBinary($resp->response->clientDataJSON),
        self::b64urlToBinary($resp->response->authenticatorData),
        self::b64urlToBinary($resp->response->signature),
        $key->key,
        $this->takeChallenge(self::CHALLENGE_GET),
        isset($key->counter) ? (int)$key->counter : null,
        false, // user verification is not required (legacy keys may not support it)
        true
      );

      $counter = $this->webauthn->getSignatureCounter();
      if ($counter !== null) {
        $key->counter = $counter;
      }
      $userwebauthn = json_encode($keys);
      return $key;
    }
    catch (\Exception $e) {
      error_log('twofactor_webauthn: authentication failed: ' . $e->getMessage());
      return false;
    }
  }

  // -----------------------------------------------
  // PRIVATE
  // -----------------------------------------------

  private function storeChallenge($sessionKey) {
    $_SESSION[$sessionKey] = $this->webauthn->getChallenge()->getBinaryString();
  }

  /**
   * returns the stored challenge for the ceremony and consumes it, so it
   * cannot be replayed
   */
  private function takeChallenge($sessionKey) {
    if (empty($_SESSION[$sessionKey])) {
      throw new \Exception('no challenge issued (or challenge expired), reload the page');
    }
    $challenge = $_SESSION[$sessionKey];
    unset($_SESSION[$sessionKey]);
    return new ByteBuffer($challenge);
  }

  private static function idArrayToBinary($idArray) {
    return pack('C*', ...$idArray);
  }

  private static function binaryToIdArray($binary) {
    return array_values(unpack('C*', $binary));
  }

  private static function b64urlToBinary($b64url) {
    return ByteBuffer::fromBase64Url($b64url)->getBinaryString();
  }
}
