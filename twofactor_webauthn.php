<?php
/**
 * Two-factor WebAuthn/FIDO2 authentication for RoundCube
 *
 * This RoundCube plugin adds WebAuthn/FIDO2 verification to the login process
 *
 * @version 1.4.0
 * @author Bart Noordervliet <bart@mmvi.nl>
 * @url https://github.com/bartnv/twofactor_webauthn
 */

require_once(__DIR__ . '/webauthn_adapter.php');

class twofactor_webauthn extends rcube_plugin {
  private $rc;

  function init() {
    $this->rc = rcmail::get_instance();

    $this->add_hook('settings_actions', [$this, 'settings_actions']);
    $this->add_hook('login_after', [$this, 'login_after']);
    $this->add_hook('send_page', [$this, 'check_status']);
    $this->add_texts('localization/', true);

    $this->register_action('twofactor_webauthn', [$this, 'twofactor_webauthn_init']);
    $this->register_action('plugin.twofactor_webauthn_list', [$this, 'twofactor_webauthn_list']);
    $this->register_action('plugin.twofactor_webauthn_save', [$this, 'twofactor_webauthn_save']);
    $this->register_action('plugin.twofactor_webauthn_prepare', [$this, 'twofactor_webauthn_prepare']);
    $this->register_action('plugin.twofactor_webauthn_register', [$this, 'twofactor_webauthn_register']);
    $this->register_action('plugin.twofactor_webauthn_rename', [$this, 'twofactor_webauthn_rename']);
    $this->register_action('plugin.twofactor_webauthn_delete', [$this, 'twofactor_webauthn_delete']);
    $this->register_action('plugin.twofactor_webauthn_test', [$this, 'twofactor_webauthn_test']);
    $this->register_action('plugin.twofactor_webauthn_check', [$this, 'twofactor_webauthn_check']);
    $this->register_action('plugin.twofactor_webauthn_login', [$this, 'twofactor_webauthn_login']);
  }

  function settings_actions($args) {
    $args['actions'][] = [
      'action' => 'plugin.twofactor_webauthn',
      'type' => 'link',
      'label' => 'twofactor_webauthn.config',
      'title' => 'twofactor_webauthn.config'
    ];
    return $args;
  }

  private function getWebauthn() {
    // strip an optional port from the host, the rp id is the domain only
    $rpId = parse_url('http://' . $_SERVER['HTTP_HOST'], PHP_URL_HOST) ?: $_SERVER['HTTP_HOST'];
    $rpName = $this->rc->config->get('product_name') ?: 'Roundcube Webmail';
    return new twofactor_webauthn_adapter($rpName, $rpId);
  }

  // Re-use the regular login form, removing inputs with jquery (see twofactor_webauthn_form.js)
  function login_after($args) {
    $config = $this->getConfig();
    if (!$config['activate'] || empty($config['keys']) || ($config['keys'] == '[]')) {
      $_SESSION['twofactor_webauthn_checked'] = 1;
      return;
    }

    $challenge = $this->getWebauthn()->prepareForLogin($config['keys']);
    $this->rc->output->set_env('twofactor_webauthn_challenge', $challenge);
    $this->rc->output->set_pagetitle($this->gettext('twofactor_webauthn'));
    $this->add_texts('localization', true);
    $this->include_script('twofactor_webauthn.js');
    $this->include_script('twofactor_webauthn_form.js');

    $this->rc->output->send('login');
  }

  function check_status($p) {
    if (!empty($_SESSION['twofactor_webauthn_checked'])) return $p;

    if ($this->rc->task == 'login') return $p;

    $config = $this->getConfig();
    if (!empty($config['activate'])) {
      header('Location: ?_task=logout&_token=' . $this->rc->get_request_token());
      exit();
    }

    $_SESSION['twofactor_webauthn_checked'] = 1;
    return $p;
  }

  function twofactor_webauthn_init() {
    $this->register_handler('plugin.body', [$this, 'twofactor_webauthn_form']);
    $this->rc->output->set_pagetitle($this->gettext('twofactor_webauthn'));
    $this->rc->output->send('plugin');
  }

  function twofactor_webauthn_list() {
    $config = $this->getConfig();
    $this->rc->output->command('plugin.twofactor_webauthn_list', $this->getList($config));
    // the checkboxes apply immediately, keep them in sync with the stored config
    $this->rc->output->command('plugin.twofactor_webauthn_setboxes', [ 'activate' => $config['activate'], 'lock' => $config['lock'] ]);
  }

  function twofactor_webauthn_save() {
    $activate = $this->postBool('activate');
    $lock = $this->postBool('lock');
    if ($activate === null || $lock === null) return;

    $config = $this->getConfig();
    if (isset($config['lock']) && $config['lock'] === true) {
      if ($config['activate'] != $activate) $config['setactivate'] = $activate;
      if ($config['lock'] != $lock) $config['setlock'] = $lock;
      if (isset($config['setactivate']) || isset($config['setlock'])) {
        $this->saveConfig($config);
        $this->sendChallenge($config, 'test');
        return;
      }
    }
    $config['activate'] = $activate;
    $config['lock'] = $lock;
    $this->saveConfig($config);
    $this->rc->output->show_message($this->gettext('successfully_saved'), 'confirmation');
    // confirm the resulting state, so the client-side lock flag and
    // checkboxes are always in sync with the stored config
    $this->rc->output->command('plugin.twofactor_webauthn_setboxes', [ 'activate' => $config['activate'], 'lock' => $config['lock'] ]);
  }

  function twofactor_webauthn_prepare() {
    $config = $this->getConfig();
    if (!$this->checkLocked($config)) return;
    $this->sendChallenge($config, 'register');
  }

  function twofactor_webauthn_test() {
    $this->sendChallenge($this->getConfig(), 'test');
  }

  function twofactor_webauthn_check() {
    $response = $this->postParam('response');
    if (!$response) return;

    $webauthn = $this->getWebauthn();
    $config = $this->getConfig();
    $key = $webauthn->authenticate($response, $config['keys']);
    if ($key && (isset($config['setactivate']) || isset($config['setlock']))) {
      if (isset($config['setactivate'])) {
        $config['activate'] = $config['setactivate'];
        unset($config['setactivate']);
      }
      if (isset($config['setlock'])) {
        $config['lock'] = $config['setlock'];
        unset($config['setlock']);
      }
      $this->saveConfig($config);
      $this->rc->output->show_message($this->gettext('successfully_saved'), 'confirmation');
    }
    elseif ($key) {
      $this->saveConfig($config);
      // display the key name if the key has one, like the key list does
      $keyname = empty($key->name) ? self::keyId($key) : $key->name . ' (' . self::keyId($key) . ')';
      $this->rc->output->show_message(
        $this->gettext(['name' => 'key_checked', 'vars' => ['key' => $keyname]]),
        'confirmation');
    }
    else {
      $this->rc->output->show_message($this->gettext('authentication_failed'), 'warning');
    }
    // keep the client-side checkboxes and lock state in sync after every check
    $this->rc->output->command('plugin.twofactor_webauthn_setboxes', [ 'activate' => $config['activate'], 'lock' => $config['lock'] ]);
  }

  function twofactor_webauthn_register() {
    $response = $this->postParam('response');
    if (!$response) return;
    $name = rcube_utils::get_input_value('name', rcube_utils::INPUT_POST);

    $config = $this->getConfig();
    try {
      [$config['keys'], $newkey] = $this->getWebauthn()->register($response, $config['keys'] ?? '', $name);
    }
    catch (Exception $e) {
      error_log('twofactor_webauthn: registration failed: ' . $e->getMessage());
      $this->rc->output->show_message($this->gettext('authentication_failed'), 'warning');
      return;
    }
    $keyname = empty($newkey->name) ? self::keyId($newkey) : $newkey->name . ' (' . self::keyId($newkey) . ')';
    $this->keysUpdated($config, 'key_registered', ['key' => $keyname]);
  }

  function twofactor_webauthn_rename() {
    $id = $this->postParam('id');
    if (!$id) return;
    $name = $this->postParam('name');
    if (!$name) return;

    $config = $this->getConfig();
    if (!$this->checkLocked($config)) return;

    $keys = json_decode($config['keys']);
    foreach ($keys as &$key) {
      if (self::keyId($key) === $id) {
        $key->name = $name;
      }
    }
    $config['keys'] = json_encode($keys);
    $this->keysUpdated($config, 'key_renamed', ['key' => $name]);
  }

  function twofactor_webauthn_delete() {
    $id = $this->postParam('id');
    if (!$id) return;

    $config = $this->getConfig();
    if (!$this->checkLocked($config)) return;

    $deleted = null;
    $keys = array_filter(json_decode($config['keys']), function($key) use ($id, &$deleted) {
      if (self::keyId($key) === $id) {
        $deleted = $key;
        return false;
      }
      return true;
    });
    $config['keys'] = json_encode(array_values($keys));
    $keyname = empty($deleted->name) ? $id : $deleted->name . ' (' . $id . ')';
    $this->keysUpdated($config, 'key_deleted', ['key' => $keyname]);
  }

  function twofactor_webauthn_login() {
    $response = $this->postParam('response');
    if (!$response) return;

    $config = $this->getConfig();
    if ($this->getWebauthn()->authenticate($response, $config['keys'])) {
      $_SESSION['twofactor_webauthn_checked'] = 1;
      $this->rc->output->show_message($this->gettext('authentication_succeeded'), 'confirmation');
      $this->rc->output->command('plugin.twofactor_webauthn_redirect', [ 'url' => $this->rc->url(['_task'=>'mail'], true, false, true), 'delay' => 1 ]);
      $this->saveConfig($config);
    }
    else {
      $this->rc->output->show_message($this->gettext('authentication_failed'), 'warning');
      $this->rc->output->command('plugin.twofactor_webauthn_redirect', [ 'url' => $this->rc->url([], true), 'delay' => 10 ]);
    }
  }

  public function twofactor_webauthn_form() {
    $config = $this->getConfig();

    $this->rc->output->set_env('product_name', $this->rc->config->get('product_name'));
    $this->rc->output->set_env('twofactor_webauthn_settings', true);
    $this->rc->output->set_env('twofactor_webauthn_locked', $config['lock']);
    $this->rc->output->set_env('twofactor_webauthn_keylist', json_encode($this->getList($config)));

    $keys = html::tag('legend', [], rcube::Q($this->gettext('registered_keys')));
    $keys .= html::tag('ul', [ 'id' => 'twofactor_webauthn_keylist' ], rcube::Q($this->gettext('loading')));
    $keys .= $this->rc->output->button([
      'command' => 'plugin.twofactor_webauthn_prepare',
      'class' => 'button',
      'label' => 'twofactor_webauthn.add_new'
    ]);

    $table = new html_table([ 'cols' => 2, 'class' => 'propform' ]);
    foreach ([
      [ 'activate', 'activate', null ],
      [ 'lock', 'lock_config', 'lock_hint' ],
    ] as [$name, $label, $hint]) {
      $field_id = 'twofactor_' . $name;
      $checkbox = new html_checkbox([ 'name' => $field_id, 'id' => $field_id, 'type' => 'checkbox', 'value' => '1' ]);
      $title = html::label($field_id, rcube::Q($this->gettext($label)));
      if ($hint) {
        $title .= html::tag('div', [ 'class' => 'hint', 'style' => 'margin-top: -0.5rem' ], rcube::Q($this->gettext($hint)));
      }
      $table->add('title', $title);
      $table->add(null, $checkbox->show($config[$name] ? '1' : ''));
    }

    $test_button = $this->formButton('plugin.twofactor_webauthn_test', 'button status', 'twofactor_webauthn.test_key');

    $title = html::div([ 'id' => 'prefs-title', 'class' => 'boxtitle' ], $this->gettext('twofactor_webauthn'));
    $keyscontent = html::div([ 'class' => 'boxcontent formcontent' ], $keys);
    $tablecontent = html::div([ 'class' => 'boxcontent formcontent' ], $table->show());
    $box = html::div([ 'class' => 'box formcontainer scroller' ], $keyscontent . $test_button . $tablecontent);

    $this->include_stylesheet('settings.css');
    $this->include_script('twofactor_webauthn.js');

    return $title . $box;
  }

  // -----------------------------------------------
  // PRIVATE
  // -----------------------------------------------

  /**
   * returns a POST parameter, or null (logged) if it is missing
   */
  private function postParam($name) {
    $value = rcube_utils::get_input_value($name, rcube_utils::INPUT_POST);
    if (empty($value)) {
      error_log("twofactor_webauthn: missing POST parameter '$name'");
      return null;
    }
    return $value;
  }

  /**
   * returns a boolean POST parameter ('true'/'false'), or null (logged) if invalid
   */
  private function postBool($name) {
    $value = $this->postParam($name);
    if ($value === 'true') return true;
    if ($value === 'false') return false;
    error_log("twofactor_webauthn: invalid POST parameter '$name'");
    return null;
  }

  /**
   * the stable identifier by which a key is matched in the stored keys blob;
   * derived from the credential id only, so it survives renames and is
   * compatible with keys registered by previous plugin versions
   */
  private static function keyId($key) {
    return dechex(crc32(implode('', $key->id)));
  }

  /**
   * returns false and shows an error message if the settings are locked
   */
  private function checkLocked($config) {
    if (isset($config['lock']) && $config['lock'] === true) {
      $this->rc->output->show_message($this->gettext('error_locked'), 'error');
      return false;
    }
    return true;
  }

  /**
   * saves the config and refreshes the key list in the settings UI;
   * $message may contain $var placeholders, filled from $vars
   */
  private function keysUpdated($config, $message, $vars = []) {
    $this->saveConfig($config);
    $this->rc->output->show_message($this->gettext(['name' => $message, 'vars' => $vars]), 'confirmation');
    $this->rc->output->command('plugin.twofactor_webauthn_list', $this->getList($config));
  }

  /**
   * issues a challenge ceremony to the browser; $mode is 'register' or 'test'
   */
  private function sendChallenge($config, $mode) {
    if ($mode == 'register') {
      $username = $this->rc->user->get_username();
      $challenge = $this->getWebauthn()->prepareChallengeForRegistration(hash('sha256', $username, true), $username);
    }
    else {
      $challenge = $this->getWebauthn()->prepareForLogin($config['keys']);
    }
    $this->rc->output->command('plugin.twofactor_webauthn_challenge', [ 'mode' => $mode, 'challenge' => $challenge ]);
  }

  /**
   * wraps a button in the standard formbuttons paragraph
   */
  private function formButton($command, $class, $label) {
    return html::p([ 'class' => 'formbuttons footerleft' ], $this->rc->output->button([
      'command' => $command,
      'class' => $class,
      'label' => $label
    ]));
  }

  private function getConfig() {
    $prefs = $this->rc->user->get_prefs();
    $config = $prefs['twofactor_webauthn'] ?? [];
    if (!isset($config['activate'])) $config['activate'] = false;
    if (!isset($config['lock'])) $config['lock'] = false;
    if (!isset($config['keys'])) $config['keys'] = '[]';
    return $config;
  }

  private function saveConfig($config) {
    $prefs = $this->rc->user->get_prefs();
    $prefs['twofactor_webauthn'] = $config;
    $this->rc->user->save_prefs($prefs);
  }

  private function getList($config = null) {
    if (!$config) $config = $this->getConfig();
    $list = [];
    foreach (json_decode($config['keys']) as $key) {
      $list[] = [ 'id' => self::keyId($key), 'name' => empty($key->name)?null:$key->name ];
    }
    return $list;
  }
}
