// client-side copy of the config lock state, kept in sync by the server
// (setboxes events); used to reject rename/delete before opening a dialog
var twofactor_webauthn_locked = false;

if (window.rcmail) {
	rcmail.addEventListener('init', function(evt) {
		// this script is also included on the login page for its shared
		// WebAuthn ceremony functions; only wire up the settings UI here
		if (!rcmail.env.twofactor_webauthn_settings) return;		rcmail.register_command('plugin.twofactor_webauthn_prepare', twofactor_webauthn_prepare, true);
		rcmail.register_command('plugin.twofactor_webauthn_rename', twofactor_webauthn_rename, true);
		rcmail.register_command('plugin.twofactor_webauthn_delete', twofactor_webauthn_delete, true);
		rcmail.register_command('plugin.twofactor_webauthn_test', twofactor_webauthn_test);
		rcmail.addEventListener('plugin.twofactor_webauthn_challenge', twofactor_webauthn_challenge);
		rcmail.addEventListener('plugin.twofactor_webauthn_list', twofactor_webauthn_list);
		rcmail.addEventListener('plugin.twofactor_webauthn_setboxes', twofactor_webauthn_setboxes);
		if (rcmail.env.twofactor_webauthn_keylist) {
			twofactor_webauthn_locked = !!rcmail.env.twofactor_webauthn_locked;
			twofactor_webauthn_list(JSON.parse(rcmail.env.twofactor_webauthn_keylist));
		}
		else rcmail.http_get('plugin.twofactor_webauthn_list');
		// checkboxes apply immediately; when locked, the server answers with a
		// webauthn challenge before committing the change
		$('#twofactor_activate').on('change', function() {
			if (!this.checked) $('#twofactor_lock').prop('checked', false);
			twofactor_webauthn_save();
		});
		$('#twofactor_lock').on('change', twofactor_webauthn_save);
	});
}

function twofactor_webauthn_prepare() {
	rcmail.http_post('plugin.twofactor_webauthn_prepare');
}
function twofactor_webauthn_rename(id, name) {
	rcmail.http_post('plugin.twofactor_webauthn_rename', { id: id, name: name });
}
function twofactor_webauthn_delete(id) {
	rcmail.http_post('plugin.twofactor_webauthn_delete', { id: id });
}
function twofactor_webauthn_test() {
	rcmail.http_post('plugin.twofactor_webauthn_test');
}
function twofactor_webauthn_save() {
	rcmail.http_post('plugin.twofactor_webauthn_save', {
		activate: $('#twofactor_activate').prop('checked'),
		lock: $('#twofactor_lock').prop('checked')
	});
}

function twofactor_webauthn_setboxes(state) {
	$('#twofactor_activate').prop('checked', !!state.activate);
	$('#twofactor_lock').prop('checked', !!state.lock);
	twofactor_webauthn_locked = !!state.lock;
}

function twofactor_webauthn_challenge(data) {
	if (data.mode == 'register') {
		webauthnRegister(data.challenge, function(success, info) {
			if (success) {
				var name = prompt(rcmail.gettext('request_key_name', 'twofactor_webauthn'));
				rcmail.http_post('plugin.twofactor_webauthn_register', { response: info, name: name });
			}
			else {
				console.log('webauthRegister failed:', info);
				rcmail.display_message(
					info == 'abort' ? rcmail.gettext('authentication_cancelled', 'twofactor_webauthn')
					                : rcmail.gettext('authentication_failed', 'twofactor_webauthn'),
					'warning');
			}
		});
	}
	else if (data.mode == 'test') {
		webauthnAuthenticate(data.challenge, function(success, info) {
			if (success) {
				rcmail.http_post('plugin.twofactor_webauthn_check', { response: info });
			}
			else {
				console.log('webauthnAuthenticate failed:', info);
				rcmail.display_message(
					info == 'abort' ? rcmail.gettext('authentication_cancelled', 'twofactor_webauthn')
					                : rcmail.gettext('authentication_failed', 'twofactor_webauthn'),
					'warning');
				// resync the checkboxes with the actual config (e.g. cancelled challenge)
				rcmail.http_get('plugin.twofactor_webauthn_list');
			}
		});
	}
}

function twofactor_webauthn_list(data) {
	let ul = $('#twofactor_webauthn_keylist');
	ul.empty();
	if (!data || !data.length) {
		ul.append(rcmail.gettext('no_keys_yet', 'twofactor_webauthn'));
		rcmail.enable_command('plugin.twofactor_webauthn_test', false);
		return;
	}
	rcmail.enable_command('plugin.twofactor_webauthn_test', true);
	for (key of data) {
		ul.append('<li title="' + key.id + '">' + (key.name??key.id) + ' <span class="rename">✎</span><span class="delete">✖</span>');
		ul.find('.rename').on('click', function() {
		  if (twofactor_webauthn_locked) {
		    rcmail.display_message(rcmail.gettext('error_locked', 'twofactor_webauthn'), 'error');
		    return false;
		  }
		  var name = prompt(rcmail.gettext('edit_key_name', 'twofactor_webauthn', { key: (key.name ?? key.id) }));
		  if (name) { return rcmail.command('plugin.twofactor_webauthn_rename', key.id, name); }
		});
		ul.find('.delete').on('click', function() {
		  if (twofactor_webauthn_locked) {
		    rcmail.display_message(rcmail.gettext('error_locked', 'twofactor_webauthn'), 'error');
		    return false;
		  }
		  if (confirm(rcmail.gettext('confirm_delete_key', 'twofactor_webauthn', { key: (key.name ?? key.id) }))) {
		    return rcmail.command('plugin.twofactor_webauthn_delete', key.id);
		  }
		  else return false;
		});
	}
}

// --- WebAuthn browser ceremonies -------------------------------------------
// Responses are sent in the standard wire format expected by lbuchs/WebAuthn:
// binary values as base64url strings (rawId, clientDataJSON, attestationObject,
// authenticatorData, signature). Challenge and origin are verified server-side.

function twofactor_webauthn_b64u_encode(buffer) {
	var bytes = new Uint8Array(buffer);
	var binary = '';
	for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
	return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function twofactor_webauthn_b64u_decode(b64url) {
	var str = atob(b64url.replace(/-/g, '+').replace(/_/g, '/'));
	var bytes = new Uint8Array(str.length);
	for (var i = 0; i < str.length; i++) bytes[i] = str.charCodeAt(i);
	return bytes;
}

function webauthnRegister(key, callback){
	var pk = JSON.parse(key).publicKey;
	pk.challenge = twofactor_webauthn_b64u_decode(pk.challenge);
	pk.user.id = twofactor_webauthn_b64u_decode(pk.user.id);
	if (pk.excludeCredentials) {
		pk.excludeCredentials.forEach(function(cred, idx) {
			pk.excludeCredentials[idx].id = twofactor_webauthn_b64u_decode(cred.id);
		});
	}

	navigator.credentials.create({ publicKey: pk })
		.then(function(aNewCredentialInfo) {
			var info = {
				id: aNewCredentialInfo.id,
				rawId: twofactor_webauthn_b64u_encode(aNewCredentialInfo.rawId),
				type: aNewCredentialInfo.type,
				response: {
					attestationObject: twofactor_webauthn_b64u_encode(aNewCredentialInfo.response.attestationObject),
					clientDataJSON: twofactor_webauthn_b64u_encode(aNewCredentialInfo.response.clientDataJSON)
				}
			};
			callback(true, JSON.stringify(info));
		})
		.catch(function (aErr) {
			if (
				("name" in aErr) && (aErr.name == "AbortError" || aErr.name == "NS_ERROR_ABORT")
				|| aErr.name == 'NotAllowedError'
			) {
				callback(false, 'abort');
			} else {
				callback(false, aErr.toString());
			}
		});
}

function webauthnAuthenticate(key, cb){
	var pk = JSON.parse(key).publicKey;
	pk.challenge = twofactor_webauthn_b64u_decode(pk.challenge);
	if (pk.allowCredentials) {
		pk.allowCredentials.forEach(function(k, idx){
			pk.allowCredentials[idx].id = twofactor_webauthn_b64u_decode(k.id);
		});
	}

	navigator.credentials.get({ publicKey: pk })
		.then(function(aAssertion) {
			var info = {
				id: aAssertion.id,
				rawId: twofactor_webauthn_b64u_encode(aAssertion.rawId),
				type: aAssertion.type,
				response: {
					authenticatorData: twofactor_webauthn_b64u_encode(aAssertion.response.authenticatorData),
					clientDataJSON: twofactor_webauthn_b64u_encode(aAssertion.response.clientDataJSON),
					signature: twofactor_webauthn_b64u_encode(aAssertion.response.signature),
					userHandle: aAssertion.response.userHandle ? twofactor_webauthn_b64u_encode(aAssertion.response.userHandle) : null
				}
			};
			cb(true, JSON.stringify(info));
		})
		.catch(function (aErr) {
			if (("name" in aErr) && (aErr.name == "AbortError" || aErr.name == "NS_ERROR_ABORT" ||
									 aErr.name == "NotAllowedError")) {
				cb(false, 'abort');
			} else {
				cb(false, aErr.toString());
			}
		});
}
