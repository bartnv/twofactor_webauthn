if (window.rcmail) {
  rcmail.addEventListener('init', function() {
    rcmail.addEventListener('plugin.twofactor_webauthn_redirect', twofactor_webauthn_redirect);

    $('form').hide();
    $('.box-inner').append('<p id="tw_message" style="color: white; text-align: center;"></p>');
    if (rcmail.env.twofactor_webauthn_challenge) {
      $('#tw_message').html(rcmail.gettext('please_activate_key', 'twofactor_webauthn'));
      setTimeout(twofactor_webauthn_auth, 100);
    }
    else $('#tw_message').html('Error: did not received challenge from server');
    tw_timeout = setTimeout("location = './';", 60000);
  });
};

function twofactor_webauthn_auth() {
  webauthnAuthenticate(rcmail.env.twofactor_webauthn_challenge, function(success, info) {
    clearTimeout(tw_timeout);
    if (success) {
      tw_timeout = setTimeout("location = './';", 60000);
      rcmail.http_post('plugin.twofactor_webauthn_login', { response: info });
      $('#tw_message').html(rcmail.gettext('verifying_key', 'twofactor_webauthn'));
    }
    else {
      $('#tw_message').html(rcmail.gettext('authentication_cancelled', 'twofactor_webauthn'));
      tw_timeout = setTimeout("location = './';", 10000);
    }
  });
}

function twofactor_webauthn_redirect(data) {
  if (data.delay) tw_timeout = setTimeout(`location = '${data.url}';`, data.delay*1000);
  else location = data.url;
}
