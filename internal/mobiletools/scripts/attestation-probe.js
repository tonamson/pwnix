// License-audited in-repo Pwnix script (MIT); no third-party code copied.
// Observes attestation/key-attestation calls on an authorized Android package.
Java.perform(function () {
  var names = ['android.security.keystore.KeyGenParameterSpec$Builder', 'android.security.KeyPairGeneratorSpec$Builder'];
  names.forEach(function (name) {
    try {
      var cls = Java.use(name);
      send({event: 'attestation-probe', builder: name, present: true, methods: cls.class.getDeclaredMethods().length});
    } catch (err) {
      send({event: 'attestation-probe', builder: name, present: false});
    }
  });
  try {
    var Build = Java.use('android.os.Build');
    send({event: 'attestation-probe', fingerprint: String(Build.FINGERPRINT.value)});
  } catch (err) {
    send({event: 'attestation-probe', fingerprint_unavailable: true});
  }
});
