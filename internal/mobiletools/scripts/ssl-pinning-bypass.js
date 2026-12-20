// License-audited in-repo Pwnix script (MIT); no third-party code copied.
// Probes TLS certificate pinning paths on an authorized Android package.
Java.perform(function () {
  var TrustManager = Java.use('javax.net.ssl.X509TrustManager');
  TrustManager.checkServerTrusted.implementation = function (chain, authType) {
    send({event: 'ssl-pinning-bypass', hook: 'X509TrustManager', authType: authType});
    return;
  };
  try {
    var Pinner = Java.use('okhttp3.CertificatePinner');
    Pinner.check.overload('java.lang.String', 'java.util.List').implementation = function (host, list) {
      send({event: 'ssl-pinning-bypass', hook: 'CertificatePinner', host: host});
    };
  } catch (err) {
    send({event: 'ssl-pinning-bypass', hook: 'CertificatePinner', unavailable: true});
  }
});
