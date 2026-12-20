// License-audited in-repo Pwnix script (MIT); no third-party code copied.
// Probes common Android root-detection checks on an authorized package.
Java.perform(function () {
  var Runtime = Java.use('java.lang.Runtime');
  Runtime.exec.overload('java.lang.String').implementation = function (cmd) {
    send({event: 'root-detection-bypass', probe: 'Runtime.exec', cmd: cmd});
    if (String(cmd).indexOf('su') !== -1 || String(cmd).indexOf('which') !== -1) {
      throw Java.use('java.io.IOException').$new('probe');
    }
    return this.exec(cmd);
  };
  try {
    var Build = Java.use('android.os.Build');
    send({event: 'root-detection-bypass', tags: String(Build.TAGS.value)});
  } catch (err) {
    send({event: 'root-detection-bypass', tags_unavailable: true});
  }
});
