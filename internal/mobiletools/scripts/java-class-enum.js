// License-audited in-repo Pwnix script (MIT); no third-party code copied.
// Enumerates loaded Java classes for static/dynamic comparison.
Java.perform(function () {
  var classes = Java.enumerateLoadedClassesSync();
  var application = classes.filter(function (name) {
    return name.indexOf('android.') === 0 || name.indexOf('java.') === 0;
  });
  send({event: 'java-class-enum', count: application.length, classes: application.slice(0, 500)});
});
