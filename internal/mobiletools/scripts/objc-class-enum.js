// License-audited in-repo Pwnix script (MIT); no third-party code copied.
// Enumerates loaded Objective-C classes when running on an Apple target.
if (ObjC.available) {
  var classes = Object.keys(ObjC.classes).sort();
  send({event: 'objc-class-enum', count: classes.length, classes: classes.slice(0, 500)});
} else {
  send({event: 'objc-class-enum', unavailable: true});
}
