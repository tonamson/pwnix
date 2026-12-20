// License-audited in-repo Pwnix script (MIT); no third-party code copied.
// Probes Unity IL2CPP metadata availability without memory modification.
var il2cpp = null;
try {
  il2cpp = Process.getModuleByName('libil2cpp.so');
} catch (err) {
  il2cpp = null;
}
if (il2cpp === null) {
  send({event: 'il2cpp-metadata-enum', unavailable: true});
} else {
  var exports = il2cpp.enumerateExports().filter(function (entry) {
    return entry.name.indexOf('il2cpp_') === 0;
  }).map(function (entry) { return entry.name; });
  send({event: 'il2cpp-metadata-enum', module: il2cpp.name, exports: exports.slice(0, 500)});
}
