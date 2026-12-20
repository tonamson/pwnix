package mobiletools

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// FridaScript identifies a curated, embedded, license-audited Frida script.
// Arbitrary script IDs, paths and script bodies are never resolved.
type FridaScript string

const (
	FridaSSLPinning  FridaScript = "ssl-pinning-bypass"
	FridaRootBypass  FridaScript = "root-detection-bypass"
	FridaJavaEnum    FridaScript = "java-class-enum"
	FridaObjCEnum    FridaScript = "objc-class-enum"
	FridaIL2CPPEnum  FridaScript = "il2cpp-metadata-enum"
	FridaAttestation FridaScript = "attestation-probe"

	// FridaBinary is the pinned frida CLI entry point in the lazy
	// pwnix-android-tools:local image.
	FridaBinary = "/usr/local/bin/frida"
	// FridaScriptMountDir is the fixed read-only input directory for the
	// embedded script selected by allowlisted ID.
	FridaScriptMountDir = "/work/input/frida"
)

const (
	fridaScriptLicense = "MIT"
	fridaScriptNote    = "License-audited: in-repo Pwnix-authored Frida script (MIT); no third-party script copied; Frida runtime and frida-tools are wxWindows/LGPL-2.1-or-later."
)

type fridaScriptEntry struct {
	source string
	note   string
}

var fridaScriptOrder = []FridaScript{
	FridaSSLPinning,
	FridaRootBypass,
	FridaJavaEnum,
	FridaObjCEnum,
	FridaIL2CPPEnum,
	FridaAttestation,
}

var fridaScripts = map[FridaScript]fridaScriptEntry{
	FridaSSLPinning: {
		source: `// License-audited in-repo Pwnix script (MIT); no third-party code copied.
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
});`,
		note: fridaScriptNote,
	},
	FridaRootBypass: {
		source: `// License-audited in-repo Pwnix script (MIT); no third-party code copied.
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
});`,
		note: fridaScriptNote,
	},
	FridaJavaEnum: {
		source: `// License-audited in-repo Pwnix script (MIT); no third-party code copied.
// Enumerates loaded Java classes for static/dynamic comparison.
Java.perform(function () {
  var classes = Java.enumerateLoadedClassesSync();
  var application = classes.filter(function (name) {
    return name.indexOf('android.') === 0 || name.indexOf('java.') === 0;
  });
  send({event: 'java-class-enum', count: application.length, classes: application.slice(0, 500)});
});`,
		note: fridaScriptNote,
	},
	FridaObjCEnum: {
		source: `// License-audited in-repo Pwnix script (MIT); no third-party code copied.
// Enumerates loaded Objective-C classes when running on an Apple target.
if (ObjC.available) {
  var classes = Object.keys(ObjC.classes).sort();
  send({event: 'objc-class-enum', count: classes.length, classes: classes.slice(0, 500)});
} else {
  send({event: 'objc-class-enum', unavailable: true});
}`,
		note: fridaScriptNote,
	},
	FridaIL2CPPEnum: {
		source: `// License-audited in-repo Pwnix script (MIT); no third-party code copied.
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
}`,
		note: fridaScriptNote,
	},
	FridaAttestation: {
		source: `// License-audited in-repo Pwnix script (MIT); no third-party code copied.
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
});`,
		note: fridaScriptNote,
	},
}

// FridaScripts returns the curated script IDs in stable order.
func FridaScripts() []FridaScript {
	out := make([]FridaScript, len(fridaScriptOrder))
	copy(out, fridaScriptOrder)
	return out
}

// ScriptSource returns the embedded source for a curated Frida script ID. It
// reports false for unknown IDs, paths or inline script text.
func ScriptSource(id FridaScript) (string, bool) {
	entry, ok := fridaScripts[id]
	if !ok {
		return "", false
	}
	return entry.source, true
}

// ScriptSHA256 returns the lowercase hex SHA-256 of the embedded script source.
func ScriptSHA256(id FridaScript) (string, bool) {
	entry, ok := fridaScripts[id]
	if !ok {
		return "", false
	}
	sum := sha256.Sum256([]byte(entry.source))
	return hex.EncodeToString(sum[:]), true
}

// ScriptLicenseNote returns the license audit note for a curated script ID.
func ScriptLicenseNote(id FridaScript) (string, bool) {
	entry, ok := fridaScripts[id]
	if !ok {
		return "", false
	}
	return entry.note, true
}

// FridaScriptLicense returns the in-repo script license identifier.
func FridaScriptLicense() string { return fridaScriptLicense }

// ResolveFridaAction builds fixed Frida CLI argv for an allowlisted script ID.
// The script path is derived from the curated ID only; arbitrary script text,
// script paths, extra flags and shell metacharacters are denied.
func ResolveFridaAction(script FridaScript, args map[string]any) ([]string, error) {
	if _, ok := fridaScripts[script]; !ok {
		return nil, denied("Frida script %q is not in the curated allowlist", script)
	}
	if args == nil {
		args = map[string]any{}
	}
	if err := rejectUnknownArgs(args, map[string]bool{
		"serial": true, "package_id": true, "duration_s": true,
	}); err != nil {
		return nil, err
	}
	serial, err := requireStringArg(args, "serial")
	if err != nil {
		return nil, err
	}
	if serial, err = validateAndroidSerial(serial); err != nil {
		return nil, err
	}
	pkg, err := packageArg(args)
	if err != nil {
		return nil, err
	}
	duration := 10
	if n, present, err := intArg(args, "duration_s"); err != nil {
		return nil, err
	} else if present {
		if n < 1 || n > 60 {
			return nil, denied("duration_s must be between 1 and 60")
		}
		duration = n
	}
	if strings.ContainsAny(string(script), "/\\") {
		return nil, denied("Frida script ID %q is invalid", script)
	}
	scriptPath := fmt.Sprintf("%s/%s.js", FridaScriptMountDir, script)
	return []string{
		FridaBinary, "-D", serial, "-f", pkg,
		"-l", scriptPath, "--no-pause", "-q", "-t", fmt.Sprintf("%d", duration),
	}, nil
}
