# Operator-staged Windows tool binaries

pwnix-lab-wine:local fetches the pinned Mimikatz, SharpHound and Rubeus
release artifacts at image build time and verifies every archive and binary
SHA-256. To stage a verified operator-supplied replacement, place the .exe
files here together with a checksums.txt (<sha256>  <filename> lines) and
update the matching DefaultWindowsToolSpecs/WindowsRunner.Tools override
to the same verified checksum. Unverified or checksum-mismatched binaries fail
the build/run closed; nothing is executed on the host.
