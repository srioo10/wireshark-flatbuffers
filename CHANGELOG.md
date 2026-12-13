# Changelog

## 0.1.0 - 2026-12-13

- First prototype: decodes FlatBuffers payloads from a `.bfbs` schema loaded at run time, as an out-of-tree plugin for Wireshark 4.6.
- Builds with pkg-config against system Wireshark headers; tshark tests and fuzz checks run in CI.
