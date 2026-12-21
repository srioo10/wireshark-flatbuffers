# Changelog

## 0.2.0 - 2026-12-22

- TCP: buffers with a size prefix are put back together from the stream, whatever way it was cut up. `size_prefixed` does the same for UDP.
- `show_defaults` shows the fields a sender left out because they had their default value, so filters can match them.
- Vectors of unions and unions that hold strings are decoded.
- A payload under 4 bytes no longer throws an exception when the schema has no file identifier.

## 0.1.0 - 2026-12-13

- First prototype: decodes FlatBuffers payloads from a `.bfbs` schema loaded at run time, as an out-of-tree plugin for Wireshark 4.6.
- Builds with pkg-config against system Wireshark headers; tshark tests and fuzz checks run in CI.
