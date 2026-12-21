# wireshark-flatbuffers

[![test](https://github.com/srioo10/wireshark-flatbuffers/actions/workflows/test.yml/badge.svg)](https://github.com/srioo10/wireshark-flatbuffers/actions/workflows/test.yml)

A Wireshark dissector for [FlatBuffers](https://flatbuffers.dev/) payloads. You give it the binary schema (`.bfbs`) that `flatc` writes, and it decodes every table, field, vector and union in the packet tree. It reads the schema at run time, the way Wireshark's protobuf dissector does, so you don't generate code per schema.

## Demo

`tests/monster.json` encoded with `flatc` and sent as one UDP payload, then decoded with `tshark -O fbf -V`:

```
FlatBuffers
    Root offset: 52
    File identifier: MONS
    Example.Monster
        pos
            x: 1.5
            y: 2
            z: -3.25
        hp: 300
        name: Orc
        inventory: 00010203ff
        color: Green (1)
        weapons [2]
            weapons
                name: Sword
                damage: 3
            weapons
                name: Axe
                damage: 5
        equipped_type: Weapon (1)
        equipped
            name: Bow
            damage: 7
        ...
```

Every field is also a display filter, for example `fbf.Example.Monster.hp > 100` or `fbf.Example.Monster.color == "Green"`.

## Install

The plugin builds out of tree against an installed Wireshark 4.6 on Linux. You need the Wireshark development headers, a C compiler, `make` and `pkg-config`.

```bash
# Fedora
sudo dnf install wireshark-cli wireshark-devel gcc make pkgconf-pkg-config
# Ubuntu/Debian (Wireshark 4.6 from the wireshark-dev PPA)
sudo add-apt-repository ppa:wireshark-dev/stable
sudo apt install tshark libwireshark-dev gcc make pkg-config

git clone https://github.com/srioo10/wireshark-flatbuffers && cd wireshark-flatbuffers
make
make install      # copies fbf.so to ~/.local/lib/wireshark/plugins/4.6/epan/
```

The plugin is built for the exact Wireshark minor version you build it against. After a Wireshark upgrade to a new minor version, rebuild and reinstall. If your headers are not where pkg-config looks, pass them in: `make WS_INC=/path/to/include/wireshark`.

## Quick start

```bash
flatc --binary --schema tests/monster.fbs         # writes monster.bfbs
tshark -o fbf.bfbs_file:monster.bfbs -o fbf.udp.port:7777 -r capture.pcap -O fbf -V
```

In the Wireshark GUI, set the schema under Preferences > Protocols > FlatBuffers, then use Decode As on the UDP port.

## Usage

| Preference | What it does |
|---|---|
| `fbf.bfbs_file` | Path to the `.bfbs` schema. `.fbs` text schemas are not read yet; convert them with `flatc --binary --schema`. |
| `fbf.root_type` | Table to decode the buffer as, such as `Example.Weapon`. Empty means the schema's `root_type`, used only when the buffer's file identifier matches. |
| `fbf.udp.port` | UDP port(s) that carry one FlatBuffer per datagram. |
| `fbf.tcp.port` | TCP port(s) that carry size-prefixed FlatBuffers. They are put back together however the stream was cut up. |
| `fbf.size_prefixed` | UDP buffers start with their size too. |
| `fbf.show_defaults` | Also show the fields that were not sent. FlatBuffers leaves out any value equal to its default, so without this `mana == 150` finds nothing when 150 is the default. |

Another dissector can hand a payload to the `fbf` handle and pass the root type name as `data`: `call_dissector_with_data(find_dissector("fbf"), tvb, pinfo, tree, "Example.Weapon")`.

## How it works

When the schema preference changes, the plugin reads the `.bfbs` (itself a FlatBuffer), checks every type index, struct layout and vtable offset, and registers one filter field per table and field. For each packet it walks the root table through its vtable and adds one tree item per value at its real byte range, so clicking a field highlights its bytes.

Packets and schemas are both treated as untrusted. Every read is bounds-checked, nesting stops at 32 levels, and a buffer stops after 10000 items so shared subtrees cannot blow up the walk. Every problem becomes expert info and the rest of the buffer still decodes. [NOTES.md](NOTES.md) has the wire format, the walk in detail and open questions for Wireshark maintainers.

## Tests

```bash
make test         # needs tshark, flatc and python3 with scapy
```

`tests/run_tests.sh` encodes the fixtures with `flatc`, wraps them in pcaps, runs `tshark` with the freshly built plugin and checks its output: 68 checks, including 3000 randomly mutated buffers, a TCP stream cut up at bad places, 60 mutated schemas, a schema whose struct holds itself, and a packet built to multiply warnings, that must not raise a Wireshark exception. The tests use their own plugin and config folders, so your own Wireshark setup is not touched. CI runs them on Ubuntu on every push.

## Limits

- `.fbs` text schemas are not read. Run `flatc --binary --schema` first.
- Not supported yet: 64-bit vectors and offsets, enums with 64-bit underlying types (shown as plain numbers).
- One schema at a time. On UDP, one buffer per datagram. On TCP, every buffer needs a size prefix (`FinishSizePrefixed`), and sizes above 16 MB count as garbage.
- Tested with tshark 4.6 on Ubuntu; the first version also on Fedora 44. Not tried in the Wireshark GUI, on Windows or on macOS.

## Status

Prototype, version 0.2.0. It decodes the test schemas correctly and survives the fuzz checks, but nobody has used it on real traffic yet. The longer-term aim is to propose it for `epan/dissectors` upstream.

## Licence

GPL-2.0-or-later, the same as Wireshark. See [LICENSE](LICENSE).
