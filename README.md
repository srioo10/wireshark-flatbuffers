# wireshark-flatbuffers

**Read [FlatBuffers](https://flatbuffers.dev/) messages in Wireshark.**

FlatBuffers packs data into bytes that mean nothing without its schema. Give this plugin the schema and Wireshark shows the message:

```
FlatBuffers
    Example.Monster
        pos
            x: 1.5
            y: 2
            z: -3.25
        hp: 300
        name: Orc
        color: Green (1)
        weapons [2]
            weapons
                name: Sword
                damage: 3
        ...
```

Every field is also a filter, like `fbf.Example.Monster.hp > 100`. You don't have to generate or compile anything for each schema.

## Try it

You need Linux with Wireshark 4.6, its development files, and `flatc`.

```bash
sudo dnf install wireshark-cli wireshark-devel gcc make pkgconf-pkg-config     # Fedora
git clone https://github.com/srioo10/wireshark-flatbuffers
cd wireshark-flatbuffers
make && make install

flatc --binary --schema your.fbs                                               # writes your.bfbs
tshark -o fbf.bfbs_file:your.bfbs -o fbf.udp.port:7777 -r capture.pcap -O fbf -V
```

On Ubuntu, [the packages are different](docs/details.md#building-it). In the Wireshark window, set the schema under Preferences > Protocols > FlatBuffers.

## Is it safe on strange packets?

It treats every packet and schema as hostile. The tests throw 3000 damaged messages and 60 damaged schemas at it, and it gets through all of them.

## Limits

- One schema at a time.
- On TCP, each message has to start with its size.
- Tested with `tshark` on made-up traffic. Nobody has tried it on real traffic or in the Wireshark window yet.

[Settings, internals and tests](docs/details.md) · [Wire format notes](NOTES.md)

GPL-2.0-or-later, the same as Wireshark. [Licence](LICENSE).
