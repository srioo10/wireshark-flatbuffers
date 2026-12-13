# FlatBuffers dissector notes

A Wireshark dissector that decodes FlatBuffers payloads. It reads the schema at run time from a `.bfbs` file, the binary schema that `flatc --binary --schema` writes. You don't generate any code per schema.

This is a local prototype. It builds as an out-of-tree C plugin against the Wireshark 4.6 that Fedora ships. The code is laid out so it can move into `epan/dissectors` later.

## Build and test

```
make WS_INC=/path/to/include/wireshark      # or plain `make` with wireshark-devel installed
FLATC=/path/to/flatc make test
```

`wireshark-devel` was not installed on this laptop. To get the headers without installing a system package, I unpacked the RPM into a scratch folder:

```
dnf download wireshark-devel-$(rpm -q --qf '%{VERSION}-%{RELEASE}' wireshark-cli)
rpm2cpio wireshark-devel-*.x86_64.rpm | cpio -idm
make WS_INC=$PWD/usr/include/wireshark
```

The plugin does not link against libwireshark. Its symbols resolve when tshark or Wireshark loads it. To use it day to day, run `make install` (it copies `fbf.so` to `~/.local/lib/wireshark/plugins/4.6/epan/`). Then set the `fbf.bfbs_file` preference and a UDP port (Decode As, or `-o fbf.udp.port:7777`).

The tests point `WIRESHARK_PLUGIN_DIR` and `WIRESHARK_CONFIG_DIR` at the build folder. Your own Wireshark setup is never touched.

## The wire format in short

All numbers are little endian.

- The buffer starts with a `uoffset` (u32) to the root table. If the schema has a `file_identifier`, bytes 4 to 8 hold those 4 characters.
- A `uoffset` is relative to where it is stored and always points forward.
- A table starts with an `soffset` (i32). The vtable lives at `table_start - soffset`, so it can sit before or after the table. Writers share one vtable between tables that have the same layout.
- A vtable is a list of u16 values: vtable size, table size, then one entry per field id. The entry is the field's byte offset inside the table, and 0 means the field is absent (it takes its default). Field id `n` sits at vtable byte `4 + 2n`. That number is what the schema stores as `Field.offset`.
- Scalars and structs sit inline in the table. Strings, vectors and sub-tables are a `uoffset` to somewhere later in the buffer.
- A string is a u32 length, the bytes, then a 0.
- A vector is a u32 count, then the elements. Scalars and structs are inline, while strings and tables are `uoffset`s.
- A struct is fixed size with fixed field offsets. It has no vtable.
- A union field `x` is two fields: a hidden `x_type` (u8, one id lower) and `x`, a `uoffset` to a table.

The `.bfbs` is itself a FlatBuffer, with `reflection/reflection.fbs` as its schema. So the same bounded reader walks both the schema file and the packets.

## How the dissector walks a buffer

1. When `fbf.bfbs_file` changes, `load_schema` reads the file. `fbs_schema_load` (in `flatbuffers-schema.c`) turns it into plain C arrays of objects, fields and enums. It checks every type index, every struct field layout and every vtable offset at load time. A bad schema is rejected as a whole, and Wireshark shows a failure message.
2. It registers one filter field per table and per field, as `fbf.<namespace>.<Table>` and `fbf.<namespace>.<Table>.<field>`. It also adds the fixed fields `fbf.raw`, `fbf.root_offset` and `fbf.file_identifier`. The old fields are deregistered first, the same way `packet-protobuf.c` does it.
3. Picking the root type, first match wins:
   - the `data` pointer from a calling dissector, as a type name string (`call_dissector_with_data(find_dissector("fbf"), ..., "Example.Weapon")`)
   - the `fbf.root_type` preference
   - the schema's `root_type`, but only if the buffer's file identifier matches the schema. If it doesn't match, you get an expert warning and `fbf.raw`.
4. `walk_table` opens the table and checks the vtable. Then it goes through the fields in wire order. `walk_value`, `walk_vector`, `walk_struct` and `walk_union` add one tree item per value at its real byte range, so clicking a field highlights its bytes.

Safety rules. The payload is untrusted and so is the schema.

- Every read goes through `fb_u8/16/32/64`, which check bounds first. The offset math is done in 64 bits, so a u32 offset cannot wrap back to an earlier byte.
- A `uoffset` of 0 is rejected because it would point at itself.
- Nesting stops at 32 levels (`fbf.too_deep`). Tables already on the current path are tracked, and a repeat raises `fbf.loop`. Forward-only offsets make a real cycle impossible, so this check is a backstop.
- A buffer can point many vector entries at the same subtree. A naive walker then does exponential work on a few hundred bytes. The walker stops at 10000 items per buffer (`fbf.too_many_items`).
- Every failure becomes expert info. The rest of the buffer still decodes. The tests check that no Wireshark exception (`_ws.malformed`) fires, even on 2000 randomly mutated buffers and 60 mutated schemas.

## What works

- Tables via vtables, all scalar types, strings, structs (nested too), and fixed arrays inside structs.
- Vectors of scalars, strings, structs and tables. `[ubyte]` and `[byte]` show as a single bytes field.
- Nested tables, including recursive ones like `boss: Monster`.
- Enums show by name, and filters accept the name (`fbf.Example.Monster.color == "Green"`).
- Unions whose member is a table.
- A UDP port preference, the `fbf` dissector handle with a root type passed as `data`, and the `fbf.raw` fallback.

## What's missing

- `.fbs` text schemas. Reading them needs a parser for the FlatBuffers grammar, probably with Lemon like other Wireshark grammars. That is the next phase. For now you run `flatc --binary --schema` yourself.
- Absent fields are not shown with their default values. Protobuf has an `add_default_value` preference for this.
- Vectors of unions, unions of strings or structs, 64-bit vectors and offsets (`Vector64`, `offset64`), and size-prefixed buffers.
- Enums with 64-bit underlying types show as plain numbers. They need `val64_string`.
- Fields that a newer writer added (vtable longer than the schema knows) are skipped silently.
- Alignment is not checked. Misaligned data still decodes.
- Only one schema at a time.
- No TCP framing. Each UDP payload must be exactly one buffer.
- Only tested with tshark 4.6.10 on Fedora 44. I have not opened it in the Wireshark GUI.

## Open questions for Wireshark maintainers

- Should this be built in (`epan/dissectors/packet-flatbuffers.c`) or stay a plugin? Protobuf is built in.
- Protobuf uses a UAT for search paths and for port-to-type maps. Is one `.bfbs` file preference plus a root type preference enough to start? Or do you want a UAT of (schema file, root type, port) from the start?
- How should a caller name the root type? Right now it passes a plain C string as `data`, like gRPC does for protobuf. A string dissector table keyed by file identifier would let protocols register types without code.
- Is `fbf.` a good prefix? Protobuf uses `pbf.` and `pbm.`. A table named `raw` with no namespace would collide with `fbf.raw`.
- The fields are registered when the preference is applied, not lazily on the first packet like protobuf does. Is that fine for startup time with big schemas?
- Would it be better to read `.fbs` text through the FlatBuffers library (C++)? That avoids a second grammar, but it adds a dependency Wireshark does not have. A Lemon grammar avoids the dependency.
- Does a fuzz target belong in `fuzz/` for this, the way other dissectors have one?

## Background

- google/flatbuffers#153 (2015) and #8333 (2024) ask for a Wireshark dissector. Both closed without one.
- google/flatbuffers PR #8576 by jtdavis777 generated one Lua dissector per schema from `flatc`. aardappel worried about code duplicated next to the Lua generator, and about slow reflection. The author answered that the generated Lua has fixed offsets and does not reflect at run time. The PR closed unmerged.
- Wireshark issue #19890 asks for FlatBuffers support.
- This prototype takes a different path. It adds nothing to flatc, and it follows the run-time schema model of Wireshark's protobuf dissector. The cost is a reflection walk per packet in C, which stays small next to the rest of dissection. I have not measured it yet.
