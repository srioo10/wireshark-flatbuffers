# Out-of-tree build against an installed Wireshark.
# WS_INC: Wireshark headers. With wireshark-devel installed, pkg-config finds them.
# Without it, point WS_INC at an unpacked wireshark-devel RPM (see NOTES.md).
WS_INC ?= $(shell pkg-config --variable=includedir wireshark 2>/dev/null)/wireshark
WS_VER ?= $(shell tshark --version | sed -n '1s/.* \([0-9]*\.[0-9]*\)\..*/\1/p')

CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -fPIC -Wall -Wextra -Wno-unused-parameter -I$(WS_INC) $(shell pkg-config --cflags glib-2.0)
# Symbols resolve against the libwireshark already loaded by the host program.
LDFLAGS += -shared

BUILD := build
PLUGIN := $(BUILD)/plugins/$(WS_VER)/epan/fbf.so
CALLER := $(BUILD)/plugins/$(WS_VER)/epan/fbftest.so

all: $(PLUGIN) $(CALLER)

$(PLUGIN): src/plugin.c src/packet-flatbuffers.c src/flatbuffers-schema.c src/flatbuffers-schema.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(filter %.c,$^)

$(CALLER): tests/caller/fbftest.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

# Personal plugin dir; only fbf.so, the caller is test-only.
install: $(PLUGIN)
	install -D -m 755 $(PLUGIN) $(HOME)/.local/lib/wireshark/plugins/$(WS_VER)/epan/fbf.so

test: all
	tests/run_tests.sh

clean:
	rm -rf $(BUILD)

.PHONY: all install test clean
