/* Test-only plugin: a stand-in "other dissector" that hands its UDP payload
 * to the fbf dissector with an explicit root type, the way grpc calls protobuf.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#if __has_include("config.h")  // Debian and Ubuntu do not install it
#include "config.h"
#endif

#include <epan/packet.h>
#include <wsutil/plugins.h>
#include <ws_version.h>

WS_DLL_PUBLIC_DEF const char plugin_version[] = "0.0.1";
WS_DLL_PUBLIC_DEF const int plugin_want_major = WIRESHARK_VERSION_MAJOR;
WS_DLL_PUBLIC_DEF const int plugin_want_minor = WIRESHARK_VERSION_MINOR;
WS_DLL_PUBLIC void plugin_register(void);
WS_DLL_PUBLIC uint32_t plugin_describe(void);

static int proto_fbftest;
static dissector_handle_t fbf;

static int dissect_fbftest(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    return call_dissector_with_data(fbf, tvb, pinfo, tree, (void *)"Example.Weapon");
}

static void reg(void)
{
    proto_fbftest = proto_register_protocol("FlatBuffers caller test", "FBFTEST", "fbftest");
}

static void handoff(void)
{
    fbf = find_dissector_add_dependency("fbf", proto_fbftest);
    dissector_add_uint("udp.port", 7778,
                       create_dissector_handle(dissect_fbftest, proto_fbftest));
}

void plugin_register(void)
{
    static proto_plugin plug = { reg, handoff };
    proto_register_plugin(&plug);
}

uint32_t plugin_describe(void)
{
    return WS_PLUGIN_DESC_DISSECTOR;
}
