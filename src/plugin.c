/* plugin.c: out-of-tree plugin glue. Not needed once the dissector is in epan/dissectors.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#if __has_include("config.h")  // Debian and Ubuntu do not install it
#include "config.h"
#endif

#include <epan/proto.h>
#include <wsutil/plugins.h>
#include <ws_version.h>

void proto_register_flatbuffers(void);
void proto_reg_handoff_flatbuffers(void);

WS_DLL_PUBLIC_DEF const char plugin_version[] = "0.1.0";
WS_DLL_PUBLIC_DEF const int plugin_want_major = WIRESHARK_VERSION_MAJOR;
WS_DLL_PUBLIC_DEF const int plugin_want_minor = WIRESHARK_VERSION_MINOR;

WS_DLL_PUBLIC void plugin_register(void);
WS_DLL_PUBLIC uint32_t plugin_describe(void);

void plugin_register(void)
{
    static proto_plugin plug = { proto_register_flatbuffers, proto_reg_handoff_flatbuffers };
    proto_register_plugin(&plug);
}

uint32_t plugin_describe(void)
{
    return WS_PLUGIN_DESC_DISSECTOR;
}
