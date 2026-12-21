/* packet-flatbuffers.c
 * Routines for FlatBuffers dissection, driven by a binary schema (.bfbs)
 * loaded at run time. Modelled on packet-protobuf.c.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#if __has_include("config.h")  // Debian and Ubuntu do not install it
#include "config.h"
#endif

#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/expert.h>
#include <epan/dissectors/packet-tcp.h>
#include <wsutil/file_util.h>
#include <wsutil/report_message.h>

#include "flatbuffers-schema.h"

void proto_register_flatbuffers(void);
void proto_reg_handoff_flatbuffers(void);

#define FBF_MAX_DEPTH 32        /* nested tables/structs */
#define FBF_MAX_ITEMS 10000     /* tree items per buffer; stops shared-subtree blowups */

static int proto_fbf;
static int hf_fbf_raw;
static int hf_fbf_root_offset;
static int hf_fbf_file_ident;
static int hf_fbf_size;

static int ett_fbf;
static int ett_fbf_table;
static int ett_fbf_vector;

static expert_field ei_fbf_bad_offset;
static expert_field ei_fbf_bad_vtable;
static expert_field ei_fbf_depth;
static expert_field ei_fbf_loop;
static expert_field ei_fbf_items;
static expert_field ei_fbf_no_schema;
static expert_field ei_fbf_ident;
static expert_field ei_fbf_unsupported;

static dissector_handle_t fbf_handle;
static dissector_handle_t fbf_tcp_handle;

static const char *pref_bfbs_path = "";
static const char *pref_root_type = "";
static bool pref_defaults;
static bool pref_prefixed;

static char *loaded_path;           /* path the current schema came from */
static fbs_schema *schema;
static hf_register_info *dynamic_hf;
static unsigned dynamic_hf_size;

/* ---- run-time filter fields, one per schema table/struct and field ---- */

static enum ftenum ft_for_base(uint8_t base)
{
    switch (base) {
    case FBS_BOOL:   return FT_BOOLEAN;
    case FBS_BYTE:   return FT_INT8;
    case FBS_UTYPE:
    case FBS_UBYTE:  return FT_UINT8;
    case FBS_SHORT:  return FT_INT16;
    case FBS_USHORT: return FT_UINT16;
    case FBS_INT:    return FT_INT32;
    case FBS_UINT:   return FT_UINT32;
    case FBS_LONG:   return FT_INT64;
    case FBS_ULONG:  return FT_UINT64;
    case FBS_FLOAT:  return FT_FLOAT;
    case FBS_DOUBLE: return FT_DOUBLE;
    case FBS_STRING: return FT_STRING;
    default:         return FT_NONE;    /* tables, structs, unions: subtree only */
    }
}

/* [byte] and [ubyte] without an enum are blobs; one item beats N items. */
static bool is_blob(const fbs_type *ty)
{
    return (ty->base == FBS_VECTOR || ty->base == FBS_ARRAY) &&
           (ty->element == FBS_UBYTE || ty->element == FBS_BYTE) && ty->index < 0;
}

/* Wireshark asserts on bad abbrev characters, and the schema is untrusted. */
static char *make_abbrev(const char *obj, const char *field)
{
    char *a = field ? g_strdup_printf("fbf.%s.%s", obj, field) : g_strdup_printf("fbf.%s", obj);
    for (char *c = a; *c; c++)
        if (!g_ascii_isalnum(*c) && *c != '_' && *c != '-' && *c != '.') *c = '_';
    return a;
}

static value_string *enum_vals(const fbs_enum *e)
{
    value_string *vs = g_new0(value_string, e->nvals + 1);
    for (unsigned i = 0; i < e->nvals; i++) {
        vs[i].value = (uint32_t)e->vals[i].value;
        vs[i].strptr = g_strdup(e->vals[i].name);
    }
    return vs;
}

static void fill_hf(hf_register_info *hf, int *p_id, const char *name, char *abbrev, const fbs_type *ty)
{
    uint8_t base = (ty->base == FBS_VECTOR || ty->base == FBS_ARRAY) ? ty->element : ty->base;
    enum ftenum ft = is_blob(ty) ? FT_BYTES : ft_for_base(base);

    hf->p_id = p_id;
    hf->hfinfo.name = g_strdup(name);
    hf->hfinfo.abbrev = abbrev;
    hf->hfinfo.type = ft;
    hf->hfinfo.display = FT_IS_INTEGER(ft) ? BASE_DEC : BASE_NONE;
    /* shortcut: 64-bit enums show as plain numbers, they need val64_string */
    if (ty->index >= 0 && fbs_scalar_size(base) && fbs_scalar_size(base) <= 4 && ft != FT_BOOLEAN && ft != FT_FLOAT)
        hf->hfinfo.strings = enum_vals(&schema->enums[ty->index]);
    HFILL_INIT(*hf);
}

static void deregister_fields(void)
{
    if (!dynamic_hf) return;
    for (unsigned i = 0; i < dynamic_hf_size; i++)
        proto_deregister_field(proto_fbf, *dynamic_hf[i].p_id);  /* frees name, abbrev, strings */
    proto_add_deregistered_data(dynamic_hf);
    dynamic_hf = NULL;
    dynamic_hf_size = 0;
}

static void register_fields(void)
{
    static const fbs_type none = { FBS_OBJ, 0, -1, 0 };
    unsigned n = 0;

    for (unsigned i = 0; i < schema->nobjects; i++) n += 1 + schema->objects[i].nfields;
    dynamic_hf = g_new0(hf_register_info, n);
    dynamic_hf_size = n;

    n = 0;
    for (unsigned i = 0; i < schema->nobjects; i++) {
        fbs_object *o = &schema->objects[i];
        fill_hf(&dynamic_hf[n++], &o->hf, o->name, make_abbrev(o->name, NULL), &none);
        for (unsigned j = 0; j < o->nfields; j++) {
            fbs_field *f = &o->fields[j];
            fill_hf(&dynamic_hf[n++], &f->hf, f->name, make_abbrev(o->name, f->name), &f->type);
        }
    }
    proto_register_field_array(proto_fbf, dynamic_hf, dynamic_hf_size);
}

static void load_schema(void)
{
    char *err = NULL;
    char *data = NULL;
    size_t len = 0;
    GError *gerr = NULL;

    if (g_strcmp0(loaded_path, pref_bfbs_path) == 0) return;
    deregister_fields();
    fbs_schema_free(schema);
    schema = NULL;
    g_free(loaded_path);
    loaded_path = g_strdup(pref_bfbs_path);
    if (!pref_bfbs_path || !*pref_bfbs_path) return;

    if (!g_file_get_contents(pref_bfbs_path, &data, &len, &gerr)) {
        report_failure("FlatBuffers: cannot read %s: %s", pref_bfbs_path, gerr->message);
        g_error_free(gerr);
        return;
    }
    schema = fbs_schema_load((const uint8_t *)data, len, &err);
    g_free(data);
    if (!schema) {
        report_failure("FlatBuffers: %s is not a usable .bfbs: %s", pref_bfbs_path, err);
        g_free(err);
        return;
    }
    register_fields();
}

/* ---- the walk ---- */

typedef struct {
    fb_buf b;
    tvbuff_t *tvb;
    packet_info *pinfo;
    unsigned depth;
    uint32_t path[FBF_MAX_DEPTH];   /* tables on the current path, for loop detection */
    unsigned items;
} walk_t;

static void walk_table(walk_t *w, proto_tree *tree, const fbs_object *o, uint32_t pos, int hf);

static bool budget(walk_t *w, proto_tree *tree, uint32_t pos)
{
    if (w->items < FBF_MAX_ITEMS) return w->items++, true;
    if (w->items == FBF_MAX_ITEMS) {   /* stops counting here, so it cannot wrap */
        w->items++;
        proto_tree_add_expert(tree, w->pinfo, &ei_fbf_items, w->tvb, pos, 0);
    }
    return false;
}

static proto_item *add(walk_t *w, proto_tree *tree, int hf, uint32_t pos, uint32_t len, unsigned enc)
{
    return budget(w, tree, pos) ? proto_tree_add_item(tree, hf, w->tvb, pos, len, enc) : NULL;
}

static void bad(walk_t *w, proto_tree *tree, fb_res r, uint32_t pos, const char *what)
{
    if (!budget(w, tree, pos)) return;   /* warnings count too, or shared offsets make millions */
    proto_tree_add_expert_format(tree, w->pinfo, r == FB_BAD_VTABLE ? &ei_fbf_bad_vtable : &ei_fbf_bad_offset,
                                 w->tvb, pos, 0, "%s at offset %u", what, pos);
}

static bool enter(walk_t *w, proto_tree *tree, uint32_t pos, bool is_table)
{
    if (w->depth >= FBF_MAX_DEPTH) {
        if (budget(w, tree, pos)) proto_tree_add_expert(tree, w->pinfo, &ei_fbf_depth, w->tvb, pos, 0);
        return false;
    }
    for (unsigned i = 0; is_table && i < w->depth; i++)
        if (w->path[i] == pos) {
            if (budget(w, tree, pos)) proto_tree_add_expert_format(tree, w->pinfo, &ei_fbf_loop, w->tvb, pos, 0,
                                         "Table at offset %u contains itself", pos);
            return false;
        }
    w->path[w->depth++] = is_table ? pos : UINT32_MAX;
    return true;
}

static void walk_struct(walk_t *w, proto_tree *tree, const fbs_object *o, uint32_t pos, int hf)
{
    if (!enter(w, tree, pos, false)) return;
    proto_item *ti = add(w, tree, hf, pos, o->bytesize, ENC_NA);
    proto_tree *st = proto_item_add_subtree(ti, ett_fbf_table);

    /* loader checked every field fits in bytesize, caller checked bytesize fits */
    for (unsigned i = 0; i < o->nfields && w->items <= FBF_MAX_ITEMS; i++) {
        const fbs_field *f = &o->fields[i];
        uint32_t fpos = pos + f->offset;
        uint8_t base = f->type.base == FBS_ARRAY ? f->type.element : f->type.base;
        unsigned esize = fbs_inline_size(schema, base, f->type.index);
        unsigned count = f->type.base == FBS_ARRAY ? f->type.fixed_length : 1;

        if (is_blob(&f->type)) {
            add(w, st, f->hf, fpos, count, ENC_NA);
            continue;
        }
        for (unsigned k = 0; k < count && w->items <= FBF_MAX_ITEMS; k++) {
            if (base == FBS_OBJ)
                walk_struct(w, st, &schema->objects[f->type.index], fpos + k * esize, f->hf);
            else
                add(w, st, f->hf, fpos + k * esize, esize, ENC_LITTLE_ENDIAN);
        }
    }
    w->depth--;
}

/* One value of type (base, index) whose inline slot is at pos. */
static void walk_value(walk_t *w, proto_tree *tree, uint8_t base, int32_t index, int hf, uint32_t pos)
{
    uint32_t start, len, tgt;
    fb_res r;

    if (fbs_scalar_size(base)) {
        add(w, tree, hf, pos, fbs_scalar_size(base), ENC_LITTLE_ENDIAN);
    } else if (base == FBS_STRING) {
        if ((r = fb_string(&w->b, pos, &start, &len)) != FB_PRESENT) bad(w, tree, r, pos, "Bad string");
        else add(w, tree, hf, start, len, ENC_UTF_8);
    } else if (base == FBS_OBJ && schema->objects[index].is_struct) {
        walk_struct(w, tree, &schema->objects[index], pos, hf);
    } else if (base == FBS_OBJ) {
        if ((r = fb_deref(&w->b, pos, &tgt)) != FB_PRESENT) bad(w, tree, r, pos, "Bad table offset");
        else walk_table(w, tree, &schema->objects[index], tgt, hf);
    } else {
        if (budget(w, tree, pos)) proto_tree_add_expert(tree, w->pinfo, &ei_fbf_unsupported, w->tvb, pos, 4);
    }
}

static void walk_union(walk_t *w, proto_tree *tree, const fbs_field *f, uint8_t type, uint32_t pos);

static void walk_vector(walk_t *w, proto_tree *tree, const fb_table *t, const fbs_field *f, uint32_t pos)
{
    uint8_t e = f->type.element;
    uint32_t esize = fbs_inline_size(schema, e, f->type.index);
    uint32_t start, count;
    fb_res r;

    uint32_t tpos, types = 0, ntypes = 0;

    /* the types of the members are in a vector of their own, one vtable slot before */
    if (e == FBS_UNION && f->offset >= 6 && fb_slot(&w->b, t, f->offset - 2, 4, &tpos) == FB_PRESENT &&
        fb_vector(&w->b, tpos, 1, &types, &ntypes) != FB_PRESENT)
        ntypes = 0;
    if ((r = fb_vector(&w->b, pos, esize, &start, &count)) != FB_PRESENT) {
        bad(w, tree, r, pos, "Bad vector");
        return;
    }
    if (is_blob(&f->type)) {
        add(w, tree, f->hf, start, count, ENC_NA);
        return;
    }
    if (!budget(w, tree, pos)) return;
    proto_tree *vt = proto_tree_add_subtree_format(tree, w->tvb, start - 4, 4 + count * esize,
                                                   ett_fbf_vector, NULL, "%s [%u]", f->name, count);
    for (uint32_t i = 0; i < count && w->items <= FBF_MAX_ITEMS; i++)
        if (e == FBS_UNION) {
            uint8_t type = 0;
            if (i < ntypes) fb_u8(&w->b, types + i, &type);
            walk_union(w, vt, f, type, start + i * esize);
        } else
            walk_value(w, vt, e, f->type.index, f->hf, start + i * esize);
}

/* A union value: type says which member it is, and its offset is at pos. */
static void walk_union(walk_t *w, proto_tree *tree, const fbs_field *f, uint8_t type, uint32_t pos)
{
    const fbs_enumval *ev = fbs_enum_find(&schema->enums[f->type.index], type);
    uint32_t start, len;
    fb_res r;

    if (ev && ev->union_type.base == FBS_STRING) {
        if ((r = fb_string(&w->b, pos, &start, &len)) != FB_PRESENT) bad(w, tree, r, pos, "Bad string");
        else if (budget(w, tree, pos))
            proto_tree_add_none_format(tree, f->hf, w->tvb, start, len, "%s: %s", f->name,
                                       tvb_get_string_enc(w->pinfo->pool, w->tvb, start, len, ENC_UTF_8));
        return;
    }
    if (!ev || ev->union_type.base != FBS_OBJ) {
        if (!budget(w, tree, pos)) return;
        proto_tree_add_expert_format(tree, w->pinfo, &ei_fbf_unsupported, w->tvb, pos, 4,
                                     "Union %s: type %u not decodable", f->name, type);
        return;
    }
    const fbs_object *o = &schema->objects[ev->union_type.index];
    if (o->is_struct) {   /* a struct in a union sits behind an offset, unlike a struct field */
        uint32_t tgt;
        r = fb_deref(&w->b, pos, &tgt);
        if (r == FB_PRESENT && (uint64_t)tgt + o->bytesize > w->b.len) r = FB_BAD_OFFSET;
        if (r != FB_PRESENT) bad(w, tree, r, pos, "Bad struct offset");
        else walk_struct(w, tree, o, tgt, f->hf);
        return;
    }
    walk_value(w, tree, FBS_OBJ, ev->union_type.index, f->hf, pos);
}

/* A field the sender left out. FlatBuffers never sends a value that equals the default, so this is what the receiver reads. */
static void add_default(walk_t *w, proto_tree *tree, const fbs_field *f, uint32_t pos)
{
    proto_item *ti;

    if (!fbs_scalar_size(f->type.base) || f->type.base == FBS_UTYPE || f->optional || !budget(w, tree, pos)) return;
    switch (ft_for_base(f->type.base)) {
    case FT_BOOLEAN: ti = proto_tree_add_boolean(tree, f->hf, w->tvb, pos, 0, f->def_int != 0); break;
    case FT_INT8: case FT_INT16: case FT_INT32: ti = proto_tree_add_int(tree, f->hf, w->tvb, pos, 0, (int32_t)f->def_int); break;
    case FT_INT64: ti = proto_tree_add_int64(tree, f->hf, w->tvb, pos, 0, f->def_int); break;
    case FT_UINT64: ti = proto_tree_add_uint64(tree, f->hf, w->tvb, pos, 0, (uint64_t)f->def_int); break;
    case FT_FLOAT: ti = proto_tree_add_float(tree, f->hf, w->tvb, pos, 0, (float)f->def_real); break;
    case FT_DOUBLE: ti = proto_tree_add_double(tree, f->hf, w->tvb, pos, 0, f->def_real); break;
    default: ti = proto_tree_add_uint(tree, f->hf, w->tvb, pos, 0, (uint32_t)f->def_int); break;
    }
    proto_item_append_text(ti, " (default, not sent)");
    proto_item_set_generated(ti);
}

static void walk_table(walk_t *w, proto_tree *tree, const fbs_object *o, uint32_t pos, int hf)
{
    fb_table t;
    fb_res r;

    if (!enter(w, tree, pos, true)) return;
    if ((r = fb_table_open(&w->b, pos, &t)) != FB_PRESENT) {
        bad(w, tree, r, pos, "Bad table");
        w->depth--;
        return;
    }
    proto_item *ti = add(w, tree, hf, pos, t.objlen, ENC_NA);
    proto_tree *tt = proto_item_add_subtree(ti, ett_fbf_table);

    for (unsigned i = 0; i < o->nfields && w->items <= FBF_MAX_ITEMS; i++) {
        const fbs_field *f = &o->fields[i];
        uint32_t fpos;
        r = fb_slot(&w->b, &t, f->offset, fbs_inline_size(schema, f->type.base, f->type.index), &fpos);
        if (r == FB_ABSENT) {
            if (pref_defaults) add_default(w, tt, f, pos);
            continue;
        }
        if (r < 0) {
            bad(w, tt, r, pos, "Field outside its table");
            continue;
        }
        if (f->type.base == FBS_VECTOR) walk_vector(w, tt, &t, f, fpos);
        else if (f->type.base == FBS_UNION) {
            uint32_t tpos;
            uint8_t type = 0;
            /* the hidden <name>_type field sits in the vtable slot just before */
            if (f->offset >= 6 && fb_slot(&w->b, &t, f->offset - 2, 1, &tpos) == FB_PRESENT) fb_u8(&w->b, tpos, &type);
            walk_union(w, tt, f, type, fpos);
        }
        else walk_value(w, tt, f->type.base, f->type.index, f->hf, fpos);
    }
    w->depth--;
}

/* One buffer. root_type, if given, wins over the preference and the schema. */
static int dissect_buffer(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, const char *root_type, bool prefixed)
{
    unsigned whole = tvb_captured_length(tvb), len;
    const char *want = root_type ? root_type : (*pref_root_type ? pref_root_type : NULL);
    int root = -1;
    uint32_t tpos;
    fb_res r;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "FlatBuffers");
    col_clear(pinfo->cinfo, COL_INFO);
    proto_item *ti = proto_tree_add_item(tree, proto_fbf, tvb, 0, -1, ENC_NA);
    proto_tree *ft = proto_item_add_subtree(ti, ett_fbf);

    if (prefixed && whole >= 4) {   /* flatbuffers' own size prefix: every offset counts from after it */
        uint32_t size;
        proto_item *si = proto_tree_add_item_ret_uint(ft, hf_fbf_size, tvb, 0, 4, ENC_LITTLE_ENDIAN, &size);
        if (size > whole - 4)
            proto_tree_add_expert_format(ft, pinfo, &ei_fbf_bad_offset, tvb, 0, 4, "Size %u, but only %u bytes follow", size, whole - 4);
        else if (size < whole - 4)
            proto_item_append_text(si, " (%u bytes after it are not part of the buffer)", whole - 4 - size);
        tvb = tvb_new_subset_length(tvb, 4, MIN(size, whole - 4));
    }
    len = tvb_captured_length(tvb);

    walk_t w = { { tvb_get_ptr(tvb, 0, len), len }, tvb, pinfo, 0, { 0 }, 0 };

    if (!schema) {
        proto_tree_add_expert_format(ft, pinfo, &ei_fbf_no_schema, tvb, 0, 0, "No schema loaded (fbf.bfbs_file)");
    } else if (want && (root = fbs_find_object(schema, want)) < 0) {
        proto_tree_add_expert_format(ft, pinfo, &ei_fbf_no_schema, tvb, 0, 0, "Root type %s not in schema", want);
    } else if (!want && (root = schema->root) < 0) {
        proto_tree_add_expert_format(ft, pinfo, &ei_fbf_no_schema, tvb, 0, 0, "Schema has no root_type; set fbf.root_type");
    } else if (!want && schema->file_ident[0] && (len < 8 || memcmp(w.b.p + 4, schema->file_ident, 4) != 0)) {
        proto_tree_add_expert_format(ft, pinfo, &ei_fbf_ident, tvb, 0, len < 8 ? 0 : 8,
                                     "File identifier does not match schema (%s)", schema->file_ident);
        root = -1;
    } else if (schema->objects[root].is_struct) {
        proto_tree_add_expert_format(ft, pinfo, &ei_fbf_no_schema, tvb, 0, 0, "Root type %s is a struct", schema->objects[root].name);
        root = -1;
    }

    if (root < 0) {
        proto_tree_add_item(ft, hf_fbf_raw, tvb, 0, -1, ENC_NA);
        return whole;
    }

    const fbs_object *o = &schema->objects[root];
    col_add_str(pinfo->cinfo, COL_INFO, o->name);
    if (len >= 4) proto_tree_add_item(ft, hf_fbf_root_offset, tvb, 0, 4, ENC_LITTLE_ENDIAN);
    if (schema->file_ident[0] && len >= 8 && memcmp(w.b.p + 4, schema->file_ident, 4) == 0)
        proto_tree_add_item(ft, hf_fbf_file_ident, tvb, 4, 4, ENC_ASCII);
    if ((r = fb_deref(&w.b, 0, &tpos)) != FB_PRESENT) {
        bad(&w, ft, r, 0, "Bad root offset");
        proto_tree_add_item(ft, hf_fbf_raw, tvb, 0, -1, ENC_NA);
        return whole;
    }
    walk_table(&w, ft, o, tpos, o->hf);
    return whole;
}

/* data, if given, is the root type name ("Example.Monster"), like protobuf's message type. */
static int dissect_fbf(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    return dissect_buffer(tvb, pinfo, tree, (const char *)data, pref_prefixed);
}

static int dissect_pdu(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    return dissect_buffer(tvb, pinfo, tree, NULL, true);
}

/* shortcut: a size above 16 MB is taken for garbage, and the rest of the segment is shown as one broken buffer; raise it for bigger messages */
static unsigned pdu_len(packet_info *pinfo, tvbuff_t *tvb, int offset, void *data)
{
    uint32_t size = tvb_get_letohl(tvb, offset);
    return size > (1u << 24) ? (unsigned)tvb_reported_length_remaining(tvb, offset) : size + 4;
}

/* A stream has no message borders, so on TCP every buffer has to carry its size. data is TCP's own struct here, not a type name. */
static int dissect_fbf_tcp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    tcp_dissect_pdus(tvb, pinfo, tree, true, 4, pdu_len, dissect_pdu, NULL);
    return tvb_captured_length(tvb);
}

void proto_register_flatbuffers(void)
{
    static hf_register_info hf[] = {
        { &hf_fbf_raw, { "Raw buffer", "fbf.raw", FT_BYTES, BASE_NONE, NULL, 0x0,
            "Undecoded FlatBuffers bytes", HFILL } },
        { &hf_fbf_root_offset, { "Root offset", "fbf.root_offset", FT_UINT32, BASE_DEC, NULL, 0x0,
            "Offset of the root table", HFILL } },
        { &hf_fbf_file_ident, { "File identifier", "fbf.file_identifier", FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_fbf_size, { "Size", "fbf.size", FT_UINT32, BASE_DEC, NULL, 0x0,
            "Size prefix: bytes in the buffer after this field", HFILL } },
    };
    static int *ett[] = { &ett_fbf, &ett_fbf_table, &ett_fbf_vector };
    static ei_register_info ei[] = {
        { &ei_fbf_bad_offset, { "fbf.bad_offset", PI_MALFORMED, PI_ERROR, "Offset out of bounds", EXPFILL } },
        { &ei_fbf_bad_vtable, { "fbf.bad_vtable", PI_MALFORMED, PI_ERROR, "Invalid vtable", EXPFILL } },
        { &ei_fbf_depth, { "fbf.too_deep", PI_MALFORMED, PI_ERROR, "Nesting deeper than " G_STRINGIFY(FBF_MAX_DEPTH), EXPFILL } },
        { &ei_fbf_loop, { "fbf.loop", PI_MALFORMED, PI_ERROR, "Table loop", EXPFILL } },
        { &ei_fbf_items, { "fbf.too_many_items", PI_MALFORMED, PI_WARN, "Item limit reached, rest not shown", EXPFILL } },
        { &ei_fbf_no_schema, { "fbf.no_schema", PI_UNDECODED, PI_NOTE, "Cannot pick a root type", EXPFILL } },
        { &ei_fbf_ident, { "fbf.ident_mismatch", PI_UNDECODED, PI_WARN, "File identifier mismatch", EXPFILL } },
        { &ei_fbf_unsupported, { "fbf.unsupported", PI_UNDECODED, PI_NOTE, "Not decoded by this version", EXPFILL } },
    };

    proto_fbf = proto_register_protocol("FlatBuffers", "FlatBuffers", "fbf");
    proto_register_field_array(proto_fbf, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_register_field_array(expert_register_protocol(proto_fbf), ei, array_length(ei));

    module_t *m = prefs_register_protocol(proto_fbf, proto_reg_handoff_flatbuffers);
    prefs_register_filename_preference(m, "bfbs_file", "Binary schema (.bfbs)",
        "Schema made by flatc --binary --schema", &pref_bfbs_path, false);
    prefs_register_string_preference(m, "root_type", "Root type",
        "Full table name, e.g. MyGame.Monster. Empty: the schema's root_type, "
        "used only when the buffer's file_identifier matches", &pref_root_type);

    prefs_register_bool_preference(m, "show_defaults", "Show fields that were not sent",
        "FlatBuffers leaves out fields that have their default value. Show them, and let filters match them", &pref_defaults);
    prefs_register_bool_preference(m, "size_prefixed", "UDP buffers start with their size",
        "For buffers made with FinishSizePrefixed. On TCP this is always expected", &pref_prefixed);

    fbf_handle = register_dissector("fbf", dissect_fbf, proto_fbf);
    fbf_tcp_handle = register_dissector("fbf.tcp", dissect_fbf_tcp, proto_fbf);
}

void proto_reg_handoff_flatbuffers(void)
{
    static bool initialized;
    if (!initialized) {
        dissector_add_uint_range_with_preference("udp.port", "", fbf_handle);
        dissector_add_uint_range_with_preference("tcp.port", "", fbf_tcp_handle);
        initialized = true;
    }
    load_schema();
}
