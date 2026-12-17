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

static const char *pref_bfbs_path = "";
static const char *pref_root_type = "";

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

static void walk_vector(walk_t *w, proto_tree *tree, const fbs_field *f, uint32_t pos)
{
    uint8_t e = f->type.element;
    uint32_t esize = fbs_inline_size(schema, e, f->type.index);
    uint32_t start, count;
    fb_res r;

    if (e == FBS_UNION || e == FBS_UTYPE) {    /* needs the parallel _type vector */
        if (budget(w, tree, pos)) proto_tree_add_expert(tree, w->pinfo, &ei_fbf_unsupported, w->tvb, pos, 4);
        return;
    }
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
        walk_value(w, vt, e, f->type.index, f->hf, start + i * esize);
}

static void walk_union(walk_t *w, proto_tree *tree, const fb_table *t, const fbs_field *f, uint32_t pos)
{
    uint32_t tpos;
    uint8_t type = 0;
    const fbs_enumval *ev;

    /* the hidden <name>_type field sits in the vtable slot just before */
    if (f->offset >= 6 && fb_slot(&w->b, t, f->offset - 2, 1, &tpos) == FB_PRESENT)
        fb_u8(&w->b, tpos, &type);
    ev = fbs_enum_find(&schema->enums[f->type.index], type);
    if (!ev || ev->union_type.base != FBS_OBJ) {
        if (!budget(w, tree, pos)) return;
        proto_tree_add_expert_format(tree, w->pinfo, &ei_fbf_unsupported, w->tvb, pos, 4,
                                     "Union %s: type %u not decodable", f->name, type);
        return;
    }
    const fbs_object *o = &schema->objects[ev->union_type.index];
    if (o->is_struct) {   /* a struct in a union sits behind an offset, unlike a struct field */
        uint32_t tgt;
        fb_res r = fb_deref(&w->b, pos, &tgt);
        if (r == FB_PRESENT && (uint64_t)tgt + o->bytesize > w->b.len) r = FB_BAD_OFFSET;
        if (r != FB_PRESENT) bad(w, tree, r, pos, "Bad struct offset");
        else walk_struct(w, tree, o, tgt, f->hf);
        return;
    }
    walk_value(w, tree, FBS_OBJ, ev->union_type.index, f->hf, pos);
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
        if (r == FB_ABSENT) continue;   /* shortcut: absent fields are not shown with their default */
        if (r < 0) {
            bad(w, tt, r, pos, "Field outside its table");
            continue;
        }
        if (f->type.base == FBS_VECTOR) walk_vector(w, tt, f, fpos);
        else if (f->type.base == FBS_UNION) walk_union(w, tt, &t, f, fpos);
        else walk_value(w, tt, f->type.base, f->type.index, f->hf, fpos);
    }
    w->depth--;
}

/* data, if given, is the root type name ("Example.Monster"), like protobuf's message type. */
static int dissect_fbf(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    unsigned len = tvb_captured_length(tvb);
    const char *want = data ? (const char *)data : (*pref_root_type ? pref_root_type : NULL);
    int root = -1;
    uint32_t tpos;
    fb_res r;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "FlatBuffers");
    col_clear(pinfo->cinfo, COL_INFO);
    proto_item *ti = proto_tree_add_item(tree, proto_fbf, tvb, 0, -1, ENC_NA);
    proto_tree *ft = proto_item_add_subtree(ti, ett_fbf);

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
        return len;
    }

    const fbs_object *o = &schema->objects[root];
    col_add_str(pinfo->cinfo, COL_INFO, o->name);
    proto_tree_add_item(ft, hf_fbf_root_offset, tvb, 0, 4, ENC_LITTLE_ENDIAN);
    if (schema->file_ident[0] && len >= 8 && memcmp(w.b.p + 4, schema->file_ident, 4) == 0)
        proto_tree_add_item(ft, hf_fbf_file_ident, tvb, 4, 4, ENC_ASCII);
    if ((r = fb_deref(&w.b, 0, &tpos)) != FB_PRESENT) {
        bad(&w, ft, r, 0, "Bad root offset");
        proto_tree_add_item(ft, hf_fbf_raw, tvb, 0, -1, ENC_NA);
        return len;
    }
    walk_table(&w, ft, o, tpos, o->hf);
    return len;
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

    fbf_handle = register_dissector("fbf", dissect_fbf, proto_fbf);
}

void proto_reg_handoff_flatbuffers(void)
{
    static bool initialized;
    if (!initialized) {
        dissector_add_uint_range_with_preference("udp.port", "", fbf_handle);
        initialized = true;
    }
    load_schema();
}
