/* flatbuffers-schema.c
 * Bounded FlatBuffers reader and binary schema (.bfbs) loader.
 * The .bfbs is itself a FlatBuffer (reflection/reflection.fbs), so the same
 * bounded reader that walks packets also walks the schema file.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "flatbuffers-schema.h"

#include <string.h>

/* ---- bounded reader ---- */

static bool fits(const fb_buf *b, uint64_t pos, uint64_t size)
{
    return pos <= b->len && size <= b->len - pos;
}

bool fb_u8(const fb_buf *b, uint32_t pos, uint8_t *out)
{
    if (!fits(b, pos, 1)) return false;
    *out = b->p[pos];
    return true;
}

bool fb_u16(const fb_buf *b, uint32_t pos, uint16_t *out)
{
    if (!fits(b, pos, 2)) return false;
    *out = (uint16_t)(b->p[pos] | b->p[pos + 1] << 8);
    return true;
}

bool fb_u32(const fb_buf *b, uint32_t pos, uint32_t *out)
{
    if (!fits(b, pos, 4)) return false;
    *out = (uint32_t)b->p[pos] | (uint32_t)b->p[pos + 1] << 8 |
           (uint32_t)b->p[pos + 2] << 16 | (uint32_t)b->p[pos + 3] << 24;
    return true;
}

bool fb_u64(const fb_buf *b, uint32_t pos, uint64_t *out)
{
    uint32_t lo, hi;
    if (!fb_u32(b, pos, &lo) || !fb_u32(b, pos + 4, &hi)) return false;
    *out = (uint64_t)hi << 32 | lo;
    return true;
}

fb_res fb_deref(const fb_buf *b, uint32_t pos, uint32_t *target)
{
    uint32_t off;
    if (!fb_u32(b, pos, &off)) return FB_BAD_OFFSET;
    /* uoffsets point forward; 0 would point at itself and loop */
    if (off == 0 || (uint64_t)pos + off >= b->len) return FB_BAD_OFFSET;
    *target = pos + off;
    return FB_PRESENT;
}

fb_res fb_table_open(const fb_buf *b, uint32_t pos, fb_table *t)
{
    uint32_t so;
    if (!fb_u32(b, pos, &so)) return FB_BAD_OFFSET;
    int64_t vt = (int64_t)pos - (int32_t)so;
    if (vt < 0 || !fits(b, (uint64_t)vt, 4)) return FB_BAD_VTABLE;
    t->pos = pos;
    t->vt = (uint32_t)vt;
    fb_u16(b, t->vt, &t->vtlen);
    fb_u16(b, t->vt + 2, &t->objlen);
    if (t->vtlen < 4 || (t->vtlen & 1) || !fits(b, t->vt, t->vtlen)) return FB_BAD_VTABLE;
    if (t->objlen < 4 || !fits(b, pos, t->objlen)) return FB_BAD_VTABLE;
    return FB_PRESENT;
}

fb_res fb_slot(const fb_buf *b, const fb_table *t, uint16_t voff, uint32_t size, uint32_t *pos)
{
    uint16_t fo;
    if ((uint32_t)voff + 2 > t->vtlen) return FB_ABSENT;   /* older writer, field unknown to it */
    fb_u16(b, t->vt + voff, &fo);                         /* inside the checked vtable */
    if (fo == 0) return FB_ABSENT;
    if ((uint32_t)fo + size > t->objlen) return FB_BAD_VTABLE;
    *pos = t->pos + fo;
    return FB_PRESENT;
}

fb_res fb_string(const fb_buf *b, uint32_t pos, uint32_t *start, uint32_t *slen)
{
    uint32_t s;
    if (fb_deref(b, pos, &s) != FB_PRESENT || !fb_u32(b, s, slen) || !fits(b, (uint64_t)s + 4, *slen))
        return FB_BAD_OFFSET;
    *start = s + 4;
    return FB_PRESENT;
}

fb_res fb_vector(const fb_buf *b, uint32_t pos, uint32_t elem_size, uint32_t *start, uint32_t *count)
{
    uint32_t v;
    if (fb_deref(b, pos, &v) != FB_PRESENT || !fb_u32(b, v, count) ||
        !fits(b, (uint64_t)v + 4, (uint64_t)*count * elem_size))
        return FB_BAD_OFFSET;
    *start = v + 4;
    return FB_PRESENT;
}

unsigned fbs_scalar_size(uint8_t base)
{
    static const uint8_t sz[] = {
        [FBS_UTYPE] = 1, [FBS_BOOL] = 1, [FBS_BYTE] = 1, [FBS_UBYTE] = 1,
        [FBS_SHORT] = 2, [FBS_USHORT] = 2, [FBS_INT] = 4, [FBS_UINT] = 4,
        [FBS_LONG] = 8, [FBS_ULONG] = 8, [FBS_FLOAT] = 4, [FBS_DOUBLE] = 8,
    };
    return base < sizeof sz ? sz[base] : 0;
}

unsigned fbs_inline_size(const fbs_schema *s, uint8_t base, int32_t index)
{
    if (fbs_scalar_size(base)) return fbs_scalar_size(base);
    if (base == FBS_OBJ && s->objects[index].is_struct) return s->objects[index].bytesize;
    return 4;   /* uoffset to a string, vector, table or union value */
}

/* ---- reflection.fbs accessors (field ids from reflection.fbs) ---- */

#define VOFF(id) ((uint16_t)(4 + 2 * (id)))

static bool r_open(const fb_buf *b, uint32_t pos, fb_table *t)
{
    return fb_table_open(b, pos, t) == FB_PRESENT;
}

/* Read an unsigned scalar of size bytes; absent gives def. */
static bool r_uint(const fb_buf *b, const fb_table *t, unsigned id, unsigned size, uint64_t def, uint64_t *out)
{
    uint32_t pos;
    fb_res r = fb_slot(b, t, VOFF(id), size, &pos);
    if (r < 0) return false;
    if (r == FB_ABSENT) { *out = def; return true; }
    uint8_t u8; uint16_t u16; uint32_t u32;
    switch (size) {
    case 1: fb_u8(b, pos, &u8); *out = u8; break;
    case 2: fb_u16(b, pos, &u16); *out = u16; break;
    case 4: fb_u32(b, pos, &u32); *out = u32; break;
    default: fb_u64(b, pos, out); break;
    }
    return true;
}

/* NULL in *out when absent. */
static bool r_string(const fb_buf *b, const fb_table *t, unsigned id, char **out)
{
    uint32_t pos, start, len;
    fb_res r = fb_slot(b, t, VOFF(id), 4, &pos);
    *out = NULL;
    if (r < 0) return false;
    if (r == FB_ABSENT) return true;
    if (fb_string(b, pos, &start, &len) != FB_PRESENT) return false;
    *out = g_strndup((const char *)b->p + start, len);
    return true;
}

static bool r_table(const fb_buf *b, const fb_table *t, unsigned id, fb_table *child, bool *present)
{
    uint32_t pos, tgt;
    fb_res r = fb_slot(b, t, VOFF(id), 4, &pos);
    *present = false;
    if (r < 0) return false;
    if (r == FB_ABSENT) return true;
    if (fb_deref(b, pos, &tgt) != FB_PRESENT || !r_open(b, tgt, child)) return false;
    *present = true;
    return true;
}

/* Vector of tables: start/count of the uoffset array, count 0 if absent. */
static bool r_vector(const fb_buf *b, const fb_table *t, unsigned id, uint32_t *start, uint32_t *count)
{
    uint32_t pos;
    fb_res r = fb_slot(b, t, VOFF(id), 4, &pos);
    *count = 0;
    if (r < 0) return false;
    if (r == FB_ABSENT) return true;
    return fb_vector(b, pos, 4, start, count) == FB_PRESENT;
}

static bool r_elem(const fb_buf *b, uint32_t start, uint32_t i, fb_table *t)
{
    uint32_t tgt;
    return fb_deref(b, start + 4 * i, &tgt) == FB_PRESENT && r_open(b, tgt, t);
}

/* reflection.Type: base_type 0, element 1, index 2, fixed_length 3 */
static bool r_type(const fb_buf *b, const fb_table *t, fbs_type *ty)
{
    uint64_t base, elem, index, fixed;
    if (!r_uint(b, t, 0, 1, 0, &base) || !r_uint(b, t, 1, 1, 0, &elem) ||
        !r_uint(b, t, 2, 4, (uint32_t)-1, &index) || !r_uint(b, t, 3, 2, 0, &fixed))
        return false;
    ty->base = (uint8_t)base;
    ty->element = (uint8_t)elem;
    ty->index = (int32_t)(uint32_t)index;
    ty->fixed_length = (uint16_t)fixed;
    return true;
}

/* ---- validation: every index the dissector will follow is checked here ---- */

static bool ref_ok(const fbs_schema *s, uint8_t base, int32_t index)
{
    if (base > FBS_VECTOR64) return false;
    if (base == FBS_OBJ) return index >= 0 && (unsigned)index < s->nobjects;
    if (base == FBS_UNION) return index >= 0 && (unsigned)index < s->nenums;
    return index < 0 || (unsigned)index < s->nenums;    /* scalars may name an enum */
}

static bool type_ok(const fbs_schema *s, const fbs_type *ty)
{
    if (ty->base == FBS_VECTOR || ty->base == FBS_ARRAY || ty->base == FBS_VECTOR64) {
        uint8_t e = ty->element;
        if (e == FBS_NONE || e == FBS_VECTOR || e == FBS_ARRAY || e == FBS_VECTOR64) return false;
        return ref_ok(s, e, ty->index);
    }
    return ref_ok(s, ty->base, ty->index);
}

static bool struct_field_ok(const fbs_schema *s, const fbs_object *o, const fbs_field *f)
{
    uint8_t base = f->type.base == FBS_ARRAY ? f->type.element : f->type.base;
    if (!fbs_scalar_size(base) && !(base == FBS_OBJ && s->objects[f->type.index].is_struct))
        return false;
    uint64_t size = fbs_inline_size(s, base, f->type.index);
    if (f->type.base == FBS_ARRAY) size *= f->type.fixed_length;
    return (uint64_t)f->offset + size <= o->bytesize;
}

static int cmp_offset(const void *a, const void *b)
{
    return (int)((const fbs_field *)a)->offset - (int)((const fbs_field *)b)->offset;
}

#define FBS_MAX_ENTRIES (1u << 20)
#define FAIL(...) do { *err = g_strdup_printf(__VA_ARGS__); goto fail; } while (0)

fbs_schema *fbs_schema_load(const uint8_t *data, size_t len, char **err)
{
    fb_buf b = { data, len > UINT32_MAX ? 0 : (uint32_t)len };
    fbs_schema *s = g_new0(fbs_schema, 1);
    fb_table st, t, ft, tt;
    uint32_t root, ostart, estart, fstart, vstart, n;
    uint64_t copied = 0;   /* names and fields copied out; shared vectors could otherwise turn 4 MB into gigabytes */
    uint64_t v;
    bool present;
    char *str;

    s->root = -1;
    *err = NULL;
    if (b.len < 8 || memcmp(data + 4, "BFBS", 4) != 0)
        FAIL("not a binary schema (missing BFBS identifier)");
    if (fb_deref(&b, 0, &root) != FB_PRESENT || !r_open(&b, root, &st))
        FAIL("bad root table");

    /* Schema: objects 0, enums 1, file_ident 2, root_table 4 */
    if (!r_vector(&b, &st, 0, &ostart, &n)) FAIL("bad objects vector");
    s->nobjects = n;
    s->objects = g_new0(fbs_object, n);
    if (!r_vector(&b, &st, 1, &estart, &n)) FAIL("bad enums vector");
    s->nenums = n;
    s->enums = g_new0(fbs_enum, n);

    /* Enum: name 0, values 1, is_union 2, underlying_type 3 */
    for (unsigned i = 0; i < s->nenums; i++) {
        fbs_enum *e = &s->enums[i];
        if (!r_elem(&b, estart, i, &t) || !r_string(&b, &t, 0, &e->name) || !e->name)
            FAIL("bad enum %u", i);
        if (!r_uint(&b, &t, 2, 1, 0, &v)) FAIL("bad enum %s", e->name);
        e->is_union = v != 0;
        if (!r_table(&b, &t, 3, &tt, &present) || !present || !r_type(&b, &tt, &e->underlying))
            FAIL("bad underlying type in enum %s", e->name);
        if (!r_vector(&b, &t, 1, &vstart, &n)) FAIL("bad values in enum %s", e->name);
        if ((copied += n) > FBS_MAX_ENTRIES) FAIL("schema too large");
        e->nvals = n;
        e->vals = g_new0(fbs_enumval, n);
        /* EnumVal: name 0, value 1, union_type 3 */
        for (unsigned j = 0; j < n; j++) {
            fbs_enumval *ev = &e->vals[j];
            ev->union_type.index = -1;
            if (!r_elem(&b, vstart, j, &ft) || !r_string(&b, &ft, 0, &ev->name) || !ev->name ||
                !r_uint(&b, &ft, 1, 8, 0, &v))
                FAIL("bad value %u in enum %s", j, e->name);
            ev->value = (int64_t)v;
            if (!r_table(&b, &ft, 3, &tt, &present) || (present && !r_type(&b, &tt, &ev->union_type)))
                FAIL("bad union type in enum %s", e->name);
        }
    }

    /* Object: name 0, fields 1, is_struct 2, bytesize 4 */
    for (unsigned i = 0; i < s->nobjects; i++) {
        fbs_object *o = &s->objects[i];
        if (!r_elem(&b, ostart, i, &t) || !r_string(&b, &t, 0, &o->name) || !o->name || !*o->name)
            FAIL("bad object %u", i);
        if (!r_uint(&b, &t, 2, 1, 0, &v)) FAIL("bad object %s", o->name);
        o->is_struct = v != 0;
        if (!r_uint(&b, &t, 4, 4, 0, &v)) FAIL("bad object %s", o->name);
        o->bytesize = (uint32_t)v;
        if (o->is_struct && (int32_t)o->bytesize <= 0) FAIL("bad struct size in %s", o->name);
        if (!r_vector(&b, &t, 1, &fstart, &n)) FAIL("bad fields in %s", o->name);
        if ((copied += n) > FBS_MAX_ENTRIES) FAIL("schema too large");
        o->nfields = n;
        o->fields = g_new0(fbs_field, n);
        /* Field: name 0, type 1, id 2, offset 3, default_integer 4, default_real 5, optional 11 */
        for (unsigned j = 0; j < n; j++) {
            fbs_field *f = &o->fields[j];
            f->hf = -1;
            if (!r_elem(&b, fstart, j, &ft) || !r_string(&b, &ft, 0, &f->name) || !f->name || !*f->name)
                FAIL("bad field %u in %s", j, o->name);
            if (!r_table(&b, &ft, 1, &tt, &present) || !present || !r_type(&b, &tt, &f->type))
                FAIL("bad type of %s.%s", o->name, f->name);
            if (!r_uint(&b, &ft, 2, 2, 0, &v)) FAIL("bad id of %s.%s", o->name, f->name);
            f->id = (uint16_t)v;
            if (!r_uint(&b, &ft, 3, 2, 0, &v)) FAIL("bad offset of %s.%s", o->name, f->name);
            f->offset = (uint16_t)v;
            if (!r_uint(&b, &ft, 4, 8, 0, &v)) FAIL("bad default of %s.%s", o->name, f->name);
            f->def_int = (int64_t)v;
            if (!r_uint(&b, &ft, 5, 8, 0, &v)) FAIL("bad default of %s.%s", o->name, f->name);
            memcpy(&f->def_real, &v, sizeof v);
            if (!r_uint(&b, &ft, 11, 1, 0, &v)) FAIL("bad field %s.%s", o->name, f->name);
            f->optional = v != 0;
        }
        o->hf = -1;
    }

    /* Second pass, now that every object and enum exists. */
    for (unsigned i = 0; i < s->nobjects; i++) {
        fbs_object *o = &s->objects[i];
        for (unsigned j = 0; j < o->nfields; j++) {
            fbs_field *f = &o->fields[j];
            if (!type_ok(s, &f->type)) FAIL("bad type reference in %s.%s", o->name, f->name);
            if (o->is_struct ? !struct_field_ok(s, o, f) : (f->offset < 4 || (f->offset & 1)))
                FAIL("bad layout of %s.%s", o->name, f->name);
        }
        qsort(o->fields, o->nfields, sizeof *o->fields, cmp_offset);
    }
    for (unsigned i = 0; i < s->nenums; i++)
        for (unsigned j = 0; j < s->enums[i].nvals; j++) {
            const fbs_type *ut = &s->enums[i].vals[j].union_type;
            if (ut->base == FBS_OBJ && !ref_ok(s, FBS_OBJ, ut->index))
                FAIL("bad union member in %s", s->enums[i].name);
        }

    if (!r_string(&b, &st, 2, &str)) FAIL("bad file_ident");
    if (str && strlen(str) == 4) memcpy(s->file_ident, str, 4);
    g_free(str);

    if (!r_table(&b, &st, 4, &t, &present)) FAIL("bad root_table");
    if (present) {
        if (!r_string(&b, &t, 0, &str) || !str) FAIL("bad root_table name");
        s->root = fbs_find_object(s, str);
        g_free(str);
    }
    return s;

fail:
    fbs_schema_free(s);
    return NULL;
}

void fbs_schema_free(fbs_schema *s)
{
    if (!s) return;
    for (unsigned i = 0; i < s->nobjects; i++) {
        for (unsigned j = 0; j < s->objects[i].nfields; j++)
            g_free(s->objects[i].fields[j].name);
        g_free(s->objects[i].fields);
        g_free(s->objects[i].name);
    }
    for (unsigned i = 0; i < s->nenums; i++) {
        for (unsigned j = 0; j < s->enums[i].nvals; j++)
            g_free(s->enums[i].vals[j].name);
        g_free(s->enums[i].vals);
        g_free(s->enums[i].name);
    }
    g_free(s->objects);
    g_free(s->enums);
    g_free(s);
}

int fbs_find_object(const fbs_schema *s, const char *name)
{
    for (unsigned i = 0; i < s->nobjects; i++)
        if (strcmp(s->objects[i].name, name) == 0) return (int)i;
    return -1;
}

const fbs_enumval *fbs_enum_find(const fbs_enum *e, int64_t value)
{
    for (unsigned i = 0; i < e->nvals; i++)
        if (e->vals[i].value == value) return &e->vals[i];
    return NULL;
}
