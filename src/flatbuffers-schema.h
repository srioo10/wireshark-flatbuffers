/* flatbuffers-schema.h
 * Bounded FlatBuffers reader and binary schema (.bfbs) loader.
 * Pure C + GLib, no epan dependency, so it can become epan/flatbuffers-helper.c.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef FLATBUFFERS_SCHEMA_H
#define FLATBUFFERS_SCHEMA_H

#include <glib.h>
#include <stdbool.h>
#include <stdint.h>

/* reflection.fbs BaseType */
enum {
    FBS_NONE, FBS_UTYPE, FBS_BOOL, FBS_BYTE, FBS_UBYTE, FBS_SHORT, FBS_USHORT,
    FBS_INT, FBS_UINT, FBS_LONG, FBS_ULONG, FBS_FLOAT, FBS_DOUBLE,
    FBS_STRING, FBS_VECTOR, FBS_OBJ, FBS_UNION, FBS_ARRAY, FBS_VECTOR64
};

typedef struct {
    uint8_t base;
    uint8_t element;        /* for VECTOR / ARRAY */
    int32_t index;          /* object index (OBJ) or enum index (scalars, UTYPE, UNION), -1 if none */
    uint16_t fixed_length;  /* for ARRAY */
} fbs_type;

typedef struct {
    char *name;
    int64_t value;
    fbs_type union_type;    /* for union enums: what this member holds */
} fbs_enumval;

typedef struct {
    char *name;
    bool is_union;
    fbs_type underlying;
    unsigned nvals;
    fbs_enumval *vals;
} fbs_enum;

typedef struct {
    char *name;
    fbs_type type;
    uint16_t id;
    uint16_t offset;        /* vtable offset for tables, byte offset for structs */
    int64_t def_int;        /* the value an absent scalar has */
    double def_real;
    bool optional;          /* "= null": absent means no value, not the default */
    int hf;                 /* filter field id, owned by the dissector */
} fbs_field;

typedef struct {
    char *name;             /* full name, namespace included: "Example.Monster" */
    bool is_struct;
    uint32_t bytesize;      /* structs only */
    unsigned nfields;
    fbs_field *fields;      /* sorted by offset, i.e. wire order */
    int hf;
} fbs_object;

typedef struct {
    unsigned nobjects;
    fbs_object *objects;
    unsigned nenums;
    fbs_enum *enums;
    char file_ident[5];     /* "" if the schema has none */
    int root;               /* object index of root_type, -1 if none */
} fbs_schema;

/* A byte buffer. Every read below is checked against len. */
typedef struct {
    const uint8_t *p;
    uint32_t len;
} fb_buf;

/* Result of a table/field lookup. Negative values are malformed data. */
typedef enum {
    FB_BAD_VTABLE = -2,
    FB_BAD_OFFSET = -1,
    FB_ABSENT = 0,
    FB_PRESENT = 1
} fb_res;

typedef struct {
    uint32_t pos;           /* table start (where its soffset lives) */
    uint32_t vt;            /* vtable start */
    uint16_t vtlen;
    uint16_t objlen;
} fb_table;

bool fb_u8(const fb_buf *b, uint32_t pos, uint8_t *out);
bool fb_u16(const fb_buf *b, uint32_t pos, uint16_t *out);
bool fb_u32(const fb_buf *b, uint32_t pos, uint32_t *out);
bool fb_u64(const fb_buf *b, uint32_t pos, uint64_t *out);

/* Follow the uoffset stored at pos. */
fb_res fb_deref(const fb_buf *b, uint32_t pos, uint32_t *target);
/* Validate the table at pos and its vtable. */
fb_res fb_table_open(const fb_buf *b, uint32_t pos, fb_table *t);
/* Locate a field of size bytes at vtable offset voff. */
fb_res fb_slot(const fb_buf *b, const fb_table *t, uint16_t voff, uint32_t size, uint32_t *pos);
/* Follow the uoffset at pos to a string; start is the first char. */
fb_res fb_string(const fb_buf *b, uint32_t pos, uint32_t *start, uint32_t *slen);
/* Follow the uoffset at pos to a vector; start is the first element. */
fb_res fb_vector(const fb_buf *b, uint32_t pos, uint32_t elem_size, uint32_t *start, uint32_t *count);

/* Wire size of a scalar base type, 0 if not a scalar. */
unsigned fbs_scalar_size(uint8_t base);
/* Size of a value of this type inline in a table slot, vector or struct. */
unsigned fbs_inline_size(const fbs_schema *s, uint8_t base, int32_t index);

/* Parse a .bfbs. Returns NULL and sets *err (g_free it) on any malformed input. */
fbs_schema *fbs_schema_load(const uint8_t *data, size_t len, char **err);
void fbs_schema_free(fbs_schema *s);
int fbs_find_object(const fbs_schema *s, const char *name);
const fbs_enumval *fbs_enum_find(const fbs_enum *e, int64_t value);

#endif
