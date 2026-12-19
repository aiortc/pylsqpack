#define PY_SSIZE_T_CLEAN

#include <Python.h>

#include <assert.h>
#include <limits.h>
#include <string.h>

#include "lsqpack.h"
#include "lsxpack_header.h"

#define MODULE_NAME "pylsqpack._binding"

#define DEC_BUF_SZ 4096
#define PREFIX_MAX_SIZE 16

// The overhead counted for each field in a field section's size (RFC 9114
// section 4.2.2).
#define FIELD_SIZE_OVERHEAD 32
#define DEFAULT_MAX_FIELD_SECTION_SIZE 262144

// The most bytes a field line or an encoder instruction adds on top of the
// name and value: a name length and a value length, each an integer of at
// most 4 bytes for strings up to LSXPACK_MAX_STRLEN. Huffman coding is only
// used when it is shorter than the raw string.
#define FIELD_OVERHEAD_MAX 8
#define MIN_BUF_SZ 64

// The largest dynamic table the encoder uses, whatever the decoder allows. An
// encoder may use less than the decoder's maximum (RFC 9204 section 3.2.3), and
// the encoder's memory grows with its table.
#define MAX_ENCODER_TABLE_CAPACITY 4096

// The largest QUIC variable-length integer, which bounds stream IDs and HTTP/3
// setting values (RFC 9000 section 16).
#define VARINT_MAX ((1ULL << 62) - 1)

#ifdef Py_GIL_DISABLED
#  define PYLSQPACK_BEGIN_CRITICAL(op) Py_BEGIN_CRITICAL_SECTION(op)
#  define PYLSQPACK_END_CRITICAL() Py_END_CRITICAL_SECTION()
#else
#  define PYLSQPACK_BEGIN_CRITICAL(op) do {
#  define PYLSQPACK_END_CRITICAL() } while (0)
#endif

static PyObject *DecompressionFailed;
static PyObject *DecoderStreamError;
static PyObject *DecoderType;
static PyObject *EncoderStreamError;
static PyObject *EncoderType;
static PyObject *FieldSectionTooLarge;
static PyObject *StreamBlocked;

// An unsigned integer argument, converted by `convert_unsigned`.
struct unsigned_arg {
    const char *name;
    unsigned long long max;
    const char *max_text;
    unsigned long long value;
};

// Convert a Python integer to an unsigned integer of at most `arg->max`. Unlike
// the "I" and "K" formats, this refuses negative and too large values instead of
// wrapping them around.
static int convert_unsigned(PyObject *obj, void *ptr)
{
    struct unsigned_arg *arg = ptr;

    if (!PyLong_Check(obj)) {
        PyErr_Format(PyExc_TypeError, "%s must be an int", arg->name);
        return 0;
    }
    arg->value = PyLong_AsUnsignedLongLong(obj);
    if (PyErr_Occurred() || arg->value > arg->max) {
        PyErr_Clear();
        PyErr_Format(PyExc_ValueError, "%s must be between 0 and %s", arg->name, arg->max_text);
        return 0;
    }
    return 1;
}

struct header_block {
    STAILQ_ENTRY(header_block) entries;

    unsigned blocked:1;
    unsigned field_section_too_large:1;
    // The decoded bytes the field section may still take up.
    uint64_t field_section_remaining;
    unsigned char *data;
    size_t data_len;
    const unsigned char *data_ptr;
    struct lsxpack_header xhdr;
    // This buffer is owned by the header_block and is reused internally by xhdr.
    char *header_buffer;
    uint64_t stream_id;
    PyObject *headers;
};

static struct header_block *header_block_new(uint64_t stream_id, const unsigned char *data, size_t data_len, uint64_t max_field_section_size)
{
    struct header_block *hblock = PyMem_Malloc(sizeof(struct header_block));
    memset(hblock, 0, sizeof(*hblock));
    hblock->field_section_remaining = max_field_section_size;
    hblock->data = PyMem_Malloc(data_len);
    hblock->data_len = data_len;
    hblock->data_ptr = hblock->data;
    memcpy(hblock->data, data, data_len);
    hblock->stream_id = stream_id;
    hblock->headers = PyList_New(0);
    return hblock;
}

static void header_block_free(struct header_block *hblock)
{
    PyMem_Free(hblock->data);
    hblock->data = 0;
    hblock->data_ptr = 0;
    PyMem_Free(hblock->header_buffer);
    Py_DECREF(hblock->headers);
    PyMem_Free(hblock);
}

static void header_block_unblocked(void *opaque) {
    struct header_block *hblock = opaque;
    hblock->blocked = 0;
}

/**
 * Prepare to decode a header by allocating the requested memory.
 */
static struct lsxpack_header *header_block_prepare_decode(void *opaque, struct lsxpack_header *xhdr, size_t space) {
    struct header_block *hblock = opaque;
    char *buf;

    // Unlike realloc(), PyMem_Realloc() has a defined behaviour for a zero
    // size: it returns a valid pointer.
    buf = PyMem_Realloc(hblock->header_buffer, space);
    if (!buf) return NULL;
    hblock->header_buffer = buf;

    if (xhdr) {
        assert(&hblock->xhdr == xhdr);
        assert(space > xhdr->val_len);

        xhdr->buf = buf;
        xhdr->val_len = space;
    } else {
        xhdr = &hblock->xhdr;
        lsxpack_header_prepare_decode(xhdr, buf, 0, space);
    }
    return xhdr;
}

/**
 * Process a decoded header by appending it to the list of headers.
 */
static int header_block_process_header(void *opaque, struct lsxpack_header *xhdr) {
    struct header_block *hblock = opaque;
    PyObject *tuple, *name, *value;
    uint64_t size = (uint64_t)xhdr->name_len + xhdr->val_len + FIELD_SIZE_OVERHEAD;

    // Stop decoding before creating the Python objects for a field which does
    // not fit in the field section.
    if (size > hblock->field_section_remaining) {
        hblock->field_section_too_large = 1;
        return -1;
    }
    hblock->field_section_remaining -= size;

    name = PyBytes_FromStringAndSize(lsxpack_header_get_name(xhdr), xhdr->name_len);
    value = PyBytes_FromStringAndSize(lsxpack_header_get_value(xhdr), xhdr->val_len);
    tuple = PyTuple_Pack(2, name, value);
    Py_DECREF(name);
    Py_DECREF(value);

    PyList_Append(hblock->headers, tuple);
    Py_DECREF(tuple);

    return 0;
}

static const struct lsqpack_dec_hset_if header_block_if = {
    .dhi_unblocked = header_block_unblocked,
    .dhi_prepare_decode = header_block_prepare_decode,
    .dhi_process_header = header_block_process_header,
};

// DECODER

typedef struct {
    PyObject_HEAD
    struct lsqpack_dec dec;
    unsigned char dec_buf[DEC_BUF_SZ];
    uint64_t max_field_section_size;
    STAILQ_HEAD(, header_block) pending_blocks;
} DecoderObject;

static void
raise_field_section_too_large(DecoderObject *self, uint64_t stream_id)
{
    PyErr_Format(FieldSectionTooLarge, "field section for stream %llu exceeds %llu bytes",
                 (unsigned long long)stream_id, (unsigned long long)self->max_field_section_size);
}

static int
Decoder_init(DecoderObject *self, PyObject *args, PyObject *kwargs)
{
    char *kwlist[] = {"max_table_capacity", "blocked_streams", "max_field_section_size", NULL};
    struct unsigned_arg max_table_capacity = {.name = "max_table_capacity", .max = UINT_MAX, .max_text = "2**32 - 1"};
    struct unsigned_arg blocked_streams = {.name = "blocked_streams", .max = UINT_MAX, .max_text = "2**32 - 1"};
    struct unsigned_arg max_field_section_size = {
        .name = "max_field_section_size",
        .max = VARINT_MAX,
        .max_text = "2**62 - 1",
        .value = DEFAULT_MAX_FIELD_SECTION_SIZE,
    };
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&O&|$O&", kwlist, convert_unsigned, &max_table_capacity,
                                     convert_unsigned, &blocked_streams, convert_unsigned, &max_field_section_size))
        return -1;

    PYLSQPACK_BEGIN_CRITICAL(self);
    self->max_field_section_size = max_field_section_size.value;
    lsqpack_dec_init(&self->dec, NULL, max_table_capacity.value, blocked_streams.value, &header_block_if, 0);

    STAILQ_INIT(&self->pending_blocks);
    PYLSQPACK_END_CRITICAL();

    return 0;
}

static void
Decoder_dealloc(DecoderObject *self)
{
    struct header_block *hblock;

    lsqpack_dec_cleanup(&self->dec);

    while (!STAILQ_EMPTY(&self->pending_blocks)) {
        hblock = STAILQ_FIRST(&self->pending_blocks);
        STAILQ_REMOVE_HEAD(&self->pending_blocks, entries);
        header_block_free(hblock);
    }

    PyTypeObject *tp = Py_TYPE((PyObject *)self);
    freefunc free = PyType_GetSlot(tp, Py_tp_free);
    free(self);
    Py_DECREF(tp);
}

PyDoc_STRVAR(Decoder_cancel_stream__doc__,
    "cancel_stream(stream_id: int) -> bytes\n\n"
    "Cancel decoding for a stream and return control data.\n\n"
    "This method should be called when a stream is reset or abandoned. "
    "Any pending header block for the stream is discarded.\n\n"
    ":param stream_id: the ID of the stream\n");

static PyObject*
Decoder_cancel_stream_locked(DecoderObject *self, uint64_t stream_id)
{
    ssize_t dec_len;
    struct header_block *hblock;
    int found = 0;

    // find the header block for the stream
    STAILQ_FOREACH(hblock, &self->pending_blocks, entries) {
        if (hblock->stream_id == stream_id) {
            found = 1;
            break;
        }
    }

    if (found) {
        dec_len = lsqpack_dec_cancel_stream(&self->dec, hblock, self->dec_buf, DEC_BUF_SZ);
        STAILQ_REMOVE(&self->pending_blocks, hblock, header_block, entries);
        header_block_free(hblock);
    } else {
        dec_len = lsqpack_dec_cancel_stream_id(&self->dec, stream_id, self->dec_buf, DEC_BUF_SZ);
    }

    if (dec_len < 0) {
        PyErr_Format(PyExc_RuntimeError, "lsqpack_dec_cancel_stream for stream %llu failed", (unsigned long long)stream_id);
        return NULL;
    }

    return PyBytes_FromStringAndSize((const char*)self->dec_buf, dec_len);
}

static PyObject*
Decoder_cancel_stream(DecoderObject *self, PyObject *args, PyObject *kwargs)
{
    char *kwlist[] = {"stream_id", NULL};
    struct unsigned_arg stream_id_arg = {.name = "stream_id", .max = VARINT_MAX, .max_text = "2**62 - 1"};
    PyObject *res;

    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&", kwlist, convert_unsigned, &stream_id_arg))
        return NULL;

    PYLSQPACK_BEGIN_CRITICAL(self);
    res = Decoder_cancel_stream_locked(self, stream_id_arg.value);
    PYLSQPACK_END_CRITICAL();
    return res;
}

PyDoc_STRVAR(Decoder_feed_encoder__doc__,
    "feed_encoder(data: bytes) -> list[int]\n\n"
    "Feed data from the encoder stream.\n\n"
    "If processing the data unblocked any streams, their IDs are returned, "
    "and :meth:`resume_header()` must be called for each stream ID.\n\n"
    ":param data: the encoder stream data\n"
    ":raises EncoderStreamError: if the data cannot be processed\n");

static PyObject*
Decoder_feed_encoder_locked(DecoderObject *self, const unsigned char *data, Py_ssize_t data_len)
{
    PyObject *list, *value;
    struct header_block *hblock;

    if (lsqpack_dec_enc_in(&self->dec, data, data_len) < 0) {
        PyErr_SetString(EncoderStreamError, "lsqpack_dec_enc_in failed");
        return NULL;
    }

    list = PyList_New(0);
    STAILQ_FOREACH(hblock, &self->pending_blocks, entries) {
        if (!hblock->blocked) {
            value = PyLong_FromUnsignedLongLong(hblock->stream_id);
            PyList_Append(list, value);
            Py_DECREF(value);
        }
    }
    return list;
}

static PyObject*
Decoder_feed_encoder(DecoderObject *self, PyObject *args, PyObject *kwargs)
{
    char *kwlist[] = {"data", NULL};
    const unsigned char *data;
    Py_ssize_t data_len;
    PyObject *res;

    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "y#", kwlist, &data, &data_len))
        return NULL;

    PYLSQPACK_BEGIN_CRITICAL(self);
    res = Decoder_feed_encoder_locked(self, data, data_len);
    PYLSQPACK_END_CRITICAL();
    return res;
}

PyDoc_STRVAR(Decoder_feed_header__doc__,
    "feed_header(stream_id: int, data: bytes) -> tuple[bytes, list[tuple[bytes, bytes]]]\n\n"
    "Decode a header block and return control data and headers.\n\n"
    ":param stream_id: the ID of the stream\n"
    ":param data: the header block data\n"
    ":raises StreamBlocked: if the stream is blocked\n"
    ":raises DecompressionFailed: if the header block cannot be decoded\n"
    ":raises FieldSectionTooLarge: if the decoded headers exceed the maximum field section size\n");

static PyObject*
Decoder_feed_header_locked(DecoderObject *self, uint64_t stream_id, const unsigned char *data, Py_ssize_t data_len)
{
    PyObject *control, *tuple;
    size_t dec_len = DEC_BUF_SZ;
    enum lsqpack_read_header_status status;
    struct header_block *hblock;

    // check there is no header block for the stream
    STAILQ_FOREACH(hblock, &self->pending_blocks, entries) {
        if (hblock->stream_id == stream_id) {
            PyErr_Format(PyExc_ValueError, "a header block for stream %llu already exists", (unsigned long long)stream_id);
            return NULL;
        }
    }
    hblock = header_block_new(stream_id, data, data_len, self->max_field_section_size);

    status = lsqpack_dec_header_in(
        &self->dec,
        hblock,
        stream_id,
        hblock->data_len,
        &hblock->data_ptr,
        hblock->data_len,
        self->dec_buf,
        &dec_len
    );

    if (status == LQRHS_BLOCKED || status == LQRHS_NEED) {
        hblock->blocked = 1;
        STAILQ_INSERT_TAIL(&self->pending_blocks, hblock, entries);
        PyErr_Format(StreamBlocked, "stream %llu is blocked", (unsigned long long)stream_id);
        return NULL;
    } else if (status != LQRHS_DONE) {
        if (hblock->field_section_too_large)
            raise_field_section_too_large(self, stream_id);
        else
            PyErr_Format(DecompressionFailed, "lsqpack_dec_header_in for stream %llu failed", (unsigned long long)stream_id);
        header_block_free(hblock);
        return NULL;
    }

    control = PyBytes_FromStringAndSize((const char*)self->dec_buf, dec_len);
    tuple = PyTuple_Pack(2, control, hblock->headers);
    Py_DECREF(control);

    header_block_free(hblock);

    return tuple;
}

static PyObject*
Decoder_feed_header(DecoderObject *self, PyObject *args, PyObject *kwargs)
{
    char *kwlist[] = {"stream_id", "data", NULL};
    struct unsigned_arg stream_id_arg = {.name = "stream_id", .max = VARINT_MAX, .max_text = "2**62 - 1"};
    const unsigned char *data;
    Py_ssize_t data_len;
    PyObject *res;

    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&y#", kwlist, convert_unsigned, &stream_id_arg, &data, &data_len))
        return NULL;

    PYLSQPACK_BEGIN_CRITICAL(self);
    res = Decoder_feed_header_locked(self, stream_id_arg.value, data, data_len);
    PYLSQPACK_END_CRITICAL();
    return res;
}

PyDoc_STRVAR(Decoder_resume_header__doc__,
    "resume_header(stream_id: int) -> tuple[bytes, list[tuple[bytes, bytes]]]\n\n"
    "Continue decoding a header block and return control data and headers.\n\n"
    "This method should be called only when :meth:`feed_encoder` indicates "
    "that a stream has become unblocked\n\n"
    ":param stream_id: the ID of the stream\n"
    ":raises StreamBlocked: if the stream is still blocked\n"
    ":raises DecompressionFailed: if the header block cannot be decoded\n"
    ":raises FieldSectionTooLarge: if the decoded headers exceed the maximum field section size\n");

static PyObject*
Decoder_resume_header_locked(DecoderObject *self, uint64_t stream_id)
{
    PyObject *control, *tuple;
    size_t dec_len = DEC_BUF_SZ;
    enum lsqpack_read_header_status status;
    struct header_block *hblock;
    int found = 0;

    // find the header block for the stream
    STAILQ_FOREACH(hblock, &self->pending_blocks, entries) {
        if (hblock->stream_id == stream_id) {
            found = 1;
            break;
        }
    }
    if (!found) {
        PyErr_Format(PyExc_ValueError, "no pending header block for stream %llu", (unsigned long long)stream_id);
        return NULL;
    }

    if (hblock->blocked) {
        status = LQRHS_BLOCKED;
    } else {
        status = lsqpack_dec_header_read(
            &self->dec,
            hblock,
            &hblock->data_ptr,
            hblock->data_len - (hblock->data_ptr - hblock->data),
            self->dec_buf,
            &dec_len
        );
    }

    if (status == LQRHS_BLOCKED || status == LQRHS_NEED) {
        hblock->blocked = 1;
        PyErr_Format(StreamBlocked, "stream %llu is blocked", (unsigned long long)stream_id);
        return NULL;
    } else if (status != LQRHS_DONE) {
        // Raising may suspend the critical section, so unlink the block first.
        STAILQ_REMOVE(&self->pending_blocks, hblock, header_block, entries);
        if (hblock->field_section_too_large)
            raise_field_section_too_large(self, stream_id);
        else
            PyErr_Format(DecompressionFailed, "lsqpack_dec_header_read for stream %llu failed (%d)", (unsigned long long)stream_id, status);
        header_block_free(hblock);
        return NULL;
    }

    control = PyBytes_FromStringAndSize((const char*)self->dec_buf, dec_len);
    tuple = PyTuple_Pack(2, control, hblock->headers);
    Py_DECREF(control);

    STAILQ_REMOVE(&self->pending_blocks, hblock, header_block, entries);
    header_block_free(hblock);

    return tuple;
}

static PyObject*
Decoder_resume_header(DecoderObject *self, PyObject *args, PyObject *kwargs)
{
    char *kwlist[] = {"stream_id", NULL};
    struct unsigned_arg stream_id_arg = {.name = "stream_id", .max = VARINT_MAX, .max_text = "2**62 - 1"};
    PyObject *res;

    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&", kwlist, convert_unsigned, &stream_id_arg))
        return NULL;

    PYLSQPACK_BEGIN_CRITICAL(self);
    res = Decoder_resume_header_locked(self, stream_id_arg.value);
    PYLSQPACK_END_CRITICAL();
    return res;
}

static PyMethodDef Decoder_methods[] = {
    {"cancel_stream", (PyCFunction)(void (*)(void))Decoder_cancel_stream, METH_VARARGS | METH_KEYWORDS, Decoder_cancel_stream__doc__},
    {"feed_encoder", (PyCFunction)(void (*)(void))Decoder_feed_encoder, METH_VARARGS | METH_KEYWORDS, Decoder_feed_encoder__doc__},
    {"feed_header", (PyCFunction)(void (*)(void))Decoder_feed_header, METH_VARARGS | METH_KEYWORDS, Decoder_feed_header__doc__},
    {"resume_header", (PyCFunction)(void (*)(void))Decoder_resume_header, METH_VARARGS | METH_KEYWORDS, Decoder_resume_header__doc__},
    {NULL}
};

PyDoc_STRVAR(Decoder__doc__,
    "Decoder(max_table_capacity: int, blocked_streams: int, *, max_field_section_size: int = 262144)\n\n"
    "QPACK decoder.\n\n"
    ":param max_table_capacity: the maximum size in bytes of the dynamic table\n"
    ":param blocked_streams: the maximum number of streams that could be blocked\n"
    ":param max_field_section_size: the maximum size in bytes of the decoded headers of "
    "a header block, counting the length of each name and value plus 32 bytes per header, "
    "as in RFC 9114 section 4.2.2. This is the value to advertise to the peer in the "
    "SETTINGS_MAX_FIELD_SECTION_SIZE setting. Defaults to 256 KiB.\n");

static PyType_Slot DecoderType_slots[] = {
    {Py_tp_dealloc, Decoder_dealloc},
    {Py_tp_methods, Decoder_methods},
    {Py_tp_doc, (char *)Decoder__doc__},
    {Py_tp_init, Decoder_init},
    {0, 0},
};

static PyType_Spec DecoderType_spec = {
    MODULE_NAME ".Decoder",
    sizeof(DecoderObject),
    0,
    Py_TPFLAGS_DEFAULT,
    DecoderType_slots
};

// ENCODER

typedef struct {
    PyObject_HEAD
    struct lsqpack_enc enc;
    unsigned char *hdr_buf;
    size_t hdr_cap;
    unsigned char *enc_buf;
    size_t enc_cap;
    unsigned char pfx_buf[PREFIX_MAX_SIZE];
    unsigned char *xhdr_buf;
    size_t xhdr_cap;
} EncoderObject;

// Grow `*buf` so that it holds at least `size` bytes.
static int
ensure_capacity(unsigned char **buf, size_t *cap, size_t size)
{
    unsigned char *new_buf;

    if (size <= *cap)
        return 0;
    new_buf = PyMem_Realloc(*buf, size);
    if (new_buf == NULL) {
        PyErr_NoMemory();
        return -1;
    }
    *buf = new_buf;
    *cap = size;
    return 0;
}

// Double the size of `*buf`.
static int
grow_buffer(unsigned char **buf, size_t *cap)
{
    return ensure_capacity(buf, cap, *cap < MIN_BUF_SZ ? MIN_BUF_SZ : 2 * *cap);
}

static int
Encoder_init(EncoderObject *self, PyObject *args, PyObject *kwargs)
{
    char *kwlist[] = {NULL};

    // Initialise first, so that the encoder can be cleaned up even if the
    // arguments are refused.
    PYLSQPACK_BEGIN_CRITICAL(self);
    lsqpack_enc_preinit(&self->enc, NULL);
    PYLSQPACK_END_CRITICAL();

    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "", kwlist))
        return -1;

    return 0;
}

static void
Encoder_dealloc(EncoderObject *self)
{
    lsqpack_enc_cleanup(&self->enc);
    PyMem_Free(self->hdr_buf);
    PyMem_Free(self->enc_buf);
    PyMem_Free(self->xhdr_buf);

    PyTypeObject *tp = Py_TYPE((PyObject *)self);
    freefunc free = PyType_GetSlot(tp, Py_tp_free);
    free(self);
    Py_DECREF(tp);
}

PyDoc_STRVAR(Encoder_apply_settings__doc__,
    "apply_settings(max_table_capacity: int, blocked_streams: int) -> bytes\n\n"
    "Apply the settings received from the decoder.\n\n"
    "The encoder uses a dynamic table of at most 4096 bytes, whatever the "
    "decoder allows.\n\n"
    ":param max_table_capacity: the maximum size in bytes of the dynamic table\n"
    ":param blocked_streams: the maximum number of streams that could be blocked\n");

static PyObject*
Encoder_apply_settings_locked(EncoderObject *self, unsigned max_table_size, unsigned dyn_table_size, unsigned max_risked_streams)
{
    unsigned char tsu_buf[LSQPACK_LONGEST_SDTC];
    size_t tsu_len = sizeof(tsu_buf);

    // ls-qpack counts insertions with the decoder's maximum (RFC 9204 section
    // 4.5.1.1), and sizes the encoder's memory from the table it uses.
    if (lsqpack_enc_init(&self->enc, NULL, max_table_size, dyn_table_size, max_risked_streams,
                         LSQPACK_ENC_OPT_STAGE_2, tsu_buf, &tsu_len) != 0) {
        PyErr_SetString(PyExc_RuntimeError, "lsqpack_enc_init failed");
        return NULL;
    }

    return PyBytes_FromStringAndSize((const char*)tsu_buf, tsu_len);
}

static PyObject*
Encoder_apply_settings(EncoderObject *self, PyObject *args, PyObject *kwargs)
{
    char *kwlist[] = {"max_table_capacity", "blocked_streams", NULL};
    struct unsigned_arg max_table_capacity = {.name = "max_table_capacity", .max = VARINT_MAX, .max_text = "2**62 - 1"};
    struct unsigned_arg blocked_streams = {.name = "blocked_streams", .max = VARINT_MAX, .max_text = "2**62 - 1"};
    unsigned max_table_size, dyn_table_size, max_risked_streams;
    PyObject *res;

    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&O&", kwlist, convert_unsigned, &max_table_capacity,
                                     convert_unsigned, &blocked_streams))
        return NULL;

    // ls-qpack takes the settings as unsigned ints. Capping the decoder's
    // maximum only matters once the insert count wraps around, after about
    // 2**28 insertions.
    max_table_size = max_table_capacity.value < UINT_MAX ? (unsigned)max_table_capacity.value : UINT_MAX;
    max_risked_streams = blocked_streams.value < UINT_MAX ? (unsigned)blocked_streams.value : UINT_MAX;
    dyn_table_size = max_table_size < MAX_ENCODER_TABLE_CAPACITY ? max_table_size : MAX_ENCODER_TABLE_CAPACITY;

    PYLSQPACK_BEGIN_CRITICAL(self);
    res = Encoder_apply_settings_locked(self, max_table_size, dyn_table_size, max_risked_streams);
    PYLSQPACK_END_CRITICAL();
    return res;
}

PyDoc_STRVAR(Encoder_encode__doc__,
    "encode(stream_id: int, headers: list[tuple[bytes, bytes]]) -> tuple[bytes, bytes]\n\n"
    "Encode a list of headers.\n\n"
    "A tuple is returned containing two bytestrings: the encoder stream data "
    " and the encoded header block.\n\n"
    ":param stream_id: the stream ID\n"
    ":param headers: a list of header tuples\n");

static PyObject*
Encoder_encode_locked(EncoderObject *self, uint64_t stream_id, PyObject *snapshot, size_t total_len, size_t xhdr_len)
{
    unsigned seqno = 0;
    PyObject *tuple, *name, *value;
    size_t enc_len, hdr_len, pfx_len;
    size_t enc_off = 0, hdr_off = PREFIX_MAX_SIZE, pfx_off = 0;
    struct lsxpack_header xhdr;
    size_t name_len, value_len;
    enum lsqpack_enc_status status;

    // Size the buffers so that encoding does not usually need to grow them.
    if (ensure_capacity(&self->xhdr_buf, &self->xhdr_cap, xhdr_len) < 0 ||
        ensure_capacity(&self->hdr_buf, &self->hdr_cap, PREFIX_MAX_SIZE + total_len) < 0 ||
        ensure_capacity(&self->enc_buf, &self->enc_cap, total_len) < 0)
        return NULL;

    // Start the encoding transaction.
    if (lsqpack_enc_start_header(&self->enc, stream_id, seqno) != 0) {
        PyErr_SetString(PyExc_RuntimeError, "lsqpack_enc_start_header failed");
        return NULL;
    }

    for (Py_ssize_t i = 0; i < PyTuple_Size(snapshot); ++i) {
        tuple = PyTuple_GetItem(snapshot, i);
        name = PyTuple_GetItem(tuple, 0);
        value = PyTuple_GetItem(tuple, 1);
        name_len = PyBytes_Size(name);
        value_len = PyBytes_Size(value);

        // Copy the header name and value into the xhdr buffer.
        memcpy(self->xhdr_buf, PyBytes_AsString(name), name_len);
        memcpy(self->xhdr_buf + name_len, PyBytes_AsString(value), value_len);
        lsxpack_header_set_offset2(&xhdr, (char*)self->xhdr_buf, 0, name_len, name_len, value_len);

        // When a buffer is too small, the encoder state is left untouched,
        // so we can grow the buffer and try again. This can happen when the
        // encoder emits Duplicate instructions, whose number is not bounded
        // by the size of the input.
        for (;;) {
            enc_len = self->enc_cap - enc_off;
            hdr_len = self->hdr_cap - hdr_off;
            status = lsqpack_enc_encode(&self->enc,
                                        self->enc_buf + enc_off, &enc_len,
                                        self->hdr_buf + hdr_off, &hdr_len,
                                        &xhdr,
                                        0);
            if (status == LQES_NOBUF_ENC) {
                if (grow_buffer(&self->enc_buf, &self->enc_cap) < 0)
                    break;
            } else if (status == LQES_NOBUF_HEAD) {
                if (grow_buffer(&self->hdr_buf, &self->hdr_cap) < 0)
                    break;
            } else {
                if (status != LQES_OK)
                    PyErr_SetString(PyExc_RuntimeError, "lsqpack_enc_encode failed");
                break;
            }
        }
        if (status != LQES_OK) {
            lsqpack_enc_end_header(&self->enc, self->pfx_buf, PREFIX_MAX_SIZE, NULL);
            return NULL;
        }
        enc_off += enc_len;
        hdr_off += hdr_len;
    }

    pfx_len = lsqpack_enc_end_header(&self->enc, self->pfx_buf, PREFIX_MAX_SIZE, NULL);
    if (pfx_len <= 0) {
        PyErr_SetString(PyExc_RuntimeError, "lsqpack_enc_end_header failed");
        return NULL;
    }
    pfx_off = PREFIX_MAX_SIZE - pfx_len;
    memcpy(self->hdr_buf + pfx_off, self->pfx_buf, pfx_len);

    name = PyBytes_FromStringAndSize((const char*)self->enc_buf, enc_off);
    value = PyBytes_FromStringAndSize((const char*)self->hdr_buf + pfx_off, hdr_off - pfx_off);
    tuple = PyTuple_Pack(2, name, value);
    Py_DECREF(name);
    Py_DECREF(value);

    return tuple;
}

static PyObject*
Encoder_encode(EncoderObject *self, PyObject *args, PyObject *kwargs)
{
    char *kwlist[] = {"stream_id", "headers", NULL};
    struct unsigned_arg stream_id_arg = {.name = "stream_id", .max = VARINT_MAX, .max_text = "2**62 - 1"};
    PyObject *list, *snapshot, *tuple, *name, *value, *res;
    size_t name_len, value_len;
    size_t total_len = 0, xhdr_len = 0;

    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&O", kwlist, convert_unsigned, &stream_id_arg, &list))
        return NULL;

    // Validate all the input headers against an immutable tuple snapshot so
    // concurrent mutations on `list` in free-threaded builds cannot race.
    if (!PyList_Check(list)) {
        PyErr_SetString(PyExc_ValueError, "headers must be a list");
        return NULL;
    }
    snapshot = PyList_AsTuple(list);
    if (snapshot == NULL)
        return NULL;

    for (Py_ssize_t i = 0; i < PyTuple_Size(snapshot); ++i) {
        tuple = PyTuple_GetItem(snapshot, i);
        if (!PyTuple_Check(tuple) || PyTuple_Size(tuple) != 2) {
            PyErr_SetString(PyExc_ValueError, "the header must be a two-tuple");
            Py_DECREF(snapshot);
            return NULL;
        }
        name = PyTuple_GetItem(tuple, 0);
        value = PyTuple_GetItem(tuple, 1);
        if (!PyBytes_Check(name) || !PyBytes_Check(value)) {
            PyErr_SetString(PyExc_ValueError, "the header's name and value must be bytes");
            Py_DECREF(snapshot);
            return NULL;
        }
        name_len = PyBytes_Size(name);
        value_len = PyBytes_Size(value);
        if (name_len == 0) {
            PyErr_SetString(PyExc_ValueError, "the header's name must not be empty");
            Py_DECREF(snapshot);
            return NULL;
        }
        if (name_len > LSXPACK_MAX_STRLEN) {
            PyErr_SetString(PyExc_ValueError, "the header's name is too long");
            Py_DECREF(snapshot);
            return NULL;
        }
        if (value_len > LSXPACK_MAX_STRLEN) {
            PyErr_SetString(PyExc_ValueError, "the header's value is too long");
            Py_DECREF(snapshot);
            return NULL;
        }
        if (name_len + value_len > xhdr_len)
            xhdr_len = name_len + value_len;
        total_len += name_len + value_len + FIELD_OVERHEAD_MAX;
    }

    PYLSQPACK_BEGIN_CRITICAL(self);
    res = Encoder_encode_locked(self, stream_id_arg.value, snapshot, total_len, xhdr_len);
    PYLSQPACK_END_CRITICAL();
    Py_DECREF(snapshot);
    return res;
}

PyDoc_STRVAR(Encoder_feed_decoder__doc__,
    "feed_decoder(data: bytes) -> None\n\n"
    "Feed data from the decoder stream.\n\n"
    ":param data: the decoder stream data\n"
    ":raises DecoderStreamError: if the data cannot be processed\n");

static PyObject*
Encoder_feed_decoder_locked(EncoderObject *self, const unsigned char *data, Py_ssize_t data_len)
{
    if (lsqpack_enc_decoder_in(&self->enc, data, data_len) < 0) {
        PyErr_SetString(DecoderStreamError, "lsqpack_enc_decoder_in failed");
        return NULL;
    }

    Py_RETURN_NONE;
}

static PyObject*
Encoder_feed_decoder(EncoderObject *self, PyObject *args, PyObject *kwargs)
{
    char *kwlist[] = {"data", NULL};
    const unsigned char *data;
    Py_ssize_t data_len;
    PyObject *res;

    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "y#", kwlist, &data, &data_len))
        return NULL;

    PYLSQPACK_BEGIN_CRITICAL(self);
    res = Encoder_feed_decoder_locked(self, data, data_len);
    PYLSQPACK_END_CRITICAL();
    return res;
}

static PyMethodDef Encoder_methods[] = {
    {"apply_settings", (PyCFunction)(void (*)(void))Encoder_apply_settings, METH_VARARGS | METH_KEYWORDS, Encoder_apply_settings__doc__},
    {"encode", (PyCFunction)(void (*)(void))Encoder_encode, METH_VARARGS | METH_KEYWORDS, Encoder_encode__doc__},
    {"feed_decoder", (PyCFunction)(void (*)(void))Encoder_feed_decoder, METH_VARARGS | METH_KEYWORDS, Encoder_feed_decoder__doc__},
    {NULL}
};

PyDoc_STRVAR(Encoder__doc__,
    "Encoder()\n\n"
    "QPACK encoder.\n");

static PyType_Slot EncoderType_slots[] = {
    {Py_tp_dealloc, Encoder_dealloc},
    {Py_tp_methods, Encoder_methods},
    {Py_tp_doc, (char *)Encoder__doc__},
    {Py_tp_init, Encoder_init},
    {0, 0},
};

static PyType_Spec EncoderType_spec = {
    MODULE_NAME ".Encoder",
    sizeof(EncoderObject),
    0,
    Py_TPFLAGS_DEFAULT,
    EncoderType_slots
};

// MODULE

static struct PyModuleDef moduledef = {
    PyModuleDef_HEAD_INIT,
    MODULE_NAME,                        /* m_name */
    "Bindings for ls-qpack.",           /* m_doc */
    -1,                                 /* m_size */
    NULL,                               /* m_methods */
    NULL,                               /* m_reload */
    NULL,                               /* m_traverse */
    NULL,                               /* m_clear */
    NULL,                               /* m_free */
};

PyMODINIT_FUNC
PyInit__binding(void)
{
    PyObject* m;

    m = PyModule_Create(&moduledef);
    if (m == NULL)
        return NULL;

    DecompressionFailed = PyErr_NewExceptionWithDoc(MODULE_NAME ".DecompressionFailed",
        "A header block could not be decoded.",
        PyExc_ValueError, NULL);
    Py_INCREF(DecompressionFailed);
    PyModule_AddObject(m, "DecompressionFailed", DecompressionFailed);

    DecoderStreamError = PyErr_NewExceptionWithDoc(MODULE_NAME ".DecoderStreamError",
        "Data from the decoder stream could not be processed.",
        PyExc_ValueError, NULL);
    Py_INCREF(DecoderStreamError);
    PyModule_AddObject(m, "DecoderStreamError", DecoderStreamError);

    EncoderStreamError = PyErr_NewExceptionWithDoc(MODULE_NAME ".EncoderStreamError",
        "Data from the encoder stream could not be processed.",
        PyExc_ValueError, NULL);
    Py_INCREF(EncoderStreamError);
    PyModule_AddObject(m, "EncoderStreamError", EncoderStreamError);

    FieldSectionTooLarge = PyErr_NewExceptionWithDoc(MODULE_NAME ".FieldSectionTooLarge",
        "The decoded headers of a header block exceed the maximum field section size.\n\n"
        "It is a :class:`DecompressionFailed`, so that callers which only catch the latter "
        "refuse such header blocks too. The header block is discarded and the decoder "
        "remains usable: to keep the connection open, call :meth:`Decoder.cancel_stream`.",
        DecompressionFailed, NULL);
    Py_INCREF(FieldSectionTooLarge);
    PyModule_AddObject(m, "FieldSectionTooLarge", FieldSectionTooLarge);

    StreamBlocked = PyErr_NewExceptionWithDoc(MODULE_NAME ".StreamBlocked",
        "A header block references dynamic table entries which have not been received yet.\n\n"
        "Call :meth:`Decoder.resume_header` once :meth:`Decoder.feed_encoder` returns the "
        "stream's ID.",
        PyExc_ValueError, NULL);
    Py_INCREF(StreamBlocked);
    PyModule_AddObject(m, "StreamBlocked", StreamBlocked);

    DecoderType = PyType_FromSpec(&DecoderType_spec);
    if (DecoderType == NULL)
        return NULL;
    PyModule_AddObject(m, "Decoder", DecoderType);

    EncoderType = PyType_FromSpec(&EncoderType_spec);
    if (EncoderType == NULL)
        return NULL;
    PyModule_AddObject(m, "Encoder", EncoderType);

#ifdef Py_GIL_DISABLED
    if (PyUnstable_Module_SetGIL(m, Py_MOD_GIL_NOT_USED) < 0) {
        Py_DECREF(m);
        return NULL;
    }
#endif

    return m;
}
