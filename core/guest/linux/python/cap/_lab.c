/* _lab: what CPython on the native wasi-libc (abi=cap, ../../../../CAPABI.md)
 * needs from the core beyond WASI preview 1 and the C library.
 *
 *   freeze()        task_freeze (svc #2, call 72): 0 when this run resumed
 *                   as a clone or a layer of the frozen task, else the
 *                   WASI errno (INVAL: not a template, nothing frozen)
 *   args()          the command line as the core holds it now (a layer
 *                   resumes with its own, after wasi-libc read its argv)
 *   environ()       the same for the environment, as a dict
 *   rescan()        read the preopened directories again (a layer's own
 *                   arrive after the C library's constructors ran)
 *   accept(fd)      a connection on a listener, non-blocking, or None
 *                   when none is waiting
 *   shutdown(fd)    no more to send on a connection
 *   fetch_open()    fetch_open (call 88): an outgoing request's link to the
 *                   egress task, non-blocking, or minus the WASI errno
 *                   (NOTCAPABLE 76: none allowed; DQUOT 19: all made for
 *                   this request; BUSY 10: six open; AGAIN 6: try again)
 *   call_open(name) call_open (call 90): a call's link to the egress task,
 *                   which routes it to function NAME, non-blocking, or
 *                   minus the WASI errno (NOTCAPABLE 76: NAME is not on
 *                   this run's call=; DQUOT 19: all its calls made for this
 *                   request; BUSY 10: six open; AGAIN 6: try again)
 *   obj_open()      obj_open (call 91): an object call's link to the
 *                   objects task (the tenant's own object storage), the
 *                   same way (NOTCAPABLE 76: no obj=, or no objects task)
 *   db_open()       db_open (call 89): a database call's link to the db
 *                   task (the function's own database), the same way
 *                   (NOTCAPABLE 76: no db=, or no db task)
 *
 * No other system call: each is the C library's or the core's own.
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <wasi/api.h>
#include <wasi/libc.h>

static PyObject *lab_freeze(PyObject *self, PyObject *unused) {
    unsigned long r;
#if defined(__aarch64__)
    register unsigned long x0 __asm__("x0") = 0;
    register unsigned long x8 __asm__("x8") = 72;
    __asm__ volatile("svc #2" : "+r"(x0) : "r"(x8) : "memory");
    r = x0;
#elif defined(__x86_64__)
    unsigned long rax = 72UL | (1UL << 62);
    __asm__ volatile("syscall" : "+a"(rax) : : "rcx", "r11", "memory");
    r = rax;
#else
#error "abi=cap: aarch64 or x86_64"
#endif
    return PyLong_FromUnsignedLong(r);
}

/* The strings of args_get or environ_get, fetched now. */
static PyObject *strings(int env) {
    __wasi_size_t n = 0, bytes = 0;
    __wasi_errno_t e = env ? __wasi_environ_sizes_get(&n, &bytes) : __wasi_args_sizes_get(&n, &bytes);
    if (e != 0) {
        errno = e;
        return PyErr_SetFromErrno(PyExc_OSError);
    }
    uint8_t **ptrs = PyMem_Calloc(n + 1, sizeof *ptrs);
    uint8_t *buf = PyMem_Malloc(bytes + 1);
    if (ptrs == NULL || buf == NULL) {
        PyMem_Free(ptrs);
        PyMem_Free(buf);
        return PyErr_NoMemory();
    }
    e = env ? __wasi_environ_get(ptrs, buf) : __wasi_args_get(ptrs, buf);
    PyObject *out = NULL;
    if (e != 0) {
        errno = e;
        PyErr_SetFromErrno(PyExc_OSError);
        goto done;
    }
    out = env ? PyDict_New() : PyList_New(0);
    if (out == NULL)
        goto done;
    for (__wasi_size_t i = 0; i < n; i++) {
        const char *s = (const char *)ptrs[i];
        if (s < (const char *)buf || s >= (const char *)buf + bytes) {
            PyErr_SetString(PyExc_OSError, "a string outside the buffer");
            Py_CLEAR(out);
            goto done;
        }
        if (env) {
            const char *eq = strchr(s, '=');
            if (eq == NULL)
                continue;
            PyObject *k = PyUnicode_DecodeFSDefaultAndSize(s, eq - s);
            PyObject *v = PyUnicode_DecodeFSDefault(eq + 1);
            int bad = k == NULL || v == NULL || PyDict_SetItem(out, k, v) < 0;
            Py_XDECREF(k);
            Py_XDECREF(v);
            if (bad) {
                Py_CLEAR(out);
                goto done;
            }
        } else {
            PyObject *a = PyUnicode_DecodeFSDefault(s);
            int bad = a == NULL || PyList_Append(out, a) < 0;
            Py_XDECREF(a);
            if (bad) {
                Py_CLEAR(out);
                goto done;
            }
        }
    }
done:
    PyMem_Free(ptrs);
    PyMem_Free(buf);
    return out;
}

static PyObject *lab_args(PyObject *self, PyObject *unused) { return strings(0); }
static PyObject *lab_environ(PyObject *self, PyObject *unused) { return strings(1); }

static PyObject *lab_rescan(PyObject *self, PyObject *unused) {
    __wasilibc_rescan_preopens();
    Py_RETURN_NONE;
}

static PyObject *lab_accept(PyObject *self, PyObject *arg) {
    int fd = PyLong_AsInt(arg);
    if (fd == -1 && PyErr_Occurred())
        return NULL;
    int c = accept4(fd, NULL, NULL, SOCK_NONBLOCK);
    if (c < 0) {
        if (errno == EAGAIN)
            Py_RETURN_NONE;
        return PyErr_SetFromErrno(PyExc_OSError);
    }
    return PyLong_FromLong(c);
}

static PyObject *lab_shutdown(PyObject *self, PyObject *arg) {
    int fd = PyLong_AsInt(arg);
    if (fd == -1 && PyErr_Occurred())
        return NULL;
    if (shutdown(fd, SHUT_WR) != 0 && errno != ENOTCONN)
        return PyErr_SetFromErrno(PyExc_OSError);
    Py_RETURN_NONE;
}

/* fetch_open (88), db_open (89) or obj_open (91): a link to a machine
 * service. */
static PyObject *service_open(unsigned long nr) {
    uint32_t fd = 0;
    unsigned long r;
#if defined(__aarch64__)
    register unsigned long x0 __asm__("x0") = (unsigned long)&fd;
    register unsigned long x8 __asm__("x8") = nr;
    __asm__ volatile("svc #2" : "+r"(x0) : "r"(x8) : "memory");
    r = x0;
#elif defined(__x86_64__)
    unsigned long rax = nr | (1UL << 62);
    register unsigned long rdi __asm__("rdi") = (unsigned long)&fd;
    __asm__ volatile("syscall" : "+a"(rax) : "r"(rdi) : "rcx", "r11", "memory");
    r = rax;
#endif
    if (r != 0)
        return PyLong_FromLong(-(long)r);
    return PyLong_FromUnsignedLong(fd);
}

static PyObject *lab_fetch_open(PyObject *self, PyObject *unused) { return service_open(88); }

static PyObject *lab_obj_open(PyObject *self, PyObject *unused) { return service_open(91); }

static PyObject *lab_db_open(PyObject *self, PyObject *unused) { return service_open(89); }

static PyObject *lab_call_open(PyObject *self, PyObject *arg) {
    Py_ssize_t len = 0;
    const char *name = PyUnicode_AsUTF8AndSize(arg, &len);
    if (name == NULL)
        return NULL;
    uint32_t fd = 0;
    unsigned long r;
#if defined(__aarch64__)
    register unsigned long x0 __asm__("x0") = (unsigned long)name;
    register unsigned long x1 __asm__("x1") = (unsigned long)len;
    register unsigned long x2 __asm__("x2") = (unsigned long)&fd;
    register unsigned long x8 __asm__("x8") = 90;
    __asm__ volatile("svc #2" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    r = x0;
#elif defined(__x86_64__)
    unsigned long rax = 90UL | (1UL << 62);
    register unsigned long rdi __asm__("rdi") = (unsigned long)name;
    register unsigned long rsi __asm__("rsi") = (unsigned long)len;
    register unsigned long rdx __asm__("rdx") = (unsigned long)&fd;
    __asm__ volatile("syscall" : "+a"(rax) : "r"(rdi), "r"(rsi), "r"(rdx) : "rcx", "r11", "memory");
    r = rax;
#endif
    if (r != 0)
        return PyLong_FromLong(-(long)r);
    return PyLong_FromUnsignedLong(fd);
}

static PyMethodDef methods[] = {
    {"freeze", lab_freeze, METH_NOARGS, "task_freeze: 0 in a clone or layer of the frozen task, else the WASI errno."},
    {"args", lab_args, METH_NOARGS, "The command line as the core holds it now."},
    {"environ", lab_environ, METH_NOARGS, "The environment as the core holds it now."},
    {"rescan", lab_rescan, METH_NOARGS, "Read the preopened directories again."},
    {"accept", lab_accept, METH_O, "A connection on a listener (non-blocking), or None."},
    {"shutdown", lab_shutdown, METH_O, "No more to send on a connection."},
    {"fetch_open", lab_fetch_open, METH_NOARGS, "An outgoing request's link to the egress task, or minus the WASI errno."},
    {"call_open", lab_call_open, METH_O, "A call's link to the egress task, routed to the function named, or minus the WASI errno."},
    {"obj_open", lab_obj_open, METH_NOARGS, "An object call's link to the objects task, or minus the WASI errno."},
    {"db_open", lab_db_open, METH_NOARGS, "A database call's link to the db task, or minus the WASI errno."},
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef module = {PyModuleDef_HEAD_INIT, "_lab", NULL, 0, methods};

PyMODINIT_FUNC PyInit__lab(void) { return PyModule_Create(&module); }
