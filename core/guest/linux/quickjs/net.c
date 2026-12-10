/*
 * The "net" module: TCP sockets for QuickJS, which has none of its own.
 * Small on purpose: it opens sockets and hands back file descriptors, and a
 * script does the rest with os.setReadHandler, os.setWriteHandler, os.read,
 * os.write and os.close, as for any other descriptor.
 *
 *   import * as net from "net";
 *   net.listen(port[, backlog])  -> a listening fd, nonblocking (or -errno)
 *   net.accept(fd)               -> a connection's fd, nonblocking, or
 *                                   -errno (-11, EAGAIN: none waiting)
 *   net.connect(ip, port)        -> a connected fd, nonblocking (or -errno);
 *                                   ip is dotted IPv4, "10.0.2.2"
 *
 * Linked with ../apptcp (tcp=own), these calls reach smoltcp inside the
 * program; without tcp=own, the core's sockets.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "quickjs.h"

#define countof(x) (sizeof(x) / sizeof((x)[0]))

static int nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL);
    return fl < 0 ? -errno : (fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0 ? -errno : fd);
}

static JSValue js_net_listen(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv)
{
    int port, backlog = 128, one = 1;
    if (JS_ToInt32(ctx, &port, argv[0]))
        return JS_EXCEPTION;
    if (argc > 1 && JS_ToInt32(ctx, &backlog, argv[1]))
        return JS_EXCEPTION;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return JS_NewInt32(ctx, -errno);
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = INADDR_ANY };
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0 || listen(fd, backlog) < 0) {
        int e = errno;
        close(fd);
        return JS_NewInt32(ctx, -e);
    }
    return JS_NewInt32(ctx, nonblock(fd));
}

static JSValue js_net_accept(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv)
{
    int fd;
    if (JS_ToInt32(ctx, &fd, argv[0]))
        return JS_EXCEPTION;
    int c = accept4(fd, NULL, NULL, SOCK_NONBLOCK);
    return JS_NewInt32(ctx, c < 0 ? -errno : c);
}

static JSValue js_net_connect(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv)
{
    int port;
    if (JS_ToInt32(ctx, &port, argv[1]))
        return JS_EXCEPTION;
    const char *ip = JS_ToCString(ctx, argv[0]);
    if (!ip)
        return JS_EXCEPTION;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    int ok = inet_pton(AF_INET, ip, &a.sin_addr);
    JS_FreeCString(ctx, ip);
    if (ok != 1)
        return JS_NewInt32(ctx, -EINVAL);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return JS_NewInt32(ctx, -errno);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        int e = errno;
        close(fd);
        return JS_NewInt32(ctx, -e);
    }
    return JS_NewInt32(ctx, nonblock(fd));
}

static const JSCFunctionListEntry js_net_funcs[] = {
    JS_CFUNC_DEF("listen", 2, js_net_listen),
    JS_CFUNC_DEF("accept", 1, js_net_accept),
    JS_CFUNC_DEF("connect", 2, js_net_connect),
};

static int js_net_init(JSContext *ctx, JSModuleDef *m)
{
    return JS_SetModuleExportList(ctx, m, js_net_funcs, countof(js_net_funcs));
}

JSModuleDef *js_init_module_net(JSContext *ctx, const char *module_name)
{
    JSModuleDef *m = JS_NewCModule(ctx, module_name, js_net_init);
    if (!m)
        return NULL;
    JS_AddModuleExportList(ctx, m, js_net_funcs, countof(js_net_funcs));
    return m;
}
