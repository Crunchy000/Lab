/* jsrun: QuickJS with nothing but the engine, for the same program on
 * aarch64 and in Wasm (WASI preview 1), so the two can be compared on
 * equal terms (guest/interp-bench.sh).
 *
 *   jsrun FILE.js
 *
 * FILE is run as a module. Its globals are the language's own plus
 * print(...) (to stdout, a line) and now() (milliseconds, monotonic, as a
 * double). No timers, files or OS: just the engine.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "quickjs.h"

static JSValue js_print(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv)
{
    for (int i = 0; i < argc; i++) {
        const char *s = JS_ToCString(ctx, argv[i]);
        if (!s)
            return JS_EXCEPTION;
        fputs(s, stdout);
        fputc(i + 1 < argc ? ' ' : '\n', stdout);
        JS_FreeCString(ctx, s);
    }
    if (argc == 0)
        fputc('\n', stdout);
    return JS_UNDEFINED;
}

static JSValue js_now(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return JS_NewFloat64(ctx, ts.tv_sec * 1e3 + ts.tv_nsec / 1e6);
}

static char *load(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    size_t cap = 1 << 16, n = 0;
    char *b = malloc(cap + 1);
    size_t k;
    while (b && (k = fread(b + n, 1, cap - n, f)) > 0) {
        n += k;
        if (n == cap) {
            char *nb = realloc(b, (cap *= 2) + 1);
            if (!nb) { free(b); b = NULL; }
            else b = nb;
        }
    }
    fclose(f);
    if (b) { b[n] = 0; *len = n; }
    return b;
}

static int report(JSContext *ctx)
{
    JSValue e = JS_GetException(ctx);
    const char *s = JS_ToCString(ctx, e);
    fprintf(stderr, "jsrun: %s\n", s ? s : "exception");
    if (s) JS_FreeCString(ctx, s);
    JSValue st = JS_IsObject(e) ? JS_GetPropertyStr(ctx, e, "stack") : JS_UNDEFINED;
    if (!JS_IsUndefined(st)) {
        const char *t = JS_ToCString(ctx, st);
        if (t) { fprintf(stderr, "%s", t); JS_FreeCString(ctx, t); }
    }
    JS_FreeValue(ctx, st);
    JS_FreeValue(ctx, e);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: jsrun FILE.js\n");
        return 2;
    }
    size_t len;
    char *src = load(argv[1], &len);
    if (!src) {
        perror(argv[1]);
        return 2;
    }
    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);
    JSValue g = JS_GetGlobalObject(ctx);
    JS_SetPropertyStr(ctx, g, "print", JS_NewCFunction(ctx, js_print, "print", 1));
    JS_SetPropertyStr(ctx, g, "now", JS_NewCFunction(ctx, js_now, "now", 0));
    JS_FreeValue(ctx, g);
    int rc = 0;
    JSValue v = JS_Eval(ctx, src, len, argv[1], JS_EVAL_TYPE_MODULE);
    if (JS_IsException(v))
        rc = report(ctx);
    JS_FreeValue(ctx, v);
    /* Promise jobs (an async module's body, then-callbacks). */
    JSContext *c;
    int r;
    while (rc == 0 && (r = JS_ExecutePendingJob(rt, &c)) != 0) {
        if (r < 0)
            rc = report(c);
    }
    fflush(stdout);
    free(src);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return rc;
}
