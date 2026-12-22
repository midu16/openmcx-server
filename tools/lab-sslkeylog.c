/* Lab only: an LD_PRELOAD shim that writes the TLS secrets of every OpenSSL connection of a process to $SSLKEYLOGFILE
 * (NSS key log format), so that a capture of an OpenMCX server's own TLS (towards the SIP core and towards its peer
 * servers in a split lab) can be decrypted. The servers have no key log of their own; this needs no change to them.
 *
 *   gcc -shared -fPIC -O2 -o lab-sslkeylog.so lab-sslkeylog.c -ldl
 *   LD_PRELOAD=/path/lab-sslkeylog.so SSLKEYLOGFILE=/artifacts/<server>/tls-keylog.txt <server> ...
 *
 * It sets the key log callback (OpenSSL 1.1.1+) on every SSL_CTX the process creates and on the context of every
 * SSL object, so contexts made before or after work alike. Never for production. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int keylog_fd = -1;
static pthread_once_t once = PTHREAD_ONCE_INIT;

static void open_log(void) {
  const char *path = getenv("SSLKEYLOGFILE");
  if (path && *path) keylog_fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
}

static void keylog_line(const SSL *ssl, const char *line) {
  (void)ssl;
  pthread_once(&once, open_log);
  if (keylog_fd < 0 || !line) return;
  size_t n = strlen(line);
  char *buf = malloc(n + 1);
  if (!buf) return;
  memcpy(buf, line, n);
  buf[n] = '\n';
  ssize_t w = write(keylog_fd, buf, n + 1); /* one write per line: O_APPEND keeps lines whole between threads */
  (void)w;
  free(buf);
}

SSL_CTX *SSL_CTX_new(const SSL_METHOD *method) {
  static SSL_CTX *(*real)(const SSL_METHOD *);
  if (!real) real = (SSL_CTX * (*)(const SSL_METHOD *)) dlsym(RTLD_NEXT, "SSL_CTX_new");
  SSL_CTX *ctx = real(method);
  if (ctx) SSL_CTX_set_keylog_callback(ctx, keylog_line);
  return ctx;
}

SSL_CTX *SSL_CTX_new_ex(OSSL_LIB_CTX *libctx, const char *propq, const SSL_METHOD *method) {
  static SSL_CTX *(*real)(OSSL_LIB_CTX *, const char *, const SSL_METHOD *);
  if (!real) real = (SSL_CTX * (*)(OSSL_LIB_CTX *, const char *, const SSL_METHOD *)) dlsym(RTLD_NEXT, "SSL_CTX_new_ex");
  SSL_CTX *ctx = real(libctx, propq, method);
  if (ctx) SSL_CTX_set_keylog_callback(ctx, keylog_line);
  return ctx;
}

SSL *SSL_new(SSL_CTX *ctx) {
  static SSL *(*real)(SSL_CTX *);
  if (!real) real = (SSL * (*)(SSL_CTX *)) dlsym(RTLD_NEXT, "SSL_new");
  if (ctx && !SSL_CTX_get_keylog_callback(ctx)) SSL_CTX_set_keylog_callback(ctx, keylog_line);
  return real(ctx);
}
