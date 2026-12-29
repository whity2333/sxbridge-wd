/* sxbridge-wd helper: WebDAV -> PS5SX3 ISO bridge (SXBridge-style, WebDAV edition)
 * Runs as a PS5 payload (ELF) with ps5-payload-sdk. GPL-3.0-or-later.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "ui.h"

/* ---------------- PS5 system library prototypes ---------------- */
int sceNetInit(void);
int sceNetPoolCreate(const char* name, int size, int flags);
int sceNetPoolDestroy(int memid);
int sceSslInit(size_t poolSize);
int sceSslTerm(int ctx);
int sceHttp2Init(int libnetMemId, int libsslCtxId, size_t poolSize, int maxConcurrentRequest);
int sceHttp2Term(int libhttpCtxId);
int sceHttp2CreateTemplate(int libhttpCtxId, const char* userAgent, int httpVer, int isAutoProxyConf);
int sceHttp2DeleteTemplate(int tmplId);
int sceHttp2CreateRequestWithURL(int tmplId, const char* method, const char* url, uint64_t contentLength);
int sceHttp2DeleteRequest(int reqId);
int sceHttp2AddRequestHeader(int id, const char* name, const char* value, uint32_t mode);
int sceHttp2SendRequest(int reqId, const void* postData, size_t size);
int sceHttp2GetStatusCode(int reqId, int* statusCode);
int sceHttp2ReadData(int reqId, void* data, size_t size);
int sceHttp2SetResolveTimeOut(int id, uint32_t usec);
int sceHttp2SetConnectTimeOut(int id, uint32_t usec);
int sceHttp2SetSendTimeOut(int id, uint32_t usec);
int sceHttp2SetRecvTimeOut(int id, uint32_t usec);
int sceHttp2SetTimeOut(int id, uint32_t usec);
int sceHttp2SetAutoRedirect(int id, int enable);

/* ---------------- constants ---------------- */
#define HELPER_PORT 8791
#define DATA_DIR "/data/sxbridge-wd"
#define SETTINGS_FILE DATA_DIR "/settings.ini"
#define ADAPTER_CONF DATA_DIR "/adapter.conf"
#define LOG_FILE DATA_DIR "/helper.log"
#define GAMES_DIR "/data/homebrew/PPSA99303/rpcs3/games"
#define ADAPTER_DIR "/data/homebrew/PPSA99303/fakelib2"
#define ADAPTER_PATH ADAPTER_DIR "/libSceUserService.sprx"
#define MAX_ISOS 256
#define MAX_MAPPED 64
#define VERSION "0.1.0"

/* ---------------- state ---------------- */
typedef struct {
  int id;
  char name[256];
  char url[1024];
  uint64_t size;
  int mapped;
} iso_entry_t;

static char g_base[512];
static char g_user[128];
static char g_pass[128];
static char g_dir[256];
static iso_entry_t g_isos[MAX_ISOS];
static int g_iso_count = 0;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_net_pool = -1, g_ssl_ctx = -1, g_http_ctx = -1, g_tmpl = -1;
static char g_auth[512];
static char g_origin[512]; /* scheme://host:port */

/* ---------------- log ---------------- */
static void logmsg(const char* fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (n < 0) return;
  FILE* f = fopen(LOG_FILE, "a");
  if (f) {
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    fprintf(f, "%04d-%02d-%02d %02d:%02d:%02d %s\n", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
            tm.tm_hour, tm.tm_min, tm.tm_sec, buf);
    fclose(f);
  }
  printf("[sxbridge-wd] %s\n", buf);
  fflush(stdout);
}

/* ---------------- small utils ---------------- */
static void b64enc(const unsigned char* in, size_t n, char* out) {
  static const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t o = 0;
  for (size_t i = 0; i < n; i += 3) {
    unsigned v = (unsigned)in[i] << 16;
    if (i + 1 < n) v |= (unsigned)in[i + 1] << 8;
    if (i + 2 < n) v |= in[i + 2];
    out[o++] = t[(v >> 18) & 63];
    out[o++] = t[(v >> 12) & 63];
    out[o++] = (i + 1 < n) ? t[(v >> 6) & 63] : '=';
    out[o++] = (i + 2 < n) ? t[v & 63] : '=';
  }
  out[o] = 0;
}

static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static void url_decode(const char* in, char* out, size_t outsz) {
  size_t o = 0;
  for (size_t i = 0; in[i] && o + 1 < outsz; i++) {
    if (in[i] == '%' && in[i + 1] && in[i + 2]) {
      int h = hexval(in[i + 1]), l = hexval(in[i + 2]);
      if (h >= 0 && l >= 0) {
        out[o++] = (char)((h << 4) | l);
        i += 2;
        continue;
      }
    }
    out[o++] = in[i];
  }
  out[o] = 0;
}

static int json_escape(const char* in, char* out, size_t outsz) {
  size_t o = 0;
  for (size_t i = 0; in[i] && o + 8 < outsz; i++) {
    unsigned char c = (unsigned char)in[i];
    if (c == '"' || c == '\\') {
      out[o++] = '\\';
      out[o++] = (char)c;
    } else if (c < 0x20) {
      o += (size_t)snprintf(out + o, outsz - o, "\\u%04x", c);
    } else {
      out[o++] = (char)c;
    }
  }
  out[o] = 0;
  return (int)o;
}

/* ---------------- settings ---------------- */
static void trim_crlf(char* s) {
  size_t n = strlen(s);
  while (n && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = 0;
}

static void load_settings(void) {
  g_base[0] = g_user[0] = g_pass[0] = g_dir[0] = 0;
  FILE* f = fopen(SETTINGS_FILE, "r");
  if (!f) return;
  char line[1024];
  while (fgets(line, sizeof line, f)) {
    trim_crlf(line);
    char* eq = strchr(line, '=');
    if (!eq) continue;
    *eq = 0;
    const char* k = line;
    const char* v = eq + 1;
    if (!strcmp(k, "url")) snprintf(g_base, sizeof g_base, "%s", v);
    else if (!strcmp(k, "user")) snprintf(g_user, sizeof g_user, "%s", v);
    else if (!strcmp(k, "pass")) snprintf(g_pass, sizeof g_pass, "%s", v);
    else if (!strcmp(k, "dir")) snprintf(g_dir, sizeof g_dir, "%s", v);
  }
  fclose(f);
}

static void save_settings(void) {
  mkdir(DATA_DIR, 0777);
  FILE* f = fopen(SETTINGS_FILE, "w");
  if (!f) return;
  fprintf(f, "url=%s\nuser=%s\npass=%s\ndir=%s\n", g_base, g_user, g_pass, g_dir);
  fclose(f);
}

/* ---------------- HTTP client (sceHttp2) ---------------- */
static int http_global_init(void) {
  if (g_tmpl >= 0) return 0;
  int rc = sceNetInit();
  logmsg("sceNetInit rc=0x%x", rc);
  g_net_pool = sceNetPoolCreate("sxbridge-wd", 64 * 1024, 0);
  logmsg("netpool=0x%x", g_net_pool);
  if (g_net_pool < 0) return -1;
  g_ssl_ctx = sceSslInit(256 * 1024);
  logmsg("ssl=0x%x", g_ssl_ctx);
  if (g_ssl_ctx < 0) return -1;
  g_http_ctx = sceHttp2Init(g_net_pool, g_ssl_ctx, 256 * 1024, 1);
  logmsg("http2=0x%x", g_http_ctx);
  if (g_http_ctx < 0) return -1;
  g_tmpl = sceHttp2CreateTemplate(g_http_ctx, "sxbridge-wd/" VERSION, 3, 1);
  logmsg("tmpl=0x%x", g_tmpl);
  if (g_tmpl < 0) return -1;
  logmsg("http2 ready");
  return 0;
}

static void prepare_auth(void) {
  g_auth[0] = 0;
  if (g_user[0] || g_pass[0]) {
    char raw[300];
    int n = snprintf(raw, sizeof raw, "%s:%s", g_user, g_pass);
    char b64[512];
    b64enc((unsigned char*)raw, (size_t)n, b64);
    snprintf(g_auth, sizeof g_auth, "Basic %s", b64);
  }
  /* origin = scheme://host[:port] from g_base */
  g_origin[0] = 0;
  const char* p = strstr(g_base, "://");
  if (p) {
    const char* h = p + 3;
    const char* slash = strchr(h, '/');
    size_t n = slash ? (size_t)(slash - g_base) : strlen(g_base);
    if (n >= sizeof g_origin) n = sizeof g_origin - 1;
    memcpy(g_origin, g_base, n);
    g_origin[n] = 0;
  }
}

typedef struct {
  int status;
  unsigned char* body;
  size_t len;
} http_result_t;

static void http_result_free(http_result_t* r) {
  free(r->body);
  r->body = NULL;
  r->len = 0;
  r->status = 0;
}

/* Returns 0 if the request was made (out->status holds the HTTP status), -1 on transport error. */
static int dav_request(const char* method, const char* url, const char* range, const char* depth,
                       http_result_t* out) {
  memset(out, 0, sizeof(*out));
  if (http_global_init() != 0) return -1;
  int req = sceHttp2CreateRequestWithURL(g_tmpl, method, url, 0);
  if (req < 0) { logmsg("create req fail 0x%x url=%s", req, url); return -1; }
  sceHttp2SetResolveTimeOut(req, 10 * 1000 * 1000);
  sceHttp2SetConnectTimeOut(req, 10 * 1000 * 1000);
  sceHttp2SetSendTimeOut(req, 10 * 1000 * 1000);
  sceHttp2SetRecvTimeOut(req, 20 * 1000 * 1000);
  sceHttp2SetTimeOut(req, 40 * 1000 * 1000);
  sceHttp2SetAutoRedirect(req, 1);
  if (g_auth[0]) sceHttp2AddRequestHeader(req, "Authorization", g_auth, 0);
  if (depth) sceHttp2AddRequestHeader(req, "Depth", depth, 0);
  if (range) sceHttp2AddRequestHeader(req, "Range", range, 0);
  int rc = sceHttp2SendRequest(req, NULL, 0);
  if (rc != 0) {
    logmsg("send fail 0x%x method=%s url=%s", rc, method, url);
    sceHttp2DeleteRequest(req);
    return -1;
  }
  int st = -1;
  if (sceHttp2GetStatusCode(req, &st) != 0) st = -1;
  out->status = st;
  size_t cap = 65536, len = 0;
  unsigned char* buf = malloc(cap);
  if (!buf) { sceHttp2DeleteRequest(req); return -1; }
  for (;;) {
    if (len + 16384 > cap) {
      size_t ncap = cap * 2;
      unsigned char* nb = realloc(buf, ncap);
      if (!nb) break;
      buf = nb;
      cap = ncap;
    }
    int n = sceHttp2ReadData(req, buf + len, cap - len);
    if (n <= 0) break;
    len += (size_t)n;
    if (len > 64 * 1024 * 1024) break;
  }
  sceHttp2DeleteRequest(req);
  out->body = buf;
  out->len = len;
  return 0;
}

/* ---------------- WebDAV scan ---------------- */
static int is_iso_name(const char* s) {
  size_t n = strlen(s);
  return n > 4 && strcasecmp(s + n - 4, ".iso") == 0;
}

static void build_dir_url(char* out, size_t n) {
  char base[512];
  snprintf(base, sizeof base, "%s", g_base);
  size_t bl = strlen(base);
  while (bl && base[bl - 1] == '/') base[--bl] = 0;
  char dir[300];
  snprintf(dir, sizeof dir, "%s", g_dir);
  size_t dl = strlen(dir);
  while (dl && dir[dl - 1] == '/') dir[--dl] = 0;
  if (dir[0] == '/')
    snprintf(out, n, "%s%s/", base, dir);
  else if (dir[0])
    snprintf(out, n, "%s/%s/", base, dir);
  else
    snprintf(out, n, "%s/", base);
}

/* find "getcontentlength" tag value in [p, end) */
static int find_content_length(const char* p, const char* end, uint64_t* out) {
  const char* q = p;
  while (q < end) {
    const char* t = strstr(q, "getcontentlength");
    if (!t || t >= end) return 0;
    const char* gt = memchr(t, '>', (size_t)(end - t));
    if (!gt) return 0;
    gt++;
    uint64_t v = 0;
    int any = 0;
    while (gt < end && *gt >= '0' && *gt <= '9') {
      v = v * 10 + (uint64_t)(*gt - '0');
      gt++;
      any = 1;
    }
    if (any) { *out = v; return 1; }
    q = t + 16;
  }
  return 0;
}

static int dav_scan(void) {
  char url[1024];
  build_dir_url(url, sizeof url);
  prepare_auth();
  logmsg("scan %s", url);
  http_result_t r;
  if (dav_request("PROPFIND", url, NULL, "1", &r) != 0) return -1;
  logmsg("scan status=%d bytes=%zu", r.status, r.len);
  if (r.status != 207 && r.status != 200) { http_result_free(&r); return -1; }
  char* xml = malloc(r.len + 1);
  if (!xml) { http_result_free(&r); return -1; }
  memcpy(xml, r.body, r.len);
  xml[r.len] = 0;
  http_result_free(&r);

  pthread_mutex_lock(&g_lock);
  g_iso_count = 0;
  const char* p = xml;
  const char* end = xml + strlen(xml);
  while (p < end && g_iso_count < MAX_ISOS) {
    const char* h = strstr(p, "href");
    if (!h) break;
    /* must be a tag name: preceded by '<' or ':' and followed by '>' */
    const char* h2 = h + 4;
    while (h2 < end && (*h2 == ' ' || *h2 == '\t')) h2++;
    if (h2 >= end || *h2 != '>') { p = h + 4; continue; }
    const char* vs = h2 + 1;
    const char* ve = memchr(vs, '<', (size_t)(end - vs));
    if (!ve) break;
    char href[768];
    size_t hl = (size_t)(ve - vs);
    if (hl >= sizeof href) hl = sizeof href - 1;
    memcpy(href, vs, hl);
    href[hl] = 0;
    trim_crlf(href);
    /* next response block boundary (next "href" after this closing </...href> tag) */
    const char* after_close = memchr(ve, '>', (size_t)(end - ve));
    const char* next = strstr(after_close ? after_close + 1 : ve, "href");
    const char* lim = next ? next : end;
    uint64_t sz = 0;
    find_content_length(ve, lim, &sz);

    char dec[768];
    url_decode(href, dec, sizeof dec);
    size_t dl = strlen(dec);
    if (dl > 1 && dec[dl - 1] == '/') { p = ve; continue; } /* collection */
    const char* bn = strrchr(dec, '/');
    bn = bn ? bn + 1 : dec;
    if (!is_iso_name(bn)) { p = ve; continue; }

    iso_entry_t* e = &g_isos[g_iso_count];
    memset(e, 0, sizeof(*e));
    e->id = g_iso_count;
    snprintf(e->name, sizeof e->name, "%s", bn);
    /* full url: origin + href (href is the encoded path) */
    if (strncmp(href, "http://", 7) == 0 || strncmp(href, "https://", 8) == 0)
      snprintf(e->url, sizeof e->url, "%s", href);
    else if (href[0] == '/')
      snprintf(e->url, sizeof e->url, "%s%s", g_origin, href);
    else
      snprintf(e->url, sizeof e->url, "%s/%s", g_origin, href);
    e->size = sz;
    e->mapped = 0;
    g_iso_count++;
    p = ve;
  }
  pthread_mutex_unlock(&g_lock);
  free(xml);
  logmsg("scan found %d iso(s)", g_iso_count);
  return g_iso_count;
}

/* ---------------- placeholders / adapter.conf ---------------- */
static void placeholder_path(int id, char* out, size_t n) {
  snprintf(out, n, GAMES_DIR "/sxbridge-wd-%d.iso", id);
}

static void write_adapter_conf(void) {
  mkdir(DATA_DIR, 0777);
  FILE* f = fopen(ADAPTER_CONF, "w");
  if (!f) return;
  fprintf(f, "# sxbridge-wd adapter map: id<TAB>url<TAB>size<TAB>placeholder\n");
  for (int i = 0; i < g_iso_count; i++) {
    if (!g_isos[i].mapped) continue;
    char ph[512];
    placeholder_path(g_isos[i].id, ph, sizeof ph);
    fprintf(f, "%d\t%s\t%llu\t%s\n", g_isos[i].id, g_isos[i].url,
            (unsigned long long)g_isos[i].size, ph);
  }
  fclose(f);
}

static int map_iso(int id) {
  if (id < 0 || id >= g_iso_count) return -1;
  iso_entry_t* e = &g_isos[id];
  mkdir(GAMES_DIR, 0777);
  char ph[512];
  placeholder_path(id, ph, sizeof ph);
  int fd = open(ph, O_CREAT | O_RDWR | O_TRUNC, 0666);
  if (fd < 0) { logmsg("placeholder open fail %s errno=%d", ph, errno); return -1; }
  if (ftruncate(fd, (off_t)e->size) != 0) { logmsg("ftruncate fail errno=%d", errno); close(fd); return -1; }
  close(fd);
  e->mapped = 1;
  write_adapter_conf();
  logmsg("mapped id=%d %s (%llu bytes)", id, e->name, (unsigned long long)e->size);
  return 0;
}

static void unmap_all(void) {
  for (int i = 0; i < g_iso_count; i++) {
    if (!g_isos[i].mapped) continue;
    char ph[512];
    placeholder_path(i, ph, sizeof ph);
    unlink(ph);
    g_isos[i].mapped = 0;
  }
  write_adapter_conf();
}

/* ---------------- HTTP server ---------------- */
static void send_all(int fd, const void* data, size_t n) {
  const char* p = (const char*)data;
  while (n) {
    ssize_t w = send(fd, p, n, 0);
    if (w <= 0) break;
    p += w;
    n -= (size_t)w;
  }
}

static void send_resp(int fd, int code, const char* reason, const char* ctype, const void* body, size_t len) {
  char hdr[512];
  int n = snprintf(hdr, sizeof hdr,
                   "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n"
                   "Cache-Control: no-store\r\n\r\n",
                   code, reason, ctype, len);
  send_all(fd, hdr, (size_t)n);
  if (len) send_all(fd, body, len);
}

static void send_json(int fd, int code, const char* reason, const char* json) {
  send_resp(fd, code, reason, "application/json; charset=utf-8", json, strlen(json));
}

static void json_status(char* out, size_t n) {
  int mapped = 0;
  pthread_mutex_lock(&g_lock);
  for (int i = 0; i < g_iso_count; i++) mapped += g_isos[i].mapped ? 1 : 0;
  int cnt = g_iso_count;
  pthread_mutex_unlock(&g_lock);
  snprintf(out, n,
           "{\"ok\":true,\"app\":\"sxbridge-wd\",\"version\":\"" VERSION "\",\"port\":%d,"
           "\"configured\":%s,\"iso_count\":%d,\"mapped_count\":%d,\"adapter_installed\":%s}",
           HELPER_PORT, g_base[0] ? "true" : "false", cnt, mapped,
           access(ADAPTER_PATH, F_OK) == 0 ? "true" : "false");
}

static void json_isos(char* out, size_t n) {
  size_t o = 0;
  o += (size_t)snprintf(out + o, n - o, "{\"ok\":true,\"isos\":[");
  pthread_mutex_lock(&g_lock);
  for (int i = 0; i < g_iso_count && o + 512 < n; i++) {
    char esc[512];
    json_escape(g_isos[i].name, esc, sizeof esc);
    o += (size_t)snprintf(out + o, n - o, "%s{\"id\":%d,\"name\":\"%s\",\"size\":%llu,\"mapped\":%s}",
                          i ? "," : "", g_isos[i].id, esc,
                          (unsigned long long)g_isos[i].size, g_isos[i].mapped ? "true" : "false");
  }
  pthread_mutex_unlock(&g_lock);
  snprintf(out + o, n - o, "]}");
}

static void url_decode_form(const char* in, char* out, size_t outsz) {
  size_t o = 0;
  for (size_t i = 0; in[i] && o + 1 < outsz; i++) {
    if (in[i] == '+') out[o++] = ' ';
    else if (in[i] == '%' && in[i + 1] && in[i + 2]) {
      int h = hexval(in[i + 1]), l = hexval(in[i + 2]);
      if (h >= 0 && l >= 0) { out[o++] = (char)((h << 4) | l); i += 2; }
    } else out[o++] = in[i];
  }
  out[o] = 0;
}

static void form_get(const char* body, const char* key, char* out, size_t outsz) {
  out[0] = 0;
  size_t kl = strlen(key);
  const char* p = body;
  while (p && *p) {
    const char* amp = strchr(p, '&');
    size_t len = amp ? (size_t)(amp - p) : strlen(p);
    if (len > kl && strncmp(p, key, kl) == 0 && p[kl] == '=') {
      char tmp[1024];
      size_t vl = len - kl - 1;
      if (vl >= sizeof tmp) vl = sizeof tmp - 1;
      memcpy(tmp, p + kl + 1, vl);
      tmp[vl] = 0;
      url_decode_form(tmp, out, outsz);
      return;
    }
    p = amp ? amp + 1 : NULL;
  }
}

static void handle_raw(int fd, const char* query) {
  int id = -1;
  unsigned long long off = 0, len = 0;
  char q[512];
  snprintf(q, sizeof q, "%s", query ? query : "");
  char* p = q;
  while (p && *p) {
    char* amp = strchr(p, '&');
    if (amp) *amp = 0;
    if (strncmp(p, "id=", 3) == 0) id = atoi(p + 3);
    else if (strncmp(p, "off=", 4) == 0) off = strtoull(p + 4, NULL, 10);
    else if (strncmp(p, "len=", 4) == 0) len = strtoull(p + 4, NULL, 10);
    p = amp ? amp + 1 : NULL;
  }
  if (id < 0 || id >= g_iso_count || len == 0) { send_resp(fd, 400, "Bad Request", "text/plain", "bad", 3); return; }
  iso_entry_t* e = &g_isos[id];
  if (off + len > e->size) {
    if (off >= e->size) len = 0;
    else len = e->size - off;
  }
  if (len == 0) { send_resp(fd, 416, "Range Not Satisfiable", "text/plain", "", 0); return; }
  char range[64];
  snprintf(range, sizeof range, "bytes=%llu-%llu", off, off + len - 1);
  http_result_t r;
  if (dav_request("GET", e->url, range, NULL, &r) != 0) {
    send_resp(fd, 502, "Bad Gateway", "text/plain", "webdav", 6);
    return;
  }
  if (r.status != 206 && r.status != 200) {
    logmsg("raw id=%d off=%llu len=%llu status=%d", id, off, len, r.status);
    http_result_free(&r);
    send_resp(fd, 502, "Bad Gateway", "text/plain", "upstream", 8);
    return;
  }
  size_t n = r.len < len ? r.len : (size_t)len;
  send_resp(fd, 200, "OK", "application/octet-stream", r.body, n);
  http_result_free(&r);
}

static void handle_request(int fd) {
  const size_t BUFSZ = 65536;
  char* buf = malloc(BUFSZ);
  if (!buf) return;
  size_t used = 0;
  ssize_t n;
  char* hdr_end = NULL;
  while (used + 1 < BUFSZ) {
    n = recv(fd, buf + used, BUFSZ - 1 - used, 0);
    if (n <= 0) break;
    used += (size_t)n;
    buf[used] = 0;
    hdr_end = strstr(buf, "\r\n\r\n");
    if (hdr_end) break;
  }
  if (!hdr_end) { free(buf); return; }
  *hdr_end = 0;
  char* body = hdr_end + 4;
  size_t hdr_len = (size_t)(hdr_end - buf);

  /* parse first line */
  char method[16] = "", path[1024] = "";
  sscanf(buf, "%15s %1023s", method, path);
  char* query = strchr(path, '?');
  if (query) { *query = 0; query++; }

  /* content-length */
  size_t content_len = 0;
  char* cl = strstr(buf, "\r\nContent-Length:");
  if (!cl) cl = strstr(buf, "\r\ncontent-length:");
  if (cl) content_len = (size_t)strtoul(cl + 17, NULL, 10);
  if (content_len > 0) {
    size_t have = used - (size_t)(body - buf);
    while (have < content_len && have + 1 < BUFSZ) {
      n = recv(fd, buf + used, BUFSZ - 1 - used, 0);
      if (n <= 0) break;
      used += (size_t)n;
      have += (size_t)n;
    }
    buf[used] = 0;
    if (have > content_len) have = content_len;
    if (have < content_len) content_len = have;
    body[content_len] = 0;
  } else {
    body[0] = 0;
  }
  (void)hdr_len;

  if (!strcmp(method, "GET") && (!strcmp(path, "/") || !strcmp(path, "/index.html"))) {
    send_resp(fd, 200, "OK", "text/html; charset=utf-8", UI_HTML, sizeof(UI_HTML) - 1);
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/status")) {
    char out[1024];
    json_status(out, sizeof out);
    send_json(fd, 200, "OK", out);
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/settings")) {
    char out[1024], u[512], d[512];
    json_escape(g_user, u, sizeof u);
    json_escape(g_dir, d, sizeof d);
    snprintf(out, sizeof out, "{\"ok\":true,\"settings\":{\"url\":\"%s\",\"user\":\"%s\",\"dir\":\"%s\",\"pass_set\":%s}}",
             g_base, u, d, g_pass[0] ? "true" : "false");
    send_json(fd, 200, "OK", out);
  } else if (!strcmp(method, "POST") && !strcmp(path, "/api/settings")) {
    char v[512];
    form_get(body, "url", v, sizeof v); snprintf(g_base, sizeof g_base, "%s", v);
    form_get(body, "user", v, sizeof v); snprintf(g_user, sizeof g_user, "%s", v);
    form_get(body, "pass", v, sizeof v); if (v[0]) snprintf(g_pass, sizeof g_pass, "%s", v);
    form_get(body, "dir", v, sizeof v); snprintf(g_dir, sizeof g_dir, "%s", v);
    save_settings();
    prepare_auth();
    send_json(fd, 200, "OK", "{\"ok\":true}");
  } else if (!strcmp(method, "POST") && !strcmp(path, "/api/scan")) {
    prepare_auth();
    int cnt = dav_scan();
    char out[256];
    snprintf(out, sizeof out, "{\"ok\":%s,\"count\":%d}", cnt >= 0 ? "true" : "false", cnt < 0 ? 0 : cnt);
    send_json(fd, 200, "OK", out);
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/isos")) {
    char* out = malloc(65536);
    if (!out) { free(buf); send_json(fd, 500, "Error", "{\"ok\":false}"); return; }
    json_isos(out, 65536);
    send_json(fd, 200, "OK", out);
    free(out);
  } else if (!strcmp(method, "POST") && !strcmp(path, "/api/map")) {
    int id = -1;
    if (query) { char q[256]; snprintf(q, sizeof q, "%s", query); char* p = strstr(q, "id="); if (p) id = atoi(p + 3); }
    int rc = map_iso(id);
    send_json(fd, rc == 0 ? 200 : 500, rc == 0 ? "OK" : "Error", rc == 0 ? "{\"ok\":true}" : "{\"ok\":false}");
  } else if (!strcmp(method, "POST") && !strcmp(path, "/api/unmap-all")) {
    unmap_all();
    send_json(fd, 200, "OK", "{\"ok\":true}");
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/raw")) {
    handle_raw(fd, query);
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/log")) {
    FILE* f = fopen(LOG_FILE, "r");
    char out[8192];
    size_t o = 0;
    if (f) {
      fseek(f, 0, SEEK_END);
      long sz = ftell(f);
      if (sz > 6000) fseek(f, sz - 6000, SEEK_SET); else fseek(f, 0, SEEK_SET);
      o = fread(out, 1, sizeof out - 1, f);
      fclose(f);
    }
    out[o] = 0;
    send_resp(fd, 200, "OK", "text/plain; charset=utf-8", out, o);
  } else {
    send_resp(fd, 404, "Not Found", "text/plain", "not found", 9);
  }
  free(buf);
}

static void* conn_thread(void* arg) {
  int fd = (int)(intptr_t)arg;
  handle_request(fd);
  close(fd);
  return NULL;
}

static void* server_thread(void* arg) {
  (void)arg;
  int srv = socket(AF_INET, SOCK_STREAM, 0);
  if (srv < 0) { logmsg("socket fail"); return NULL; }
  int one = 1;
  setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof sa);
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_ANY);
  sa.sin_port = htons(HELPER_PORT);
  if (bind(srv, (struct sockaddr*)&sa, sizeof sa) != 0) { logmsg("bind fail errno=%d", errno); close(srv); return NULL; }
  if (listen(srv, 16) != 0) { logmsg("listen fail errno=%d", errno); close(srv); return NULL; }
  logmsg("HTTP server on 0.0.0.0:%d", HELPER_PORT);
  for (;;) {
    int c = accept(srv, NULL, NULL);
    if (c < 0) { usleep(10000); continue; }
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 512 * 1024);
    if (pthread_create(&t, &attr, conn_thread, (void*)(intptr_t)c) == 0) pthread_detach(t);
    else { handle_request(c); close(c); }
    pthread_attr_destroy(&attr);
  }
  return NULL;
}

int main(void) {
  mkdir(DATA_DIR, 0777);
  load_settings();
  prepare_auth();
  logmsg("sxbridge-wd " VERSION " starting");
  server_thread(NULL);
  return 0;
}
