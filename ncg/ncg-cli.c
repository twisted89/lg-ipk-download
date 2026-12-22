/* ncg-cli.c -- standalone CLI for NCG operations (no Node dependency)
 *
 * The RO exchange must stay in one process: the DH private key used to
 * decrypt the RO response lives in memory only, so `init`, `request` and
 * `save` as separate processes can never work. `exchange` does the whole
 * round trip and speaks a tiny stdout/stdin protocol:
 *
 *   ncg-cli exchange <so> <device_id> <secret_dir> <sid>
 *                   [--verify-file <path>]
 *     1. dlopen + NCG_Init, then writes "REQ <len>\n" followed by exactly
 *        <len> bytes of RO request body to stdout
 *     2. reads the RO response from stdin until EOF
 *     3. NCG_SaveROResponseMsg, then walks the in-memory license list and
 *        prints one JSON line: {"initRc":N,"saveRc":"0x........",
 *        "licenses":[{"cid":...,"cekB64":...},...],"verified":true|false|null}
 *        (verified is only reported when --verify-file is given; null
 *        otherwise). Diagnostics go to stderr only.
 *
 *   ncg-cli ceklist <so> <device_id> <secret_dir>
 *     Init and print the in-memory license list as a JSON array.
 *
 *   ncg-cli addlicense <so> <device_id> <secret_dir> <xml_file>
 *     Init and feed a license XML via _ncg_AddLicenseXML; prints rc as hex.
 *
 * Build: 32-bit ARM soft-float, dynamically linked against the TV's own
 * glibc 2.24 via a fake --sysroot (static binaries fail every dlopen on
 * the TV). See build.sh.
 */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *g_lib = NULL;
static void *g_agent = NULL;

typedef int (*NCG_Init_t)(void **, const char *, const char *, const char *);
typedef int (*NCG_EnableLog_t)(int);
typedef int (*NCG_EnableLogParsedXML_t)(int);
typedef int (*NCG_MakeRORequestMsgWithSSID_t)(void *, const char *, char *, int *);
typedef int (*NCG_SaveROResponseMsg_t)(void *, const char *);
typedef int (*ncg_AddLicenseXML_t)(void *, const char *);
typedef int (*NCG_OpenAndVerifyFile_t)(const char *, int, int, int, int,
                                       void **);
typedef void *(*NCG_GetCEKForce_t)(void *, void *);

static void die(const char *msg) {
  fprintf(stderr, "error: %s\n", msg);
  exit(1);
}

static void *load_sym(const char *name, int required) {
  void *fn = dlsym(g_lib, name);
  if (!fn && required) {
    fprintf(stderr, "error: %s not found in libncg_agent\n", name);
    exit(1);
  }
  return fn;
}

/* libncg_agent.so.1.0.0 declares NEEDED only for libgcc_s.so.1 and
 * libc.so.6, but it references OpenSSL BN_ and DH_ functions,
 * OPENSSL_cleanse and pthread_mutex_* symbols with no corresponding
 * NEEDED entries. Pre-load those providers with RTLD_GLOBAL so the
 * agent's undefined symbols resolve when it is dlopen()ed. */
static void preload_dep(const char *const paths[], const char *what) {
  int i;
  for (i = 0; paths[i]; i++) {
    void *h;
    (void)dlerror();
    h = dlopen(paths[i], RTLD_NOW | RTLD_GLOBAL);
    if (h) return;
  }
  fprintf(stderr, "error: failed to pre-load %s (tried: %s)\n", what,
          paths[0]);
  exit(1);
}

/* dlopen + enable the library log + resolve the symbols every command
 * needs. Logging goes to /var/log/ncgdrm-*.log: the CEK fallback capture
 * path when the driver dies before printing its JSON line. */
static void open_lib(const char *lib_path) {
  static const char *const pthread_paths[] = {"/lib/libpthread.so.0",
                                              "/usr/lib/libpthread.so.0",
                                              NULL};
  static const char *const crypto_paths[] = {"/usr/lib/libcrypto.so.1.0.0",
                                             "/lib/libcrypto.so.1.0.0",
                                             "/usr/lib/libcrypto.so.1",
                                             NULL};
  preload_dep(pthread_paths, "libpthread");
  preload_dep(crypto_paths, "libcrypto");
  g_lib = dlopen(lib_path, RTLD_NOW | RTLD_LOCAL);
  if (!g_lib) {
    fprintf(stderr, "error: dlopen(%s) failed: %s\n", lib_path, dlerror());
    exit(1);
  }
  NCG_EnableLog_t enlog =
      (NCG_EnableLog_t)load_sym("NCG_EnableLog", 0);
  if (enlog) enlog(1);
  NCG_EnableLogParsedXML_t enxml =
      (NCG_EnableLogParsedXML_t)load_sym("NCG_EnableLogParsedXML", 0);
  if (enxml) enxml(1);
}

static int do_init(const char *device_id, const char *secret_dir) {
  NCG_Init_t init = (NCG_Init_t)load_sym("NCG_Init", 1);
  g_agent = NULL;
  return init(&g_agent, device_id, "webostv", secret_dir);
}

static void b64_encode(const unsigned char *in, size_t len, char *out) {
  static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t i = 0, o = 0;
  while (i + 3 <= len) {
    unsigned v = ((unsigned)in[i] << 16) | ((unsigned)in[i + 1] << 8) | in[i + 2];
    out[o++] = tbl[(v >> 18) & 63];
    out[o++] = tbl[(v >> 12) & 63];
    out[o++] = tbl[(v >> 6) & 63];
    out[o++] = tbl[v & 63];
    i += 3;
  }
  if (len - i == 1) {
    unsigned v = (unsigned)in[i] << 16;
    out[o++] = tbl[(v >> 18) & 63];
    out[o++] = tbl[(v >> 12) & 63];
    out[o++] = '=';
    out[o++] = '=';
  } else if (len - i == 2) {
    unsigned v = ((unsigned)in[i] << 16) | ((unsigned)in[i + 1] << 8);
    out[o++] = tbl[(v >> 18) & 63];
    out[o++] = tbl[(v >> 12) & 63];
    out[o++] = tbl[(v >> 6) & 63];
    out[o++] = '=';
  }
  out[o] = '\0';
}

/* In-memory license list layout (RE'd from libncg_agent.so.2.0.0 and
 * verified identical in .so.1.0.0 by disassembly):
 *   agent+0x314 = int count, agent+0x318 = list head
 *   node+0x02   = 32-byte zero-padded cid (ASCII hex)
 *   node+0x23   = 32-byte CEK (aes_key || ctr_iv)
 *   node+0x94   = next node
 * Prints the list as a JSON array on stdout; returns the node count. */
static int print_ceklist_json(void) {
  int count = *(int *)((char *)g_agent + 0x314);
  void *node = *(void **)((char *)g_agent + 0x318);
  int n = 0;
  putchar('[');
  while (node && n < 64 && n <= count) {
    char cid[33];
    char b64[48];
    memset(cid, 0, sizeof(cid));
    memcpy(cid, (char *)node + 0x02, 32);
    b64_encode((const unsigned char *)((char *)node + 0x23), 32, b64);
    if (n) putchar(',');
    printf("{\"cid\":\"%s\",\"cekB64\":\"%s\"}", cid, b64);
    n++;
    node = *(void **)((char *)node + 0x94);
  }
  puts("]");
  return n;
}

/* Same walk as print_ceklist_json, but builds the JSON array in a buffer
 * instead of printing it: cmd_exchange prints the whole result document
 * in one printf, after every agent call that logs to stdout. */
static int build_ceklist_json(char *buf, size_t cap) {
  int count = *(int *)((char *)g_agent + 0x314);
  void *node = *(void **)((char *)g_agent + 0x318);
  int n = 0;
  size_t off = 0;
  if (cap < 2) return 0;
  off += (size_t)snprintf(buf + off, cap - off, "[");
  while (node && n < 64 && n <= count && off + 128 < cap) {
    char cid[33];
    char b64[48];
    memset(cid, 0, sizeof(cid));
    memcpy(cid, (char *)node + 0x02, 32);
    b64_encode((const unsigned char *)((char *)node + 0x23), 32, b64);
    off += (size_t)snprintf(buf + off, cap - off, "%s{\"cid\":\"%s\",\"cekB64\":\"%s\"}",
                            n ? "," : "", cid, b64);
    n++;
    node = *(void **)((char *)node + 0x94);
  }
  snprintf(buf + off, cap - off, "]");
  return n;
}

/* Verify a picked NCG file against the just-saved license: open it with
 * the 6-arg NCG_OpenAndVerifyFile (the library writes *out unconditionally
 * at entry, so a 5-arg call segfaults) and fetch the CEK from the handle.
 * Returns 1 if the handle CEK matches licenses[0]'s CEK, 0 otherwise,
 * -1 if the file could not be opened/verified. */
static int verify_file(const char *path, const char *first_cek_b64) {
  NCG_OpenAndVerifyFile_t openvf =
      (NCG_OpenAndVerifyFile_t)load_sym("NCG_OpenAndVerifyFile", 1);
  NCG_GetCEKForce_t getcek =
      (NCG_GetCEKForce_t)load_sym("NCG_GetCEKForce", 1);
  void *handle = NULL;
  int rc = openvf(path, 1, 1, 0, 0, &handle);
  if (rc != 0 || !handle) {
    fprintf(stderr, "error: NCG_OpenAndVerifyFile(%s) rc=%d\n", path, rc);
    return -1;
  }
  void *cek = getcek(g_agent, handle);
  if (!cek) return -1;
  char b64[48];
  b64_encode((const unsigned char *)cek, 32, b64);
  return (first_cek_b64 && strcmp(b64, first_cek_b64) == 0) ? 1 : 0;
}

static void usage(void) {
  fprintf(stderr,
          "Usage:\n"
          "  ncg-cli exchange <so> <device_id> <secret_dir> <sid>"
          " [--verify-file <path>]\n"
          "  ncg-cli ceklist <so> <device_id> <secret_dir>\n"
          "  ncg-cli addlicense <so> <device_id> <secret_dir> <xml_file>\n");
}

static void cmd_exchange(int argc, char *argv[]) {
  if (argc < 6) die("usage: ncg-cli exchange <so> <device_id> <secret_dir> <sid> [--verify-file <path>]");
  const char *so = argv[2];
  const char *device_id = argv[3];
  const char *secret_dir = argv[4];
  const char *sid = argv[5];
  const char *verify_path = NULL;
  for (int i = 6; i < argc; i++) {
    if (strcmp(argv[i], "--verify-file") == 0 && i + 1 < argc) {
      verify_path = argv[++i];
    } else if (strncmp(argv[i], "--verify-file=", 14) == 0) {
      verify_path = argv[i] + 14;
    } else {
      fprintf(stderr, "error: unknown exchange option: %s\n", argv[i]);
      exit(1);
    }
  }

  open_lib(so);
  int init_rc = do_init(device_id, secret_dir);
  if (init_rc != 0 || !g_agent) {
    fprintf(stderr, "error: NCG_Init rc=%d\n", init_rc);
    exit(1);
  }

  NCG_MakeRORequestMsgWithSSID_t make =
      (NCG_MakeRORequestMsgWithSSID_t)load_sym("NCG_MakeRORequestMsgWithSSID", 1);
  char body[8192];
  int len = sizeof(body);
  int rc = make(g_agent, sid, body, &len);
  if (rc != 0 || len <= 0 || len >= (int)sizeof(body)) {
    fprintf(stderr, "error: NCG_MakeRORequestMsgWithSSID rc=%d len=%d\n", rc, len);
    exit(1);
  }
  printf("REQ %d\n", len);
  fwrite(body, 1, (size_t)len, stdout);
  fflush(stdout);

  /* Read the RO response from stdin until EOF (the driver ends stdin
   * after writing the POST response). */
  static char resp[262144];
  size_t n = fread(resp, 1, sizeof(resp) - 1, stdin);
  resp[n] = '\0';

  NCG_SaveROResponseMsg_t save =
      (NCG_SaveROResponseMsg_t)load_sym("NCG_SaveROResponseMsg", 1);
  int save_rc = save(g_agent, resp);
  /* 0xF0000422: license accepted, DB save refused by design (expected for
   * <verificationmethod>online); the license is still in memory. */

  /* Build the whole result document in memory first: NCG calls log to
   * stdout, and those lines must not land inside the JSON. Print it in
   * a single printf once every agent call has finished. */
  char ceklist[8192];
  int n_licenses = build_ceklist_json(ceklist, sizeof(ceklist));
  const char *verified = "null";
  if (verify_path) {
    /* Re-walk to fetch licenses[0].cekB64 without reparsing stdout. */
    void *node = *(void **)((char *)g_agent + 0x318);
    char first_b64[48] = "";
    if (node) {
      b64_encode((const unsigned char *)((char *)node + 0x23), 32, first_b64);
    }
    if (n_licenses == 0 || !first_b64[0]) {
      verified = "false";
    } else {
      verified = (verify_file(verify_path, first_b64) == 1) ? "true" : "false";
    }
  }
  printf("{\"initRc\":%d,\"saveRc\":\"0x%08x\",\"licenses\":%s,\"verified\":%s}\n",
         init_rc, (unsigned int)save_rc, ceklist, verified);
  fflush(stdout);
  return;
}

static void cmd_ceklist(int argc, char *argv[]) {
  if (argc != 5) die("usage: ncg-cli ceklist <so> <device_id> <secret_dir>");
  open_lib(argv[2]);
  int init_rc = do_init(argv[3], argv[4]);
  if (init_rc != 0 || !g_agent) {
    fprintf(stderr, "error: NCG_Init rc=%d\n", init_rc);
    exit(1);
  }
  print_ceklist_json();
}

static void cmd_addlicense(int argc, char *argv[]) {
  if (argc != 6) die("usage: ncg-cli addlicense <so> <device_id> <secret_dir> <xml_file>");
  open_lib(argv[2]);
  int init_rc = do_init(argv[3], argv[4]);
  if (init_rc != 0 || !g_agent) {
    fprintf(stderr, "error: NCG_Init rc=%d\n", init_rc);
    exit(1);
  }
  FILE *f = fopen(argv[5], "r");
  if (!f) die("cannot open XML file");
  static char xml[131072];
  size_t n = fread(xml, 1, sizeof(xml) - 1, f);
  fclose(f);
  xml[n] = '\0';

  ncg_AddLicenseXML_t addxml =
      (ncg_AddLicenseXML_t)load_sym("_ncg_AddLicenseXML", 1);
  int rc = addxml(g_agent, xml);
  printf("0x%08x\n", (unsigned int)rc);
}

int main(int argc, char *argv[]) {
  if (argc < 2) {
    usage();
    return 1;
  }
  if (strcmp(argv[1], "exchange") == 0) cmd_exchange(argc, argv);
  else if (strcmp(argv[1], "ceklist") == 0) cmd_ceklist(argc, argv);
  else if (strcmp(argv[1], "addlicense") == 0) cmd_addlicense(argc, argv);
  else {
    fprintf(stderr, "Unknown command: %s\n", argv[1]);
    usage();
    return 1;
  }
  return 0;
}
