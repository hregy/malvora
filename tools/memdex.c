/* memdex — external DEX dumper for the MALVORA lab (runs as root on the phone, no injection into the target).
 *
 *   memdex <pid> <outdir> [--all]
 *
 * Walks /proc/<pid>/maps, reads every readable mapping through /proc/<pid>/mem and writes out every DEX it finds:
 *   - classic magic "dex\n03x\0" at any 4-byte aligned offset
 *   - header-layout match (header_size 0x70 + endian tag 0x12345678 at +0x24) for payloads whose magic was wiped
 * A dex spanning several adjacent mappings is read in one go from /proc/<pid>/mem. Duplicates (same file_size + same
 * first 64 bytes after the header) are skipped. Without --all, file-backed mappings under /system, /apex, /vendor,
 * /product and .oat/.odex/.vdex/.art files are ignored (framework dex, not the app's).
 * Because nothing is injected, anti-frida / anti-hook logic in the sample cannot see this dumper.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

static int all = 0;
static int ndump = 0;
static uint64_t seen_sig[4096]; static int nseen = 0;

static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 1469598103934665603ULL; for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ULL; } return h; }

static ssize_t pread_all(int fd, void *buf, size_t n, off_t off) {
    size_t got = 0;
    while (got < n) { ssize_t r = pread(fd, (char *)buf + got, n - got, off + got); if (r <= 0) break; got += r; }
    return got;
}

static void dump(int memfd, uint64_t addr, uint32_t fsz, const char *outdir, const char *tag, const char *why) {
    if (fsz < 0x70 || fsz > 128u * 1024 * 1024) return;
    unsigned char *buf = malloc(fsz);
    if (!buf) return;
    ssize_t got = pread_all(memfd, buf, fsz, (off_t)addr);
    if (got < 0x70) { free(buf); return; }
    uint64_t sig = fnv(buf + 0x20, 64) ^ ((uint64_t)fsz << 32);
    for (int i = 0; i < nseen; i++) if (seen_sig[i] == sig) { free(buf); return; }
    if (nseen < 4096) seen_sig[nseen++] = sig;
    if (memcmp(buf, "dex\n", 4) != 0) memcpy(buf, "dex\n035\0", 8);   /* restore a wiped magic so jadx/androguard accept it */
    char path[512]; snprintf(path, sizeof path, "%s/%03d_%s_%llx_%u%s.dex", outdir, ++ndump, tag, (unsigned long long)addr, fsz, (size_t)got < fsz ? "_partial" : "");
    int o = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (o >= 0) { write(o, buf, got); close(o); }
    printf("dex %s size=%u got=%zd at 0x%llx (%s) -> %s\n", tag, fsz, got, (unsigned long long)addr, why, path);
    free(buf);
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: memdex <pid> <outdir> [--all]\n"); return 2; }
    int pid = atoi(argv[1]); const char *outdir = argv[2]; all = argc > 3 && !strcmp(argv[3], "--all");
    mkdir(outdir, 0755);
    char p[64]; snprintf(p, sizeof p, "/proc/%d/maps", pid);
    FILE *maps = fopen(p, "r"); if (!maps) { perror("maps"); return 1; }
    snprintf(p, sizeof p, "/proc/%d/mem", pid);
    int memfd = open(p, O_RDONLY); if (memfd < 0) { perror("mem"); return 1; }
    char line[1024]; size_t scanned = 0;
    while (fgets(line, sizeof line, maps)) {
        unsigned long long s, e; char perm[8] = {0}; char name[512] = {0};
        if (sscanf(line, "%llx-%llx %7s %*s %*s %*s %511[^\n]", &s, &e, perm, name) < 3) continue;
        if (perm[0] != 'r') continue;
        uint64_t sz = e - s; if (sz < 4096 || sz > 512ull * 1024 * 1024) continue;
        if (!all && name[0] == '/' && (!strncmp(name, "/system", 7) || !strncmp(name, "/apex", 5) || !strncmp(name, "/vendor", 7) || !strncmp(name, "/product", 8) || !strncmp(name, "/system_ext", 11))) continue;
        if (!all && (strstr(name, ".oat") || strstr(name, ".odex") || strstr(name, ".vdex") || strstr(name, ".art") || strstr(name, ".so") || strstr(name, ".ttf") || strstr(name, ".png") || strstr(name, "/dev/"))) continue;
        unsigned char *buf = malloc(sz); if (!buf) continue;
        ssize_t got = pread_all(memfd, buf, sz, (off_t)s); if (got < 0x70) { free(buf); continue; }
        scanned += got;
        for (ssize_t i = 0; i + 0x70 <= got; i += 4) {
            int magic = !memcmp(buf + i, "dex\n", 4) && buf[i + 7] == 0;
            int layout = *(uint32_t *)(buf + i + 0x24) == 0x70 && *(uint32_t *)(buf + i + 0x28) == 0x12345678;
            if (!(magic || layout)) continue;
            uint32_t fsz = *(uint32_t *)(buf + i + 0x20);
            uint32_t hdr = *(uint32_t *)(buf + i + 0x24);
            if (hdr != 0x70 || fsz < 0x70 || fsz > 128u * 1024 * 1024) continue;
            /* string_ids_off (0x3c) must be inside the file and map_off (0x34) too */
            uint32_t map_off = *(uint32_t *)(buf + i + 0x34), str_off = *(uint32_t *)(buf + i + 0x3c);
            if (map_off >= fsz || (str_off && str_off >= fsz)) continue;
            dump(memfd, s + i, fsz, outdir, name[0] ? "file" : "anon", magic ? "magic" : "header-layout");
            i += 0x70 - 4;
        }
        free(buf);
    }
    fprintf(stderr, "memdex: scanned %zu bytes, %d dex written\n", scanned, ndump);
    return 0;
}
