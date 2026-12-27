#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <time.h>
#include <unistd.h>
#include "nest/bird.h"
#include "lib/mac.h"
#include "lib/sha256.h"
#include "filter/compiler_cache.h"
#include "filter/opt_ir.h"

static int
trusted(const struct stat *st)
{
  return st->st_uid == geteuid() && !(st->st_mode & 0022);
}

int
fc_cache_path(struct fc_build *build, const struct fc_program *program, const char *opts)
{
  const char *dir = getenv("BIRD_FC_CACHE");
  if (!dir) dir = BIRD_FC_CACHE;
  struct stat st;
  if (dir[0] != '/' || (mkdir(dir, 0700) && errno != EEXIST) ||
      lstat(dir, &st) || !S_ISDIR(st.st_mode) || !trusted(&st))
    return -1;

  char key[SHA256_HEX_SIZE], backend[PATH_MAX];
  int size = snprintf(backend, sizeof(backend), "%zu:%s%s:%d", strlen(build->plugin->name),
                      build->plugin->name, build->plugin->version, getenv("BIRD_FC_PROFILE") != NULL);
  if (size < 0 || (size_t) size >= sizeof(backend))
    return -1;
  fc_digest(program, backend, opts, key);
  int len = snprintf(build->path, sizeof(build->path), "%s/%s.so", dir, key);
  return (len > 0 && (size_t) len < sizeof(build->path)) ? 0 : -1;
}

/* An ELF loader ignores bytes beyond the last section. Keeping the checksum
 * with the object lets a single rename publish both, even after a crash. */
static int
checksum(int fd, const char *path, off_t length, byte *digest)
{
  struct hash_context hash;
  byte block[8192];
  sha256_init(&hash);
  sha256_update(&hash, (const byte *) strrchr(path, '/') + 1, 64);
  while (length > 0)
  {
    size_t count = length < (off_t) sizeof(block) ? (size_t) length : sizeof(block);
    ssize_t size = read(fd, block, count);
    if (size < 0 && errno == EINTR) continue;
    if (size <= 0) return -1;
    sha256_update(&hash, block, size);
    length -= size;
  }
  memcpy(digest, sha256_final(&hash), SHA256_SIZE);
  return 0;
}

static int
lock_cache(const char *path, int operation)
{
  char directory[PATH_MAX];
  memcpy(directory, path, strlen(path) + 1);
  *strrchr(directory, '/') = 0;
  int lock = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (lock < 0) return -1;
  struct stat st;
  if (!fstat(lock, &st) && trusted(&st))
    for (unsigned retry = 0; retry < 100; retry++)
    {
      if (!flock(lock, operation | LOCK_NB)) return lock;
      if (operation == LOCK_SH || errno != EWOULDBLOCK) break;
      nanosleep(&(struct timespec) { .tv_nsec = 1000000 }, NULL);
    }
  close(lock);
  return -1;
}

static int
check_object(const char *path)
{
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return -1;
  struct stat st;
  byte expected[SHA256_SIZE], actual[SHA256_SIZE];
  int valid = !fstat(fd, &st) && S_ISREG(st.st_mode) && trusted(&st) && st.st_nlink == 1 &&
    !(st.st_mode & 0222) && st.st_size > SHA256_SIZE && st.st_size <= FC_CACHE_LIMIT &&
    !checksum(fd, path, st.st_size - SHA256_SIZE, actual) &&
    read(fd, expected, sizeof(expected)) == sizeof(expected) &&
    !memcmp(actual, expected, sizeof(actual));
  close(fd);
  return valid ? 0 : -1;
}

int
fc_cache_load(struct fc_build *build)
{
  int lock = lock_cache(build->path, LOCK_SH);
  if (lock < 0) return -1;
  int valid = !check_object(build->path) &&
    !build->plugin->load(build->instance, build->path, &build->result);
  if (valid)
    utimensat(AT_FDCWD, build->path, NULL, AT_SYMLINK_NOFOLLOW);
  close(lock);
  if (!valid)
    return -1;
  build->hit = 1;
  return 0;
}

static int
reserve_space(int lock, const char *path, off_t size)
{
  int fd = fcntl(lock, F_DUPFD_CLOEXEC, 0);
  if (fd < 0) return -1;
  DIR *dir = fdopendir(fd);
  if (!dir) { close(fd); return -1; }
  const char *replaced = strrchr(path, '/') + 1;

  int allowed = 0;
  for (;;)
  {
    off_t total = size;
    char oldest[68] = {};
    time_t last = 0;
    struct dirent *entry;
    rewinddir(dir);
    for (;;)
    {
      errno = 0;
      entry = readdir(dir);
      if (!entry)
        break;
      const char *name = entry->d_name;
      struct stat st;
      if (strlen(name) != 67 || strcmp(name+64, ".so") || !strcmp(name, replaced) ||
          strspn(name, "0123456789abcdef") != 64)
        continue;
      if (fstatat(lock, name, &st, AT_SYMLINK_NOFOLLOW))
        break;
      if (!S_ISREG(st.st_mode))
        continue;
      total += st.st_size;
      if (!oldest[0] || st.st_mtime < last)
      {
        memcpy(oldest, name, sizeof(oldest));
        last = st.st_mtime;
      }
    }
    if (errno) break;
    if (total <= FC_CACHE_LIMIT) { allowed = 1; break; }
    if (!oldest[0] || unlinkat(lock, oldest, 0)) break;
  }
  closedir(dir);
  return allowed ? 0 : -1;
}

static int
publish(struct fc_build *build, const char *tmp)
{
  int fd = open(tmp, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) return -1;
  struct stat st;
  byte digest[SHA256_SIZE];
  int valid = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
    st.st_nlink == 1 && st.st_size > 0 && st.st_size <= FC_CACHE_LIMIT - SHA256_SIZE &&
    !checksum(fd, build->path, st.st_size, digest) &&
    write(fd, digest, sizeof(digest)) == sizeof(digest) && !fchmod(fd, 0500);
  if (close(fd) || !valid) return -1;

  int lock = lock_cache(build->path, LOCK_EX);
  if (lock < 0) return -1;
  int published = !reserve_space(lock, build->path, st.st_size + SHA256_SIZE) &&
    !rename(tmp, build->path);
  int status = published ? build->plugin->load(build->instance, build->path, &build->result) : -1;
  close(lock);
  return status;
}

int
fc_compile(struct fc_build *build)
{
  const struct bird_fc_plugin *plugin = build->plugin;
  if (!(plugin->capabilities & BIRD_FC_CAP_AOT))
    return plugin->compile(build->instance, &build->ir, NULL, &build->result);

  char tmp[PATH_MAX + 16];
  snprintf(tmp, sizeof(tmp), "%s.XXXXXX", build->path);
  int fd = mkostemp(tmp, O_CLOEXEC);
  if (fd < 0) return -1;
  close(fd);

  int status = plugin->compile(build->instance, &build->ir, tmp, &build->result);
  if (!status) status = publish(build, tmp);
  if (status) unlink(tmp);
  return status;
}
