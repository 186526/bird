/* Only finish() may touch the routing daemon's pools and protocol state. */
#include "nest/bird.h"
#include "lib/socket.h"
#include "lib/aux_worker.h"

#ifdef CONFIG_AUX_WORKERS
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

struct aux_pool {
  pthread_mutex_t lock;
  pthread_cond_t ready;
  pthread_t threads[2];
  unsigned started, stopping, count;
  size_t bytes;
  struct aux_job *head, *tail, *done;
  sock *notice;
  int writer;
};

static struct aux_pool workers = {
  .lock = PTHREAD_MUTEX_INITIALIZER,
  .ready = PTHREAD_COND_INITIALIZER,
};

static void *
aux_run(void *data)
{
  struct aux_pool *state = data;
  for (;;)
  {
    pthread_mutex_lock(&state->lock);
    while (!state->head && !state->stopping)
      pthread_cond_wait(&state->ready, &state->lock);
    if (state->stopping)
    {
      pthread_mutex_unlock(&state->lock);
      return NULL;
    }
    struct aux_job *task = state->head;
    state->head = task->next;
    if (!state->head) state->tail = NULL;
    pthread_mutex_unlock(&state->lock);
    task->work(task);
    pthread_mutex_lock(&state->lock);
    task->next = state->done;
    state->done = task;
    pthread_mutex_unlock(&state->lock);
    /* A full nonblocking pipe already has a wake-up pending. */
    while (write(state->writer, "!", 1) < 0 && errno == EINTR) {}
  }
}

static int
aux_dispatch(sock *socket, uint size UNUSED)
{
  byte buf[128];
  while (read(socket->fd, buf, sizeof(buf)) > 0) {}
  pthread_mutex_lock(&workers.lock);
  struct aux_job *task = workers.done;
  workers.done = NULL;
  pthread_mutex_unlock(&workers.lock);
  while (task)
  {
    struct aux_job *next = task->next;
    workers.bytes -= task->bytes;
    workers.count--;
    task->finish(task);
    task = next;
  }
  return 0;
}

static int
aux_init(void)
{
  int ends[2];
  if (pipe(ends)) return 0;
  if (fcntl(ends[0], F_SETFL, O_NONBLOCK) || fcntl(ends[1], F_SETFL, O_NONBLOCK) ||
      fcntl(ends[0], F_SETFD, FD_CLOEXEC) || fcntl(ends[1], F_SETFD, FD_CLOEXEC))
  {
    close(ends[0]);
    close(ends[1]);
    return 0;
  }

  sock *notice = sk_new(&root_pool);
  notice->type = SK_MAGIC;
  notice->fd = ends[0];
  notice->rx_hook = aux_dispatch;
  if (sk_open(notice) < 0)
  {
    rfree(notice);
    close(ends[1]);
    return 0;
  }
  workers.notice = notice;
  workers.writer = ends[1];
  for (uint i = 0; i < ARRAY_SIZE(workers.threads); i++)
    if (!pthread_create(&workers.threads[workers.started], NULL, aux_run, &workers))
      workers.started++;

  if (workers.started) return 1;
  close(ends[1]);
  rfree(notice);
  workers.notice = NULL;
  return 0;
}

int
aux_submit(struct aux_job *task)
{
  if (workers.stopping || workers.count >= 64 || task->bytes > (16u << 20) - workers.bytes)
    return 0;
  if (!workers.started && !aux_init())
    return 0;

  workers.count++;
  workers.bytes += task->bytes;
  task->next = NULL;
  pthread_mutex_lock(&workers.lock);
  if (workers.tail) workers.tail->next = task;
  else workers.head = task;
  workers.tail = task;
  pthread_cond_signal(&workers.ready);
  pthread_mutex_unlock(&workers.lock);
  return 1;
}

void
aux_shutdown(void)
{
  if (!workers.started) return;
  pthread_mutex_lock(&workers.lock);
  workers.stopping = 1;
  pthread_cond_broadcast(&workers.ready);
  pthread_mutex_unlock(&workers.lock);
  for (uint i = 0; i < workers.started; i++)
    pthread_join(workers.threads[i], NULL);
  aux_dispatch(workers.notice, 0);
  while (workers.head)
  {
    struct aux_job *task = workers.head;
    workers.head = task->next;
    task->finish(task);
  }
  close(workers.writer);
  rfree(workers.notice);
  workers.started = 0;
}
#else
int aux_submit(struct aux_job *task UNUSED) { return 0; }
void aux_shutdown(void) {}
#endif
