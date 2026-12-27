#ifndef BIRD_AUX_WORKER_H
#define BIRD_AUX_WORKER_H

struct aux_job {
  struct aux_job *next;
  void (*work)(struct aux_job *);
  void (*finish)(struct aux_job *);
  size_t bytes;
};

int aux_submit(struct aux_job *);
void aux_shutdown(void);
#endif
