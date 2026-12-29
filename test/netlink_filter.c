/* Exercise the actual kernel filter without installing routes. */
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include "sysdep/linux/netlink-filter.h"

struct notification {
  struct nlmsghdr header;
  struct rtmsg route;
};

static void
check_delivery(int pair[2], const void *packet, size_t size, int pass)
{
  unsigned char data[1024];
  assert(send(pair[0], packet, size, MSG_DONTWAIT) == (ssize_t) size);
  ssize_t received = recv(pair[1], data, sizeof(data), MSG_DONTWAIT);
  if (pass)
    assert(received == (ssize_t) size && !memcmp(packet, data, size));
  else
    assert(received < 0 && errno == EAGAIN);
}

int main(void)
{
  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
  assert(!nl_filter_route_echoes(pair[1]));
  struct notification messages[16] = {
    { .header = { .nlmsg_len = sizeof(*messages), .nlmsg_type = RTM_NEWROUTE },
      .route.rtm_protocol = RTPROT_BIRD },
    { .header = { .nlmsg_len = sizeof(*messages), .nlmsg_type = RTM_NEWROUTE },
      .route.rtm_protocol = RTPROT_STATIC }
  };
  check_delivery(pair, messages, sizeof(*messages), 0);
  check_delivery(pair, messages, 8, 1);
  check_delivery(pair, messages + 1, sizeof(*messages), 1);
  check_delivery(pair, messages, 2 * sizeof(*messages), 1);
  messages->header.nlmsg_type = RTM_DELROUTE;
  check_delivery(pair, messages, sizeof(*messages), 0);
  messages->header.nlmsg_len = sizeof(messages);
  check_delivery(pair, messages, sizeof(messages), 0);
  messages->header.nlmsg_type = RTM_NEWLINK;
  check_delivery(pair, messages, sizeof(messages), 1);
  close(pair[0]);
  close(pair[1]);
}
