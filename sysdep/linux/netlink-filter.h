/* Suppress only complete, standalone route echoes on the event socket. */
#ifndef BIRD_NETLINK_FILTER_H
#define BIRD_NETLINK_FILTER_H

#include <stddef.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <linux/filter.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>

static inline int
nl_filter_route_echoes(int fd)
{
  /* Packet loads use network byte order. Netlink fields are native endian.
   * Pass short and compound datagrams through to the regular parser. */
  struct sock_filter rules[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0),
    BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, NLMSG_LENGTH(sizeof(struct rtmsg)), 1, 0),
    BPF_STMT(BPF_RET | BPF_K, UINT32_MAX),
    BPF_STMT(BPF_LD | BPF_H | BPF_ABS, offsetof(struct nlmsghdr, nlmsg_type)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, htons(RTM_NEWROUTE), 2, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, htons(RTM_DELROUTE), 1, 0),
    BPF_STMT(BPF_RET | BPF_K, UINT32_MAX),
    BPF_STMT(BPF_LD | BPF_B | BPF_ABS, NLMSG_HDRLEN + offsetof(struct rtmsg, rtm_protocol)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, RTPROT_BIRD, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, UINT32_MAX),
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    /* Ignore the optimization for messages exceeding 65535 bytes. */
    BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, UINT32_MAX),
    BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 1),
    BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, 8),
    BPF_STMT(BPF_MISC | BPF_TAX, 0),
    BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),
    BPF_STMT(BPF_ALU | BPF_OR | BPF_X, 0),
#else
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
#endif
    BPF_STMT(BPF_LDX | BPF_W | BPF_LEN, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_X, 0, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, 0),
    BPF_STMT(BPF_RET | BPF_K, UINT32_MAX),
  };
  struct sock_fprog program = { .len = sizeof(rules) / sizeof(*rules), .filter = rules };
  return setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program));
}
#endif
