/* P1.9 /proc/self/ns/* symlinks + P1.6 NETLINK_ROUTE RTM_GETLINK reply */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <stdlib.h>

int main(void) {
    setbuf(stdout, NULL);
    char b[128];
    ssize_t n;
    n = readlink("/proc/self/ns/mnt", b, sizeof b - 1);
    if (n > 0) b[n] = 0; else b[0] = 0;
    printf("ns_mnt=%d\n", n > 0 && strstr(b, "mnt:[") != NULL);
    n = readlink("/proc/self/ns/pid", b, sizeof b - 1);
    if (n > 0) b[n] = 0; else b[0] = 0;
    printf("ns_pid=%d\n", n > 0 && strstr(b, "pid:[") != NULL);
    n = readlink("/proc/self/ns/net", b, sizeof b - 1);
    if (n > 0) b[n] = 0; else b[0] = 0;
    printf("ns_net=%d\n", n > 0 && strstr(b, "net:[") != NULL);
    /* NETLINK_ROUTE RTM_GETLINK */
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    printf("nl_sock=%d\n", fd >= 0);
    if (fd >= 0) {
        struct {
            struct nlmsghdr h;
            struct ifinfomsg i;
        } req; memset(&req, 0, sizeof req);
        req.h.nlmsg_len = sizeof req;
        req.h.nlmsg_type = RTM_GETLINK;
        req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
        req.h.nlmsg_seq = 1;
        send(fd, &req, sizeof req, 0);
        char buf[4096]; ssize_t r = recv(fd, buf, sizeof buf, 0);
        int got_link = 0, got_done = 0, got_name = 0;
        if (r > 0) {
            struct nlmsghdr *h = (struct nlmsghdr *)buf;
            while (NLMSG_OK(h, r)) {
                if (h->nlmsg_type == RTM_NEWLINK) { got_link = 1; if (memmem(NLMSG_DATA(h), h->nlmsg_len - NLMSG_HDRLEN, "lo", 2)) got_name = 1; }
                if (h->nlmsg_type == NLMSG_DONE) got_done = 1;
                h = NLMSG_NEXT(h, r);
            }
        }
        printf("nl_link=%d name_lo=%d done=%d\n", got_link, got_name, got_done);
        close(fd);
    }
    return 0;
}
