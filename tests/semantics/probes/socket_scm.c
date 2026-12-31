/* AF_UNIX socketpair: data + SCM_RIGHTS fd passing, EAGAIN non-blocking. */
#include <stdio.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>

int main(void) {
    int sv[2]; int r = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    printf("pair=%d\n", r);
    char buf[8] = {0};
    printf("empty_nonblock=%d\n", recv(sv[0], buf, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
    char msg[] = "hi";
    send(sv[0], msg, 2, 0);
    ssize_t n = recv(sv[1], buf, 8, 0);
    printf("recv_n=%zd msg=%.*s\n", n, (int)n, buf);
    /* SCM_RIGHTS: pass a pipe write end, read it back */
    int p[2]; pipe(p);
    struct iovec iov = { .iov_base = (void *)"F", .iov_len = 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr mh = {0};
    mh.msg_iov = &iov; mh.msg_iovlen = 1;
    mh.msg_control = cbuf; mh.msg_controllen = sizeof cbuf;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
    cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &p[1], sizeof(int));
    printf("send_fd=%zd\n", sendmsg(sv[0], &mh, 0));
    char rb[8], rcbuf[CMSG_SPACE(sizeof(int))];
    struct iovec riov = { .iov_base = rb, .iov_len = 1 };
    struct msghdr rmh = {0};
    rmh.msg_iov = &riov; rmh.msg_iovlen = 1;
    rmh.msg_control = rcbuf; rmh.msg_controllen = sizeof rcbuf;
    n = recvmsg(sv[1], &rmh, 0);
    struct cmsghdr *rcm = CMSG_FIRSTHDR(&rmh);
    int got = -1;
    if (rcm && rcm->cmsg_type == SCM_RIGHTS) memcpy(&got, CMSG_DATA(rcm), sizeof(int));
    printf("recv_fd_n=%zd got_fd=%d write_ok=%d\n", n, got >= 0,
           got >= 0 && write(got, "Q", 1) == 1);
    if (got >= 0) close(got);
    close(p[0]); close(p[1]);
    close(sv[0]); close(sv[1]);
    return 0;
}
