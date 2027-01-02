/* P0.9 UDP loopback: socket(AF_INET, SOCK_DGRAM), bind, sendto 127.0.0.1, recvfrom, getsockname */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int main(void) {
    setbuf(stdout, NULL);
    int a = socket(AF_INET, SOCK_DGRAM, 0);
    int b = socket(AF_INET, SOCK_DGRAM, 0);
    printf("sock=%d,%d\n", a >= 0, b >= 0);
    struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = htons(0);
    printf("bind_a=%d\n", bind(a, (struct sockaddr *)&sa, sizeof sa) == 0);
    socklen_t sl = sizeof sa; memset(&sa, 0, sizeof sa);
    getsockname(a, (struct sockaddr *)&sa, &sl);
    int porta = ntohs(sa.sin_port);
    printf("port_a=%d\n", porta > 0);
    struct sockaddr_in sb; memset(&sb, 0, sizeof sb);
    sb.sin_family = AF_INET; sb.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sb.sin_port = htons(5555);
    printf("bind_b=%d\n", bind(b, (struct sockaddr *)&sb, sizeof sb) == 0);
    const char *msg = "hello-udp";
    ssize_t n = sendto(a, msg, strlen(msg), 0, (struct sockaddr *)&sb, sizeof sb);
    printf("sendto=%zd\n", n);
    char buf[64]; memset(buf, 0, sizeof buf);
    struct sockaddr_in from; socklen_t fl = sizeof from;
    n = recvfrom(b, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
    printf("recvfrom=%zd data=%s\n", n, n > 0 ? buf : "");
    printf("from_port_ok=%d\n", ntohs(from.sin_port) == porta);
    close(a); close(b);
    return 0;
}
