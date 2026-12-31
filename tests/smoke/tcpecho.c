/* TCP echo smoke: socket/bind/listen/connect/accept/send/recv plus
 * inet_pton/ntop/htons on our libc alone (-nostdlib). Forks a child
 * as the client over loopback. Exit 42 on success. */

typedef unsigned short sa_family_t;
typedef unsigned int socklen_t;

struct in_addr { unsigned int s_addr; };
struct sockaddr_in {
    sa_family_t sin_family;
    unsigned short sin_port;
    struct in_addr sin_addr;
    unsigned char sin_zero[8];
};

extern int socket(int, int, int);
extern int bind(int, const void *, socklen_t);
extern int listen(int, int);
extern int connect(int, const void *, socklen_t);
extern int accept(int, void *, socklen_t *);
extern long send(int, const void *, unsigned long, int);
extern long recv(int, void *, unsigned long, int);
extern int getsockname(int, void *, socklen_t *);
extern int shutdown(int, int);
extern int close(int);
extern int inet_pton(int, const char *, void *);
extern const char *inet_ntop(int, const void *, char *, socklen_t);
extern unsigned short htons(unsigned short);
extern unsigned short ntohs(unsigned short);
extern long fork(void);
extern int waitpid(int, int *, int);
extern void _exit(int);
extern int strcmp(const char *, const char *);
extern unsigned long strlen(const char *);

#define AF_INET 2
#define SOCK_STREAM 1

int main(void)
{
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = 0; /* kernel picks */
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) return 1;

    char txt[16];
    if (!inet_ntop(AF_INET, &addr.sin_addr, txt, sizeof txt)) return 2;
    if (strcmp(txt, "127.0.0.1")) return 3;

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return 4;
    if (bind(srv, &addr, sizeof addr)) return 5;
    if (listen(srv, 1)) return 6;

    struct sockaddr_in bound = {0};
    socklen_t blen = sizeof bound;
    if (getsockname(srv, &bound, &blen)) return 7;
    if (!bound.sin_port) return 8;

    long pid = fork();
    if (pid < 0) return 9;
    if (pid == 0) {
        /* client */
        int c = socket(AF_INET, SOCK_STREAM, 0);
        if (c < 0) _exit(10);
        if (connect(c, &bound, sizeof bound)) _exit(11);
        const char *msg = "steelc-echo";
        if (send(c, msg, strlen(msg), 0) != (long)strlen(msg)) _exit(12);
        char back[32] = {0};
        long n = recv(c, back, sizeof back, 0);
        if (n != (long)strlen(msg) || strcmp(back, msg)) _exit(13);
        close(c);
        _exit(0);
    }

    struct sockaddr_in peer = {0};
    socklen_t plen = sizeof peer;
    int conn = accept(srv, &peer, &plen);
    if (conn < 0) return 14;
    char buf[32] = {0};
    long n = recv(conn, buf, sizeof buf, 0);
    if (n <= 0) return 15;
    if (send(conn, buf, (unsigned long)n, 0) != n) return 16;
    shutdown(conn, 1);
    close(conn);
    close(srv);

    int st = 0;
    if (waitpid((int)pid, &st, 0) != (int)pid) return 17;
    if (st != 0) return 18;
    return 42;
}
