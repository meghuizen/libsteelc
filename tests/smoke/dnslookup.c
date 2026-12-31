/* Resolver smoke: getaddrinfo/getnameinfo/gethostbyname against a
 * local DNS stub (xtask smoke starts dnsstub on 127.0.0.1 and points
 * the resolver at it via the steelc extensions STEELC_RESOLV_CONF and
 * STEELC_DNS_PORT), on our libc alone (-nostdlib). Exit 42 on success,
 * a distinct small code per failing step. */

typedef unsigned short sa_family_t;
typedef unsigned int socklen_t;

struct sockaddr {
    sa_family_t sa_family;
    char sa_data[14];
};

struct in_addr { unsigned int s_addr; };
struct sockaddr_in {
    sa_family_t sin_family;
    unsigned short sin_port;
    struct in_addr sin_addr;
    unsigned char sin_zero[8];
};

struct addrinfo {
    int ai_flags;
    int ai_family;
    int ai_socktype;
    int ai_protocol;
    socklen_t ai_addrlen;
    struct sockaddr *ai_addr;
    char *ai_canonname;
    struct addrinfo *ai_next;
};

struct hostent {
    char *h_name;
    char **h_aliases;
    int h_addrtype;
    int h_length;
    char **h_addr_list;
};

extern int getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo **);
extern void freeaddrinfo(struct addrinfo *);
extern int getnameinfo(const struct sockaddr *, socklen_t, char *, socklen_t, char *, socklen_t, int);
extern const char *gai_strerror(int);
extern struct hostent *gethostbyname(const char *);
extern unsigned short htons(unsigned short);
extern int strcmp(const char *, const char *);

#define AF_UNSPEC 0
#define AF_INET 2
#define AF_INET6 10
#define SOCK_STREAM 1
#define AI_NUMERICHOST 0x04
#define AI_NUMERICSERV 0x400
#define AI_CANONNAME 0x02
#define NI_NUMERICHOST 0x01
#define NI_NUMERICSERV 0x02

static int has_v4(struct addrinfo *res, unsigned char a, unsigned char b,
                  unsigned char c, unsigned char d, unsigned short port)
{
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        if (p->ai_family != AF_INET) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)p->ai_addr;
        unsigned char *ip = (unsigned char *)&sin->sin_addr;
        if (sin->sin_port == htons(port) &&
            ip[0] == a && ip[1] == b && ip[2] == c && ip[3] == d)
            return 1;
    }
    return 0;
}

int main(void)
{
    /* gai_strerror sanity. */
    if (!gai_strerror(-2) || !*gai_strerror(-2)) return 1;

    /* Numeric host + numeric service: no files, no network. */
    struct addrinfo hints = {0}, *res = 0;
    hints.ai_family = AF_UNSPEC;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo("127.0.0.1", "80", &hints, &res)) return 2;
    if (!has_v4(res, 127, 0, 0, 1, 80)) return 3;

    /* getnameinfo numeric roundtrip on that result. */
    char node[64], serv[16];
    if (getnameinfo(res->ai_addr, res->ai_addrlen, node, sizeof node,
                    serv, sizeof serv, NI_NUMERICHOST | NI_NUMERICSERV))
        return 4;
    if (strcmp(node, "127.0.0.1") || strcmp(serv, "80")) return 5;
    freeaddrinfo(res);

    /* Real resolver path against the local stub (A + AAAA parallel). */
    struct addrinfo h2 = {0}, *r2 = 0;
    h2.ai_family = AF_UNSPEC;
    h2.ai_socktype = SOCK_STREAM;
    h2.ai_flags = AI_CANONNAME;
    if (getaddrinfo("smoke.test", "80", &h2, &r2)) return 6;
    if (!has_v4(r2, 127, 0, 0, 1, 80)) return 7;
    int saw_v6 = 0;
    for (struct addrinfo *p = r2; p; p = p->ai_next)
        if (p->ai_family == AF_INET6) saw_v6 = 1;
    if (!saw_v6) return 8;
    if (!r2->ai_canonname || strcmp(r2->ai_canonname, "smoke.test")) return 9;
    freeaddrinfo(r2);

    /* Again: served from the in-process cache (same answer). */
    struct addrinfo *r3 = 0;
    if (getaddrinfo("smoke.test", "80", &h2, &r3)) return 10;
    if (!has_v4(r3, 127, 0, 0, 1, 80)) return 11;
    freeaddrinfo(r3);

    /* Legacy API over the same core. */
    struct hostent *he = gethostbyname("smoke.test");
    if (!he || he->h_addrtype != AF_INET || he->h_length != 4) return 12;
    unsigned char *a = (unsigned char *)he->h_addr_list[0];
    if (!a || a[0] != 127 || a[1] != 0 || a[2] != 0 || a[3] != 1) return 13;

    return 42;
}
