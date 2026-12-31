/* Interface enumeration smoke: getifaddrs/freeifaddrs over netlink and
 * the if_* name APIs on our libc alone (-nostdlib). Loopback always
 * exists: expect lo with 127.0.0.1 (/8), ::1 and the IFF_LOOPBACK flag,
 * an if_nametoindex/if_indextoname roundtrip and lo in if_nameindex.
 * Exit 42 on success. */

typedef unsigned short sa_family_t;

struct sockaddr {
    sa_family_t sa_family;
    char sa_data[14];
};

struct sockaddr_in {
    sa_family_t sin_family;
    unsigned short sin_port;
    unsigned int s_addr;
    unsigned char sin_zero[8];
};

struct sockaddr_in6 {
    sa_family_t sin6_family;
    unsigned short sin6_port;
    unsigned int sin6_flowinfo;
    unsigned char sin6_addr[16];
    unsigned int sin6_scope_id;
};

struct ifaddrs {
    struct ifaddrs *ifa_next;
    char *ifa_name;
    unsigned ifa_flags;
    struct sockaddr *ifa_addr;
    struct sockaddr *ifa_netmask;
    struct sockaddr *ifa_broadaddr; /* the ifa_ifu union */
    void *ifa_data;
};

struct if_nameindex_e {
    unsigned int if_index;
    char *if_name;
};

extern int getifaddrs(struct ifaddrs **);
extern void freeifaddrs(struct ifaddrs *);
extern unsigned int if_nametoindex(const char *);
extern char *if_indextoname(unsigned int, char *);
extern struct if_nameindex_e *if_nameindex(void);
extern void if_freenameindex(struct if_nameindex_e *);
extern int strcmp(const char *, const char *);

#define AF_INET 2
#define AF_INET6 10
#define IFF_LOOPBACK 0x8

int main(void)
{
    struct ifaddrs *ifa = 0, *p;
    int lo_v4 = 0, lo_v6 = 0, lo_flags = 0, lo_mask = 0;

    if (getifaddrs(&ifa)) return 1;
    if (!ifa) return 2;
    for (p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_name || strcmp(p->ifa_name, "lo")) continue;
        if (p->ifa_flags & IFF_LOOPBACK) lo_flags = 1;
        if (!p->ifa_addr) continue;
        if (p->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in *sa = (struct sockaddr_in *)p->ifa_addr;
            if (sa->s_addr == 0x0100007fu) lo_v4 = 1; /* 127.0.0.1 LE */
            struct sockaddr_in *nm = (struct sockaddr_in *)p->ifa_netmask;
            if (lo_v4 && nm && nm->s_addr == 0x000000ffu) lo_mask = 1; /* /8 */
        } else if (p->ifa_addr->sa_family == AF_INET6) {
            struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)p->ifa_addr;
            int i, ok = 1;
            for (i = 0; i < 15; i++) if (sa6->sin6_addr[i]) ok = 0;
            if (ok && sa6->sin6_addr[15] == 1) lo_v6 = 1;
        }
    }
    freeifaddrs(ifa);
    if (!lo_flags) return 3;
    if (!lo_v4) return 4;
    if (!lo_mask) return 5;
    if (!lo_v6) return 6;

    unsigned idx = if_nametoindex("lo");
    if (idx < 1) return 7;
    char name[16];
    if (!if_indextoname(idx, name)) return 8;
    if (strcmp(name, "lo")) return 9;
    if (if_nametoindex("steelc-no-such-if0")) return 10;

    struct if_nameindex_e *ni = if_nameindex();
    if (!ni) return 11;
    int found = 0, i;
    for (i = 0; ni[i].if_index || ni[i].if_name; i++)
        if (ni[i].if_name && !strcmp(ni[i].if_name, "lo") && ni[i].if_index == idx)
            found = 1;
    if_freenameindex(ni);
    if (!found) return 12;

    return 42;
}
