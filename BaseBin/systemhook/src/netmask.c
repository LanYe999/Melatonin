// netmask.c — Mask-mode VPN/proxy stealth. See netmask.h.
//
// Design rationale (measured on iPhone Xr / iOS 18.1.1, clean vs Shadowrocket):
// a clean device already has utun0..4 (iCloud Private Relay etc.), all IPv4-less.
// A user VPN adds ONE more tunnel (utun5) carrying an IPv4 (198.18.0.1) and a
// proxy entry. So we FILTER reality (drop the tunnel-with-IPv4 + its proxy keys)
// rather than fabricate a list: filtered output stays consistent with routes,
// sockets and SCDynamicStore, which a fabricated list would contradict.

#include "netmask.h"
#include "imagehide.h"          // mask_build_trampoline
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <dlfcn.h>
#include <syslog.h>
#include <mach/mach.h>
#include <sys/sysctl.h>
#include <sys/ioctl.h>
#include "litehook.h"

// net/route.h isn't in the public SDK; these are its stable constants.
#ifndef PF_ROUTE
#define PF_ROUTE 17
#endif
#define NM_NET_RT_DUMP    1
#define NM_NET_RT_IFLIST  3
#define NM_NET_RT_IFLIST2 6
#define NM_RTM_NEWADDR    0x0c
#define NM_RTM_DELADDR    0x0d
#define NM_RTM_IFINFO     0x0e
#define NM_RTM_IFINFO2    0x12

#define NMLOG(...) syslog(LOG_ERR, "NETMASK " __VA_ARGS__)

// Tunnel-class interface name? (utun/tun/tap/ppp/ipsec). en*/pdp_ip*/lo0/awdl0/
// llw0/ap1/anpi0 are NOT tunnels and are never touched.
static bool is_tunnel_name(const char *n)
{
    if (!n) return false;
    return !strncmp(n, "utun", 4) || !strncmp(n, "tun", 3) ||
           !strncmp(n, "tap", 3)  || !strncmp(n, "ppp", 3) ||
           !strncmp(n, "ipsec", 5);
}

// ---- getifaddrs -----------------------------------------------------------
typedef int (*getifaddrs_fn)(struct ifaddrs **);
static getifaddrs_fn g_real_getifaddrs = getifaddrs;

#define NM_MAX_HIDE 16
static bool name_listed(char list[][IFNAMSIZ], int n, const char *nm)
{
    for (int i = 0; i < n; i++) if (!strncmp(list[i], nm, IFNAMSIZ)) return true;
    return false;
}

static int getifaddrs_hook(struct ifaddrs **ifap)
{
    int r = g_real_getifaddrs(ifap);
    if (r != 0 || !ifap || !*ifap) return r;

    // Pass 1: tunnel-class interfaces that carry an IPv4 address = the VPN.
    char hide[NM_MAX_HIDE][IFNAMSIZ]; int nhide = 0;
    for (struct ifaddrs *p = *ifap; p; p = p->ifa_next) {
        if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET &&
            is_tunnel_name(p->ifa_name) &&
            !name_listed(hide, nhide, p->ifa_name) && nhide < NM_MAX_HIDE) {
            strncpy(hide[nhide], p->ifa_name, IFNAMSIZ - 1);
            hide[nhide][IFNAMSIZ - 1] = 0;
            nhide++;
        }
    }
    if (nhide == 0) return r;

    // Pass 2: splice out every node of a hidden interface. Never unlink the head
    // (always lo0, never a tunnel): Darwin getifaddrs returns one block that
    // freeifaddrs frees via the head, so keeping the head keeps freeifaddrs safe
    // and the spliced-out nodes are freed with the block (no leak, no corruption).
    int removed = 0;
    for (struct ifaddrs *prev = *ifap, *cur = (*ifap)->ifa_next; cur; ) {
        if (name_listed(hide, nhide, cur->ifa_name)) {
            prev->ifa_next = cur->ifa_next;
            cur = cur->ifa_next;
            removed++;
        } else {
            prev = cur; cur = cur->ifa_next;
        }
    }
    NMLOG("getifaddrs: hid %d iface(s), %d node(s)", nhide, removed);
    return r;
}

// ---- CoreFoundation / CFNetwork, all via dlsym (no link-time CF dep) -------
typedef const void *CFRef;
typedef unsigned char CFBool;
#define kCFStringEncodingUTF8 0x08000100

static CFRef   (*p_CFNetworkCopySystemProxySettings)(void);
static CFRef   (*p_CFNetworkCopyProxiesForURL)(CFRef, CFRef);
static CFRef   (*p_CFDictionaryCreateMutableCopy)(CFRef, long, CFRef);
static void    (*p_CFDictionaryRemoveValue)(CFRef, const void *);
static CFRef   (*p_CFDictionaryGetValue)(CFRef, const void *);
static long    (*p_CFDictionaryGetCount)(CFRef);
static void    (*p_CFDictionaryGetKeysAndValues)(CFRef, const void **, const void **);
static void    (*p_CFDictionarySetValue)(CFRef, const void *, const void *);
static CFRef   (*p_CFDictionaryCreate)(CFRef, const void **, const void **, long, const void *, const void *);
static CFRef   (*p_CFArrayCreate)(CFRef, const void **, long, const void *);
static unsigned long (*p_CFGetTypeID)(CFRef);
static unsigned long (*p_CFDictionaryGetTypeID)(void);
static CFRef   (*p_CFStringCreateWithCString)(CFRef, const char *, unsigned);
static CFBool  (*p_CFStringGetCString)(CFRef, char *, long, unsigned);
static void    (*p_CFRelease)(CFRef);
static const void *p_kCFTypeDictKeyCB, *p_kCFTypeDictValCB, *p_kCFTypeArrayCB;
static CFRef   p_kCFProxyTypeKey, p_kCFProxyTypeNone;

static CFRef (*g_real_copyProxySettings)(void);
static CFRef (*g_real_copyProxiesForURL)(CFRef, CFRef);

static bool resolve_cf(void)
{
    // If CFNetworkCopySystemProxySettings isn't present, CFNetwork isn't loaded
    // in this process — skip the proxy hooks entirely.
    p_CFNetworkCopySystemProxySettings = dlsym(RTLD_DEFAULT, "CFNetworkCopySystemProxySettings");
    if (!p_CFNetworkCopySystemProxySettings) return false;
    #define R(sym) do { p_##sym = dlsym(RTLD_DEFAULT, #sym); if (!p_##sym) return false; } while (0)
    R(CFNetworkCopyProxiesForURL);
    R(CFDictionaryCreateMutableCopy); R(CFDictionaryRemoveValue); R(CFDictionaryGetValue);
    R(CFDictionaryGetCount); R(CFDictionaryGetKeysAndValues); R(CFDictionarySetValue);
    R(CFDictionaryCreate); R(CFArrayCreate); R(CFGetTypeID); R(CFDictionaryGetTypeID);
    R(CFStringCreateWithCString); R(CFStringGetCString); R(CFRelease);
    #undef R
    const void **d;
    if (!(d = dlsym(RTLD_DEFAULT, "kCFTypeDictionaryKeyCallBacks")))   return false; p_kCFTypeDictKeyCB = d;
    if (!(d = dlsym(RTLD_DEFAULT, "kCFTypeDictionaryValueCallBacks"))) return false; p_kCFTypeDictValCB = d;
    if (!(d = dlsym(RTLD_DEFAULT, "kCFTypeArrayCallBacks")))           return false; p_kCFTypeArrayCB = d;
    CFRef *k;
    if ((k = dlsym(RTLD_DEFAULT, "kCFProxyTypeKey")))  p_kCFProxyTypeKey  = *k;
    if ((k = dlsym(RTLD_DEFAULT, "kCFProxyTypeNone"))) p_kCFProxyTypeNone = *k;
    return true;
}

static CFRef cfstr(const char *s)
{
    return p_CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8);
}

// Rewrite the proxy dictionary to the no-proxy shape.
static CFRef copyProxySettings_hook(void)
{
    CFRef orig = g_real_copyProxySettings ? g_real_copyProxySettings() : NULL;
    if (!orig) return orig;
    CFRef m = p_CFDictionaryCreateMutableCopy(NULL, 0, orig);
    p_CFRelease(orig);
    if (!m) return NULL;

    static const char *strip[] = {
        "HTTPEnable","HTTPProxy","HTTPPort","HTTPUser","HTTPPassword",
        "HTTPSEnable","HTTPSProxy","HTTPSPort","HTTPSUser","HTTPSPassword",
        "SOCKSEnable","SOCKSProxy","SOCKSPort","SOCKSUser","SOCKSPassword",
        "ProxyAutoConfigEnable","ProxyAutoConfigURLString","ProxyAutoConfigJavaScript",
        "ProxyAutoDiscoveryEnable","ExcludeSimpleHostnames", NULL };
    for (int i = 0; strip[i]; i++) {
        CFRef k = cfstr(strip[i]);
        if (k) { p_CFDictionaryRemoveValue(m, k); p_CFRelease(k); }
    }

    // The VPN also rewrites the top-level ExceptionsList with its split-tunnel
    // list (10/8, 198.18/15, ...). Reset it to the stock no-proxy default so the
    // top level matches the VPN-off shape exactly.
    {
        CFRef ek = cfstr("ExceptionsList");
        CFRef e1 = cfstr("*.local"), e2 = cfstr("169.254/16");
        const void *vals[2] = { e1, e2 };
        CFRef arr = (e1 && e2) ? p_CFArrayCreate(NULL, vals, 2, p_kCFTypeArrayCB) : NULL;
        if (ek && arr) p_CFDictionarySetValue(m, ek, arr);
        if (arr) p_CFRelease(arr);
        if (e1) p_CFRelease(e1);
        if (e2) p_CFRelease(e2);
        if (ek) p_CFRelease(ek);
    }

    // Prune __SCOPED__ { utunN = {...} } tunnel entries.
    CFRef skey = cfstr("__SCOPED__");
    if (skey) {
        CFRef scoped = p_CFDictionaryGetValue(m, skey);
        if (scoped && p_CFGetTypeID(scoped) == p_CFDictionaryGetTypeID()) {
            CFRef ms = p_CFDictionaryCreateMutableCopy(NULL, 0, scoped);
            if (ms) {
                long n = p_CFDictionaryGetCount(ms);
                if (n > 0) {
                    const void **keys = malloc(sizeof(void *) * n);
                    if (keys) {
                        p_CFDictionaryGetKeysAndValues(ms, keys, NULL);
                        for (long i = 0; i < n; i++) {
                            char nm[64] = {0};
                            if (p_CFStringGetCString(keys[i], nm, sizeof nm, kCFStringEncodingUTF8) &&
                                is_tunnel_name(nm))
                                p_CFDictionaryRemoveValue(ms, keys[i]);
                        }
                        free(keys);
                    }
                }
                p_CFDictionarySetValue(m, skey, ms);
                p_CFRelease(ms);
            }
        }
        p_CFRelease(skey);
    }
    NMLOG("CFNetworkCopySystemProxySettings: scrubbed");
    return m;   // caller releases
}

// Always report "no proxy" for any URL.
static CFRef copyProxiesForURL_hook(CFRef url, CFRef proxySettings)
{
    if (!p_kCFProxyTypeKey || !p_kCFProxyTypeNone)
        return g_real_copyProxiesForURL ? g_real_copyProxiesForURL(url, proxySettings) : NULL;
    const void *k = p_kCFProxyTypeKey, *v = p_kCFProxyTypeNone;
    CFRef d = p_CFDictionaryCreate(NULL, &k, &v, 1, p_kCFTypeDictKeyCB, p_kCFTypeDictValCB);
    if (!d) return NULL;
    const void *elem = d;
    CFRef a = p_CFArrayCreate(NULL, &elem, 1, p_kCFTypeArrayCB);
    p_CFRelease(d);
    return a;   // caller releases
}

// ---- sysctl(PF_ROUTE) + ioctl(SIOCGIFCONF) --------------------------------
// These bypass getifaddrs: NET_RT_IFLIST/IFLIST2 is the route-based iface list
// (what getifaddrs itself uses), NET_RT_DUMP is the routing table, SIOCGIFCONF
// is the socket iface list. All still leak the VPN tunnel + its routes.

typedef int (*sysctl_fn)(int *, u_int, void *, size_t *, void *, size_t);
static sysctl_fn g_real_sysctl = NULL;
typedef int (*ioctl_fn)(int, unsigned long, void *);
static ioctl_fn g_real_ioctl = NULL;

static bool idx_in(const unsigned *a, int n, unsigned v)
{ for (int i = 0; i < n; i++) if (a[i] == v) return true; return false; }

#define NM_MAX_NET (NM_MAX_HIDE * 2)

// Collect, from one real getifaddrs list, everything needed to scrub PF_ROUTE
// buffers of the VPN:
//   - idxout[]: kernel indices of tunnel ifaces carrying an IPv4 (for IFLIST).
//   - netb[]/maskb[]: IPv4 networks to erase from the routing table. For each
//     tunnel we add its own addr/netmask (catches gateway refs), and — if its
//     addr is in the RFC-2544 benchmark block 198.18.0.0/15 — that whole /15.
//     fake-ip VPNs (Shadowrocket etc.) hand out per-domain /32 routes across
//     198.18/15 with the index of a *physical* iface, so index-based filtering
//     misses them; the /15 is reserved for benchmarking and never carries real
//     traffic, so erasing it when a tunnel already lives there is safe.
// We must NOT use if_nametoindex(): Apple builds it on getifaddrs(), which we
// hook to hide the tunnel's AF_LINK node, so it would return 0 for exactly the
// iface we want. Read sdl_index straight from the AF_LINK node instead.
static int collect_vpn(unsigned *idxout, int maxidx,
                       unsigned char netb[][4], unsigned char maskb[][4], int *nnet, int maxnet)
{
    *nnet = 0;
    struct ifaddrs *ifs = NULL, *p;
    if (g_real_getifaddrs(&ifs) != 0) return 0;
    char seen[NM_MAX_HIDE][IFNAMSIZ]; int ns = 0, n = 0;
    // Pass 1: tunnels carrying IPv4 -> record name + networks to erase.
    for (p = ifs; p; p = p->ifa_next) {
        if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET && is_tunnel_name(p->ifa_name) &&
            !name_listed(seen, ns, p->ifa_name) && ns < NM_MAX_HIDE) {
            strncpy(seen[ns], p->ifa_name, IFNAMSIZ - 1); seen[ns][IFNAMSIZ - 1] = 0; ns++;
            const unsigned char *a = (const unsigned char *)&((struct sockaddr_in *)p->ifa_addr)->sin_addr;
            unsigned char m[4] = { 255, 255, 255, 255 };
            if (p->ifa_netmask && p->ifa_netmask->sa_family == AF_INET)
                memcpy(m, &((struct sockaddr_in *)p->ifa_netmask)->sin_addr, 4);
            if (*nnet < maxnet) {   // the tunnel's own addr/netmask
                for (int k = 0; k < 4; k++) { maskb[*nnet][k] = m[k]; netb[*nnet][k] = a[k] & m[k]; }
                (*nnet)++;
            }
            if (a[0] == 198 && (a[1] == 18 || a[1] == 19) && *nnet < maxnet) { // benchmark /15
                maskb[*nnet][0] = 255; maskb[*nnet][1] = 254; maskb[*nnet][2] = 0; maskb[*nnet][3] = 0;
                netb[*nnet][0] = 198; netb[*nnet][1] = 18; netb[*nnet][2] = 0; netb[*nnet][3] = 0;
                (*nnet)++;
            }
        }
    }
    // Pass 2: indices from the AF_LINK nodes of those tunnels.
    for (int i = 0; i < ns && n < maxidx; i++) {
        for (p = ifs; p; p = p->ifa_next) {
            if (p->ifa_addr && p->ifa_addr->sa_family == AF_LINK &&
                !strncmp(p->ifa_name, seen[i], IFNAMSIZ)) {
                unsigned idx = ((struct sockaddr_dl *)p->ifa_addr)->sdl_index;
                if (idx) idxout[n++] = idx;
                break;
            }
        }
    }
    freeifaddrs(ifs);
    return n;
}

// Does a PF_ROUTE message contain a sockaddr_in in any hidden network? Byte-scan
// for {sin_len=0x10, sin_family=AF_INET} then test sin_addr membership. Mirrors a
// route-table scanner's own detector, so whatever it would flag, we drop.
static bool msg_has_hidden_net(const unsigned char *p, unsigned short msglen,
                               unsigned char netb[][4], unsigned char maskb[][4], int nnet)
{
    for (size_t i = 0; i + 8 <= (size_t)msglen; i++) {
        if (p[i] != 0x10 || p[i + 1] != AF_INET) continue;
        const unsigned char *a = p + i + 4;
        for (int j = 0; j < nnet; j++)
            if ((a[0] & maskb[j][0]) == netb[j][0] && (a[1] & maskb[j][1]) == netb[j][1] &&
                (a[2] & maskb[j][2]) == netb[j][2] && (a[3] & maskb[j][3]) == netb[j][3])
                return true;
    }
    return false;
}

// Drop whole PF_ROUTE messages that belong to a hidden interface index (IFLIST:
// index @12 for if_/ifa_msghdr, @4 for rt_msghdr) OR that reference a hidden
// IPv4 network (routing table: fake-ip routes sit on a physical iface's index).
static void filter_route_buf(char *buf, size_t *len, const unsigned *idx, int nidx,
                             unsigned char netb[][4], unsigned char maskb[][4], int nnet)
{
    char *p = buf, *endp = buf + *len, *w = buf;
    while (p + 4 <= endp) {
        unsigned short msglen = *(unsigned short *)p;
        if (msglen < 4 || p + msglen > endp) break;
        unsigned char type = *(unsigned char *)(p + 3);
        unsigned index;
        if (type == NM_RTM_IFINFO || type == NM_RTM_IFINFO2 ||
            type == NM_RTM_NEWADDR || type == NM_RTM_DELADDR)
            index = (p + 14 <= endp) ? *(unsigned short *)(p + 12) : 0;  // if_/ifa_msghdr
        else
            index = *(unsigned short *)(p + 4);                          // rt_msghdr
        bool drop = idx_in(idx, nidx, index) ||
                    (nnet > 0 && msg_has_hidden_net((unsigned char *)p, msglen, netb, maskb, nnet));
        if (!drop) { if (w != p) memmove(w, p, msglen); w += msglen; }
        p += msglen;
    }
    *len = (size_t)(w - buf);
}

static int sysctl_hook(int *name, u_int nlen, void *oldp, size_t *oldlenp, void *newp, size_t newlen)
{
    // collect_vpn() -> getifaddrs() uses the real getifaddrs, so this hook is not
    // re-entered through that path; the guard is a belt-and-braces safety net in
    // case any resolver we call ever routes back through the public sysctl.
    static __thread int in_hook = 0;
    if (in_hook) return g_real_sysctl(name, nlen, oldp, oldlenp, newp, newlen);

    int r = g_real_sysctl(name, nlen, oldp, oldlenp, newp, newlen);
    if (r == 0 && oldp && oldlenp && *oldlenp && nlen >= 6 &&
        name[0] == CTL_NET && name[1] == PF_ROUTE &&
        (name[4] == NM_NET_RT_IFLIST || name[4] == NM_NET_RT_IFLIST2 || name[4] == NM_NET_RT_DUMP)) {
        in_hook = 1;
        unsigned idx[NM_MAX_HIDE];
        unsigned char netb[NM_MAX_NET][4], maskb[NM_MAX_NET][4]; int nnet = 0;
        int n = collect_vpn(idx, NM_MAX_HIDE, netb, maskb, &nnet, NM_MAX_NET);
        in_hook = 0;
        if (n > 0 || nnet > 0) filter_route_buf((char *)oldp, oldlenp, idx, n, netb, maskb, nnet);
    }
    return r;
}

// SIOCGIFCONF returns a flat array of ifreq {char name[IFNAMSIZ]; sockaddr addr}
// (addr size = max(sa_len, sizeof sockaddr)). Drop tunnel-class entries with an
// AF_INET address.
static int ioctl_hook(int fd, unsigned long req, void *arg)
{
    int r = g_real_ioctl(fd, req, arg);
    if (r == 0 && req == SIOCGIFCONF && arg) {
        struct ifconf *ifc = (struct ifconf *)arg;
        if (ifc->ifc_buf && ifc->ifc_len > 0) {
            char *p = ifc->ifc_buf, *endp = p + ifc->ifc_len, *w = p;
            while (p < endp) {
                struct ifreq *ir = (struct ifreq *)p;
                size_t salen = ir->ifr_addr.sa_len > sizeof(struct sockaddr) ? ir->ifr_addr.sa_len : sizeof(struct sockaddr);
                size_t rec = IFNAMSIZ + salen;
                if (p + rec > endp) break;
                bool hide = (ir->ifr_addr.sa_family == AF_INET && is_tunnel_name(ir->ifr_name));
                if (!hide) { if (w != p) memmove(w, p, rec); w += rec; }
                p += rec;
            }
            ifc->ifc_len = (int)(w - ifc->ifc_buf);
        }
    }
    return r;
}

// ---- install --------------------------------------------------------------
void netmask_install(void)
{
    static bool done = false;
    if (done) return;
    done = true;

    // getifaddrs (pure libc, always).
    void *t = mask_build_trampoline((void *)getifaddrs);
    if (t) {
        g_real_getifaddrs = (getifaddrs_fn)t;
        if (litehook_hook_function(getifaddrs, getifaddrs_hook) == KERN_SUCCESS)
            NMLOG("hooked getifaddrs");
        else NMLOG("getifaddrs hook failed");
    } else {
        NMLOG("getifaddrs trampoline failed; left unhooked");
    }

    // sysctl(PF_ROUTE NET_RT_IFLIST/IFLIST2/DUMP) — pure libc, always.
    void *ts = mask_build_trampoline((void *)sysctl);
    if (ts) {
        g_real_sysctl = (sysctl_fn)ts;
        if (litehook_hook_function(sysctl, sysctl_hook) == KERN_SUCCESS) NMLOG("hooked sysctl");
    } else NMLOG("sysctl trampoline failed; left unhooked");

    // ioctl(SIOCGIFCONF) — pure libc, always.
    void *ti = mask_build_trampoline((void *)ioctl);
    if (ti) {
        g_real_ioctl = (ioctl_fn)ti;
        if (litehook_hook_function(ioctl, ioctl_hook) == KERN_SUCCESS) NMLOG("hooked ioctl");
    } else NMLOG("ioctl trampoline failed; left unhooked");

    // CFNetwork proxy hooks, only if CoreFoundation/CFNetwork is loaded here.
    if (!resolve_cf()) { NMLOG("CFNetwork not present; proxy hooks skipped"); return; }

    void *cps = (void *)p_CFNetworkCopySystemProxySettings;
    void *tc = mask_build_trampoline(cps);
    if (tc) {
        g_real_copyProxySettings = (CFRef (*)(void))tc;
        if (litehook_hook_function(cps, (void *)copyProxySettings_hook) == KERN_SUCCESS)
            NMLOG("hooked CFNetworkCopySystemProxySettings");
    }
    void *cpu = (void *)p_CFNetworkCopyProxiesForURL;
    void *tu = mask_build_trampoline(cpu);
    if (tu) {
        g_real_copyProxiesForURL = (CFRef (*)(CFRef, CFRef))tu;
        if (litehook_hook_function(cpu, (void *)copyProxiesForURL_hook) == KERN_SUCCESS)
            NMLOG("hooked CFNetworkCopyProxiesForURL");
    }
}
