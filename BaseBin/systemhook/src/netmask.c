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
#include <sys/socket.h>
#include <netinet/in.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <dlfcn.h>
#include <syslog.h>
#include <mach/mach.h>
#include "litehook.h"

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
