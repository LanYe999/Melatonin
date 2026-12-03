#ifndef NETMASK_H
#define NETMASK_H

// Mask-mode network stealth. Installed in a Mask app (alongside imagehide) to
// hide an active VPN/proxy from the app's own introspection:
//   - getifaddrs: drop tunnel-class interfaces (utun/tun/tap/ppp/ipsec) that
//     carry an IPv4 address (the VPN tunnel); system utuns have no IPv4 and stay.
//   - CFNetworkCopySystemProxySettings: strip proxy keys + prune __SCOPED__
//     tunnel entries, back to the no-proxy shape.
//   - CFNetworkCopyProxiesForURL: return "no proxy".
// getifaddrs is pure libc and always hooked; the CFNetwork hooks self-activate
// only where CoreFoundation/CFNetwork is already loaded (resolved via dlsym, so
// systemhook keeps no link-time CF dependency). Idempotent.
void netmask_install(void);

#endif
