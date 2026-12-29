// pseudo-bridge ebpf datapath. tc clsact programs, offset-based skb access (no
// direct packet pointer arithmetic -> simple verifier). ARCHITECTURE.md tables.
// One arch-independent object; loaded by aya. ND is fixed in-kernel (csum) and
// forwarded (no drop/reinject); the ringbuf only carries learn tuples.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/pkt_cls.h>

static void *(*bpf_map_lookup_elem)(void *, const void *) = (void *)1;
static long (*bpf_map_update_elem)(void *, const void *, const void *, __u64) = (void *)2;
static long (*bpf_skb_store_bytes)(struct __sk_buff *, __u32, const void *, __u32, __u64) = (void *)9;
static long (*bpf_l3_csum_replace)(struct __sk_buff *, __u32, __u64, __u64, __u64) = (void *)10;
static long (*bpf_l4_csum_replace)(struct __sk_buff *, __u32, __u64, __u64, __u64) = (void *)11;
static long (*bpf_clone_redirect)(struct __sk_buff *, __u32, __u64) = (void *)13;
static long (*bpf_redirect)(__u32, __u64) = (void *)23;
static long (*bpf_skb_load_bytes)(const void *, __u32, void *, __u32) = (void *)26;
static __s64 (*bpf_csum_diff)(__be32 *, __u32, __be32 *, __u32, __wsum) = (void *)28;
static long (*bpf_skb_change_tail)(struct __sk_buff *, __u32, __u64) = (void *)38;
static long (*bpf_ringbuf_output)(void *, void *, __u64, __u64) = (void *)130;

#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

struct cfg {
    __u8 hostmac[6];
    __u8 brmac[6];
    __u8 has_brmac;
    __u8 _pad[3]; /* explicit: keep layout byte-identical with the Rust Cfg */
    __u32 up0_ifx;
    __u32 fwd0_ifx;
};
struct in6 { __u8 a[16]; };
struct mac { __u8 a[6]; };
struct copy_evt { __u8 mac[6]; __u8 fam; __u8 _pad; __u8 ip[16]; };

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, struct cfg); } config __attribute__((section(".maps"), used));
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 256);
    __type(key, __u32); __type(value, __u8); } host4 __attribute__((section(".maps"), used));
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 256);
    __type(key, struct in6); __type(value, __u8); } host6 __attribute__((section(".maps"), used));
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
    __type(key, __u32); __type(value, struct mac); } ip2mac4 __attribute__((section(".maps"), used));
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192);
    __type(key, struct in6); __type(value, struct mac); } ip2mac6 __attribute__((section(".maps"), used));
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
    __type(key, __u32); __type(value, __u8); } seen4 __attribute__((section(".maps"), used));
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192);
    __type(key, struct in6); __type(value, __u8); } seen6 __attribute__((section(".maps"), used));
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 256);
    __type(key, __u32); __type(value, struct mac); } dhcp_xid __attribute__((section(".maps"), used));
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 18); }
    events __attribute__((section(".maps"), used));

#define hs(x) __builtin_bswap16(x)
#define PACKET_BROADCAST 1
#define PACKET_MULTICAST 2
// offsets (L2 header = 14)
#define O_ETH_DST 0
#define O_ETH_SRC 6
#define O_ETHTYPE 12
#define O_V4_IHL 14
#define O_V4_TOTLEN 16
#define O_V4_PROTO 23
#define O_V4_CSUM 24
#define O_V4_SRC 26
#define O_V4_DST 30
#define O_V6_NH 20
#define O_V6_SRC 22
#define O_V6_DST 38
#define O_ICMP6 54
#define O_ICMP6_CSUM 56
#define O_NSNA_TGT 62
#define O_NSNA_OPT 78
#define O_RS_OPT 62
#define O_ARP_OP 20
#define O_ARP_SHA 22
#define O_ARP_SPA 28
#define O_ARP_THA 32
#define O_ARP_TPA 38
#define O_UDP_SPORT 34
#define O_UDP_DPORT 36
#define O_UDP_LEN 38
#define O_UDP_CSUM 40
#define O_BOOTP_OP 42
#define O_BOOTP_XID 46
#define O_BOOTP_FLAGS 52
#define O_BOOTP_CHADDR 70
#define O_DHCP_COOKIE 278
#define O_DHCP_OPTS 282

static __always_inline struct cfg *getcfg(void) {
    __u32 k = 0;
    return bpf_map_lookup_elem(&config, &k);
}
static __always_inline int mac_eq(const __u8 *a, const __u8 *b) {
    for (int i = 0; i < 6; i++) if (a[i] != b[i]) return 0;
    return 1;
}
static __always_inline void mark_seen4(__u32 ip) { __u8 one = 1; bpf_map_update_elem(&seen4, &ip, &one, 0); }
static __always_inline void mark_seen6(struct in6 *ip) { __u8 one = 1; bpf_map_update_elem(&seen6, ip, &one, 0); }
static __always_inline void learn4(__u32 ip, const __u8 *mac) {
    struct copy_evt ev = {}; for (int i=0;i<6;i++) ev.mac[i]=mac[i]; ev.fam=4;
    __builtin_memcpy(ev.ip, &ip, 4);
    bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
}
static __always_inline void learn6(struct in6 *ip, const __u8 *mac) {
    struct copy_evt ev = {}; for (int i=0;i<6;i++) ev.mac[i]=mac[i]; ev.fam=6;
    for (int i=0;i<16;i++) ev.ip[i]=ip->a[i];
    bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
}
static __always_inline int is_unspec16(const struct in6 *a) {
    for (int i = 0; i < 16; i++) if (a->a[i]) return 0;
    return 1;
}

// Rewrite an ND LLA option to HOSTMAC and fix the ICMPv6 csum. opt_off = option
// start (type,len,mac). Returns 1 if rewritten.
static __always_inline int nd_rewrite(struct __sk_buff *skb, __u32 opt_off, __u8 want_type, const __u8 *hostmac) {
    __u8 oldopt[8], newopt[8];
    if (bpf_skb_load_bytes(skb, opt_off, oldopt, 8) < 0) return 0;
    if (oldopt[0] != want_type) return 0;
    if (mac_eq(&oldopt[2], hostmac)) return 0; // already HOSTMAC (idempotent)
    for (int i = 0; i < 8; i++) newopt[i] = oldopt[i];
    for (int i = 0; i < 6; i++) newopt[2 + i] = hostmac[i];
    __s64 diff = bpf_csum_diff((__be32 *)oldopt, 8, (__be32 *)newopt, 8, 0);
    bpf_l4_csum_replace(skb, O_ICMP6_CSUM, 0, diff, 0);
    bpf_skb_store_bytes(skb, opt_off + 2, hostmac, 6, 0);
    return 1;
}

// Rewrite BOOTP chaddr (even-aligned offset 70) and incrementally update UDP
// csum while preserving CHECKSUM_PARTIAL and checksum-0 (BPF_F_MARK_MANGLED_0).
static __always_inline void dhcp_rewrite_chaddr(struct __sk_buff *skb, const __u8 *old_mac, const __u8 *new_mac) {
    __u8 old8[8] = {}, new8[8] = {};
    for (int i = 0; i < 6; i++) { old8[i] = old_mac[i]; new8[i] = new_mac[i]; }
    __s64 diff = bpf_csum_diff((__be32 *)old8, 8, (__be32 *)new8, 8, 0);
    bpf_l4_csum_replace(skb, O_UDP_CSUM, 0, diff, BPF_F_MARK_MANGLED_0);
    bpf_skb_store_bytes(skb, O_BOOTP_CHADDR, new_mac, 6, 0);
}

// Before rewriting BOOTP chaddr to HOSTMAC (needed for Android Wi-Fi APF to
// pass DHCP replies and for strict APs), ensure DHCP Option 61 (Client-ID) is
// present so the DHCP server still allocates a distinct lease per guest rather
// than reusing the host's IP.
static __always_inline void dhcp_ensure_client_id(struct __sk_buff *skb, const __u8 *guest_mac) {
    __u8 cookie[4] = {};
    if (bpf_skb_load_bytes(skb, O_DHCP_COOKIE, cookie, 4) < 0) return;
    if (cookie[0] != 99 || cookie[1] != 130 || cookie[2] != 83 || cookie[3] != 99) return;
    __u16 old_ulen = 0;
    if (bpf_skb_load_bytes(skb, O_UDP_LEN, &old_ulen, 2) < 0) return;
    __u32 udp_end = 34 + (__u32)hs(old_ulen);
    __u32 off = O_DHCP_OPTS;
    __u32 end_off = 0;
    for (int i = 0; i < 48; i++) {
        if (off >= udp_end || off > 1400) break;
        __u8 opt = 0;
        if (bpf_skb_load_bytes(skb, off, &opt, 1) < 0) break;
        if (opt == 0) { off += 1; continue; }
        if (opt == 255) { end_off = off; break; }
        if (opt == 61) return; // client already sent Client-ID
        __u8 olen = 0;
        if (bpf_skb_load_bytes(skb, off + 1, &olen, 1) < 0) break;
        off += 2 + (__u32)olen;
    }
    if (end_off < O_DHCP_OPTS || end_off > 1400) return;
    __u32 even_off = end_off & ~1u;
    __u32 need_len = even_off + 12;
    if (need_len > udp_end) {
        __u16 old_iplen = 0;
        if (bpf_skb_load_bytes(skb, O_V4_TOTLEN, &old_iplen, 2) < 0) return;
        if (need_len > skb->len && bpf_skb_change_tail(skb, need_len, 0) < 0) return;
        __u16 new_iplen = hs((__u16)(need_len - 14));
        __u16 new_ulen = hs((__u16)(need_len - 34));
        bpf_l3_csum_replace(skb, O_V4_CSUM, old_iplen, new_iplen, 2);
        bpf_skb_store_bytes(skb, O_V4_TOTLEN, &new_iplen, 2, 0);
        bpf_l4_csum_replace(skb, O_UDP_CSUM, old_ulen, new_ulen, BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0 | 2);
        bpf_l4_csum_replace(skb, O_UDP_CSUM, old_ulen, new_ulen, BPF_F_MARK_MANGLED_0 | 2);
        bpf_skb_store_bytes(skb, O_UDP_LEN, &new_ulen, 2, 0);
    }
    __u8 old12[12] = {}, new12[12] = {};
    if (bpf_skb_load_bytes(skb, even_off, old12, 12) < 0) return;
    for (int i = 0; i < 12; i++) new12[i] = old12[i];
    if (end_off & 1u) {
        new12[1] = 61; new12[2] = 7; new12[3] = 1;
        for (int i = 0; i < 6; i++) new12[4 + i] = guest_mac[i];
        new12[10] = 255;
    } else {
        new12[0] = 61; new12[1] = 7; new12[2] = 1;
        for (int i = 0; i < 6; i++) new12[3 + i] = guest_mac[i];
        new12[9] = 255;
    }
    __s64 diff = bpf_csum_diff((__be32 *)old12, 12, (__be32 *)new12, 12, 0);
    bpf_l4_csum_replace(skb, O_UDP_CSUM, 0, diff, BPF_F_MARK_MANGLED_0);
    bpf_skb_store_bytes(skb, even_off, new12, 12, 0);
}

// shared OUT logic. redirect_to: if nonzero, bpf_redirect there; else TC_ACT_OK.
static __always_inline int out_common(struct __sk_buff *skb, int is_direct) {
    struct cfg *c = getcfg();
    if (!c) return TC_ACT_OK;
    __u8 src[6];
    if (bpf_skb_load_bytes(skb, O_ETH_SRC, src, 6) < 0) return TC_ACT_OK;
    __u32 to = is_direct ? 0 : c->up0_ifx;
#define TERM (is_direct ? TC_ACT_OK : bpf_redirect(to, 0))

    if (mac_eq(src, c->hostmac)) {
        if (is_direct) return (skb->ingress_ifindex == 0) ? TC_ACT_OK : TC_ACT_SHOT;
        return TC_ACT_SHOT;
    }
    if (!is_direct && c->has_brmac && mac_eq(src, c->brmac)) return TC_ACT_SHOT;

    __u16 proto;
    if (bpf_skb_load_bytes(skb, O_ETHTYPE, &proto, 2) < 0) return TERM;

    if (proto == hs(ETH_P_IP)) {
        __u8 vihl = 0, l4 = 0;
        bpf_skb_load_bytes(skb, O_V4_IHL, &vihl, 1);
        bpf_skb_load_bytes(skb, O_V4_PROTO, &l4, 1);
        if ((vihl & 0x0f) == 5 && l4 == 17) {
            __u16 sp = 0, dp = 0;
            bpf_skb_load_bytes(skb, O_UDP_SPORT, &sp, 2);
            bpf_skb_load_bytes(skb, O_UDP_DPORT, &dp, 2);
            if (sp == hs(68) && dp == hs(67)) {
                __u8 bootp[3] = {};
                __u32 xid = 0;
                __u8 chaddr[6] = {};
                if (bpf_skb_load_bytes(skb, O_BOOTP_OP, bootp, 3) == 0 &&
                    bootp[0] == 1 && bootp[1] == 1 && bootp[2] == 6 &&
                    bpf_skb_load_bytes(skb, O_BOOTP_XID, &xid, 4) == 0 &&
                    bpf_skb_load_bytes(skb, O_BOOTP_CHADDR, chaddr, 6) == 0 &&
                    !mac_eq(chaddr, c->hostmac)) {
                    struct mac gm = {};
                    for (int i = 0; i < 6; i++) gm.a[i] = chaddr[i];
                    bpf_map_update_elem(&dhcp_xid, &xid, &gm, 0);
                    dhcp_ensure_client_id(skb, chaddr);
                    dhcp_rewrite_chaddr(skb, chaddr, c->hostmac);
                }
                bpf_skb_store_bytes(skb, O_ETH_SRC, c->hostmac, 6, 0);
                return TERM;
            }
        }
        __u32 ip;
        bpf_skb_load_bytes(skb, O_V4_SRC, &ip, 4);
        struct mac *m = bpf_map_lookup_elem(&ip2mac4, &ip);
        if (m && mac_eq(m->a, src)) {
            mark_seen4(ip);
            bpf_skb_store_bytes(skb, O_ETH_SRC, c->hostmac, 6, 0);
            return TERM;
        }
        learn4(ip, src);
        bpf_skb_store_bytes(skb, O_ETH_SRC, c->hostmac, 6, 0);
        return TERM;
    }
    if (proto == hs(ETH_P_ARP)) {
        bpf_skb_store_bytes(skb, O_ARP_SHA, c->hostmac, 6, 0);
        __u32 spa;
        bpf_skb_load_bytes(skb, O_ARP_SPA, &spa, 4);
        learn4(spa, src);
        mark_seen4(spa);
        bpf_skb_store_bytes(skb, O_ETH_SRC, c->hostmac, 6, 0);
        return TERM;
    }
    if (proto == hs(ETH_P_IPV6)) {
        __u8 nh = 0;
        bpf_skb_load_bytes(skb, O_V6_NH, &nh, 1);
        struct in6 s6;
        bpf_skb_load_bytes(skb, O_V6_SRC, &s6, 16);
        if (nh == 58) {
            __u8 t = 0;
            bpf_skb_load_bytes(skb, O_ICMP6, &t, 1);
            if (t == 135) { // NS
                if (is_unspec16(&s6)) { // DAD: learn target, no rewrite
                    struct in6 tgt; bpf_skb_load_bytes(skb, O_NSNA_TGT, &tgt, 16);
                    learn6(&tgt, src); mark_seen6(&tgt);
                    bpf_skb_store_bytes(skb, O_ETH_SRC, c->hostmac, 6, 0);
                    return TERM;
                }
                nd_rewrite(skb, O_NSNA_OPT, 1, c->hostmac);
                learn6(&s6, src); mark_seen6(&s6);
                bpf_skb_store_bytes(skb, O_ETH_SRC, c->hostmac, 6, 0);
                return TERM;
            }
            if (t == 136) { // NA: learn target
                nd_rewrite(skb, O_NSNA_OPT, 2, c->hostmac);
                struct in6 tgt; bpf_skb_load_bytes(skb, O_NSNA_TGT, &tgt, 16);
                learn6(&tgt, src); mark_seen6(&tgt);
                bpf_skb_store_bytes(skb, O_ETH_SRC, c->hostmac, 6, 0);
                return TERM;
            }
            if (t == 133) { // RS
                if (!is_unspec16(&s6)) {
                    nd_rewrite(skb, O_RS_OPT, 1, c->hostmac);
                    learn6(&s6, src); mark_seen6(&s6);
                }
                bpf_skb_store_bytes(skb, O_ETH_SRC, c->hostmac, 6, 0);
                return TERM;
            }
        }
        // valid / else
        struct mac *m = bpf_map_lookup_elem(&ip2mac6, &s6);
        if (m && mac_eq(m->a, src)) {
            mark_seen6(&s6);
            bpf_skb_store_bytes(skb, O_ETH_SRC, c->hostmac, 6, 0);
            return TERM;
        }
        if (!is_unspec16(&s6)) learn6(&s6, src);
        bpf_skb_store_bytes(skb, O_ETH_SRC, c->hostmac, 6, 0);
        return TERM;
    }
    return TERM;
#undef TERM
}

// "Nothing (more) for this bridge": the next program on the uplink decides. TC_ACT_OK would end
// the whole TCX chain, so of several pbridge instances on one uplink only the first would ever
// see inbound frames (no DHCP and no unicast for the guests of the others), and programs of the
// platform behind it (Android's clat and tethering offload, on clsact) would be skipped.
#define NEXT TC_ACT_UNSPEC

static __always_inline int in_common(struct __sk_buff *skb, int is_direct) {
    struct cfg *c = getcfg();
    if (!c) return NEXT;
    __u8 dst[6], src[6];
    if (bpf_skb_load_bytes(skb, O_ETH_DST, dst, 6) < 0) return NEXT;
    if (bpf_skb_load_bytes(skb, O_ETH_SRC, src, 6) < 0) return NEXT;
    // Reflected self-frame guard: a Wi-Fi AP echoes a STA's own transmissions back
    // down (broadcasts at the next DTIM, unicast-to-own-mac via hairpin), so frames
    // with src == HOSTMAC can and do arrive on up0 ingress. They are always copies of
    // something we sent; processing them is poison — a reflected GARP/keepalive would
    // be dup'd into the guest bridge and repoint the host's own neighbour entry for a
    // guest to HOSTMAC (host->guest then dies on the OUT src-drop), and a hairpinned
    // ARP reply would be demuxed back to a guest, teaching it host-ip -> HOSTMAC.
    if (mac_eq(src, c->hostmac)) return TC_ACT_SHOT;
    int dst_is_host = mac_eq(dst, c->hostmac);
    __u32 fwd0 = c->fwd0_ifx;
    __u16 proto;
    if (bpf_skb_load_bytes(skb, O_ETHTYPE, &proto, 2) < 0) return NEXT;

    // AP Proxy-ARP guard: a Wi-Fi AP (e.g. Wi-Fi 7 / 802.11v Proxy ARP) can answer
    // a guest's RFC 5227 ACD probe on behalf of a DHCP lease whose chaddr was rewritten
    // to HOSTMAC, sending an ARP reply with eth.src = AP_MAC and ARP.SHA = HOSTMAC.
    // Because eth.src != HOSTMAC it bypasses the reflected self-frame guard above; if
    // cloned or demuxed into the guest bridge, Windows sees SHA != guest_mac and marks
    // its own lease Duplicate (falling back to 169.254.x.x). No external host legitimately
    // owns HOSTMAC, so drop any inbound ARP whose SHA == HOSTMAC.
    if (proto == hs(ETH_P_ARP)) {
        __u8 sha[6];
        if (bpf_skb_load_bytes(skb, O_ARP_SHA, sha, 6) == 0 && mac_eq(sha, c->hostmac))
            return TC_ACT_SHOT;
    }

    // Inbound DHCPv4 reply (BOOTREPLY, udp 67->68): restore guest chaddr and
    // redirect to the guest bridge when xid matches an outbound guest request.
    // Works for both unicast replies to HOSTMAC and broadcast replies passed by
    // Android Wi-Fi APF (which requires chaddr == HOSTMAC).
    if (proto == hs(ETH_P_IP) && (dst_is_host || skb->pkt_type == PACKET_BROADCAST)) {
        __u8 vihl = 0, l4 = 0;
        bpf_skb_load_bytes(skb, O_V4_IHL, &vihl, 1);
        bpf_skb_load_bytes(skb, O_V4_PROTO, &l4, 1);
        if ((vihl & 0x0f) == 5 && l4 == 17) {
            __u16 sp = 0, dp = 0;
            bpf_skb_load_bytes(skb, O_UDP_SPORT, &sp, 2);
            bpf_skb_load_bytes(skb, O_UDP_DPORT, &dp, 2);
            if (sp == hs(67) && dp == hs(68)) {
                __u8 bootp[3] = {};
                __u32 xid = 0;
                __u8 chaddr[6] = {};
                if (bpf_skb_load_bytes(skb, O_BOOTP_OP, bootp, 3) == 0 &&
                    bootp[0] == 2 && bootp[1] == 1 && bootp[2] == 6 &&
                    bpf_skb_load_bytes(skb, O_BOOTP_XID, &xid, 4) == 0 &&
                    bpf_skb_load_bytes(skb, O_BOOTP_CHADDR, chaddr, 6) == 0) {
                    struct mac *gm = bpf_map_lookup_elem(&dhcp_xid, &xid);
                    if (gm) {
                        if (!mac_eq(chaddr, gm->a))
                            dhcp_rewrite_chaddr(skb, chaddr, gm->a);
                        if (dst_is_host)
                            bpf_skb_store_bytes(skb, O_ETH_DST, gm->a, 6, 0);
                        return is_direct ? TC_ACT_OK : bpf_redirect(fwd0, 0);
                    }
                    if (dst_is_host && !mac_eq(chaddr, c->hostmac) && !(chaddr[0] & 1)) {
                        bpf_skb_store_bytes(skb, O_ETH_DST, chaddr, 6, 0);
                        return is_direct ? TC_ACT_OK : bpf_redirect(fwd0, 0);
                    }
                }
            }
        }
    }

    // host accept
    if (proto == hs(ETH_P_IP) && dst_is_host) {
        __u32 ip; bpf_skb_load_bytes(skb, O_V4_DST, &ip, 4);
        if (bpf_map_lookup_elem(&host4, &ip)) return NEXT;
    }
    if (proto == hs(ETH_P_ARP)) {
        __u32 tpa; bpf_skb_load_bytes(skb, O_ARP_TPA, &tpa, 4);
        if (bpf_map_lookup_elem(&host4, &tpa)) return NEXT;
    }
    if (proto == hs(ETH_P_IPV6) && dst_is_host) {
        struct in6 ip; bpf_skb_load_bytes(skb, O_V6_DST, &ip, 16);
        if (bpf_map_lookup_elem(&host6, &ip)) return NEXT;
    }
    // bcast/mcast -> dup to guest side (fwd mode only; direct lets bridge flood)
    if (!is_direct) {
        if (skb->pkt_type == PACKET_BROADCAST || skb->pkt_type == PACKET_MULTICAST) {
            bpf_clone_redirect(skb, fwd0, 0);
            return NEXT;
        }
    }
    // demux
    if (proto == hs(ETH_P_IP) && dst_is_host) {
        __u32 ip; bpf_skb_load_bytes(skb, O_V4_DST, &ip, 4);
        struct mac *m = bpf_map_lookup_elem(&ip2mac4, &ip);
        if (m) {
            bpf_skb_store_bytes(skb, O_ETH_DST, m->a, 6, 0);
            return is_direct ? TC_ACT_OK : bpf_redirect(fwd0, 0);
        }
    }
    if (proto == hs(ETH_P_IPV6) && dst_is_host) {
        struct in6 ip; bpf_skb_load_bytes(skb, O_V6_DST, &ip, 16);
        struct mac *m = bpf_map_lookup_elem(&ip2mac6, &ip);
        if (m) {
            bpf_skb_store_bytes(skb, O_ETH_DST, m->a, 6, 0);
            return is_direct ? TC_ACT_OK : bpf_redirect(fwd0, 0);
        }
    }
    if (proto == hs(ETH_P_ARP) && dst_is_host) {
        __u32 tpa; bpf_skb_load_bytes(skb, O_ARP_TPA, &tpa, 4);
        struct mac *m = bpf_map_lookup_elem(&ip2mac4, &tpa);
        if (m) {
            bpf_skb_store_bytes(skb, O_ARP_THA, m->a, 6, 0);
            bpf_skb_store_bytes(skb, O_ETH_DST, m->a, 6, 0);
            return is_direct ? TC_ACT_OK : bpf_redirect(fwd0, 0);
        }
    }
    return NEXT;
}

__attribute__((section("classifier/fwd_out"), used))
int fwd_out(struct __sk_buff *skb) { return out_common(skb, 0); }
__attribute__((section("classifier/fwd_in"), used))
int fwd_in(struct __sk_buff *skb) { return in_common(skb, 0); }
__attribute__((section("classifier/direct_out"), used))
int direct_out(struct __sk_buff *skb) { return out_common(skb, 1); }
__attribute__((section("classifier/direct_in"), used))
int direct_in(struct __sk_buff *skb) { return in_common(skb, 1); }

__attribute__((section("classifier/egress_guard"), used))
int egress_guard(struct __sk_buff *skb) {
    struct cfg *c = getcfg();
    if (!c) return NEXT;
    __u8 src[6];
    if (bpf_skb_load_bytes(skb, O_ETH_SRC, src, 6) < 0) return NEXT;
    if (!mac_eq(src, c->hostmac)) bpf_skb_store_bytes(skb, O_ETH_SRC, c->hostmac, 6, 0);

    // Discovery dup: a host-originated ARP-request / NS for an unknown target is cloned to
    // fwd0 so a *silent* guest (static IP, no traffic yet) replies and gets learned — then
    // host->guest works on retry via the /32-/128 vmroute. Clone (not redirect): the original
    // still goes upstream so the gateway is still resolved. Only host-originated: if the
    // source IP is already a learned guest (in ip2mac), it's guest ARP/NS that was redirected
    // here, so we don't echo it back.
    //
    // The clone is made ADDRESS-ANONYMOUS before it enters the guest bridge (ARP: spa=0,
    // the RFC 5227 probe form; NS: src=:: + SLLAO neutralized, the DAD form) and the
    // original is restored right after (clone_redirect snapshots the current skb). A clone
    // carrying "host-ip @ HOSTMAC" teaches every guest that mapping — correct on the wire
    // but wrong on the bridge segment (there the host is the bridge's mac), so a guest
    // would send all host-bound traffic out the uplink instead. Guests still answer the
    // anonymous probe (defend/DAD reply), the reply is addressed to sha/L2 = HOSTMAC, so
    // it crosses fwd0 and gets learned exactly as before. Only broadcast (ARP) /
    // solicited-node multicast (NS) solicitations are cloned — a unicast NUD probe cannot
    // discover a silent guest, and the kernel falls back to multicast resolution anyway.
    __u16 proto;
    if (bpf_skb_load_bytes(skb, O_ETHTYPE, &proto, 2) < 0) return NEXT;
    __u8 dst[6];
    if (bpf_skb_load_bytes(skb, O_ETH_DST, dst, 6) < 0) return NEXT;
    if (proto == hs(ETH_P_ARP)) {
        __u8 bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        __u16 op = 0;
        bpf_skb_load_bytes(skb, O_ARP_OP, &op, 2);
        if (op == hs(1) && mac_eq(dst, bcast)) { // broadcast request
            __u32 spa = 0;
            bpf_skb_load_bytes(skb, O_ARP_SPA, &spa, 4);
            // spa != 0: skip RFC 5227 ACD probes (v4 analog of the NS src != :: DAD guard
            // below). Else the guest's own probe is cloned back over the bridge and read as a
            // conflict, so the guest declines every DHCP offer.
            if (spa != 0 && !bpf_map_lookup_elem(&ip2mac4, &spa)) {
                __u32 zero = 0;
                bpf_skb_store_bytes(skb, O_ARP_SPA, &zero, 4, 0); // ACD-ize (no ARP csum)
                bpf_clone_redirect(skb, c->fwd0_ifx, 0);
                bpf_skb_store_bytes(skb, O_ARP_SPA, &spa, 4, 0); // restore for the wire
            }
        }
    } else if (proto == hs(ETH_P_IPV6)) {
        __u8 nh = 0;
        bpf_skb_load_bytes(skb, O_V6_NH, &nh, 1);
        // dst 33:33:* = IPv6 multicast mac (solicited-node resolution NS)
        if (nh == 58 && dst[0] == 0x33 && dst[1] == 0x33) {
            __u8 t = 0;
            bpf_skb_load_bytes(skb, O_ICMP6, &t, 1);
            if (t == 135) { // NS
                struct in6 s6;
                __u8 o4[4]; // first ND option: type, len, mac[0..2]
                bpf_skb_load_bytes(skb, O_V6_SRC, &s6, 16);
                if (!is_unspec16(&s6) && !bpf_map_lookup_elem(&ip2mac6, &s6) &&
                    bpf_skb_load_bytes(skb, O_NSNA_OPT, o4, 4) == 0 && o4[0] == 1) {
                    // DAD-ize the clone: src -> ::, SLLAO type -> unassigned(200) so
                    // receivers ignore it (a DAD NS must carry no SLLAO; RFC 4861 §7.1.1
                    // only rejects a *recognized* source-lladdr option, unknown options
                    // are skipped). Both edits are ICMPv6-csum-covered (src via the
                    // pseudo-header) — incremental fix, then undo everything post-clone.
                    struct in6 zero6 = {};
                    __u8 n4[4] = {200, o4[1], o4[2], o4[3]};
                    __s64 dsrc = bpf_csum_diff((__be32 *)s6.a, 16, (__be32 *)zero6.a, 16, 0);
                    __s64 dopt = bpf_csum_diff((__be32 *)o4, 4, (__be32 *)n4, 4, 0);
                    bpf_l4_csum_replace(skb, O_ICMP6_CSUM, 0, dsrc, 0);
                    bpf_l4_csum_replace(skb, O_ICMP6_CSUM, 0, dopt, 0);
                    bpf_skb_store_bytes(skb, O_V6_SRC, zero6.a, 16, 0);
                    bpf_skb_store_bytes(skb, O_NSNA_OPT, n4, 1, 0);
                    bpf_clone_redirect(skb, c->fwd0_ifx, 0);
                    __s64 rsrc = bpf_csum_diff((__be32 *)zero6.a, 16, (__be32 *)s6.a, 16, 0);
                    __s64 ropt = bpf_csum_diff((__be32 *)n4, 4, (__be32 *)o4, 4, 0);
                    bpf_l4_csum_replace(skb, O_ICMP6_CSUM, 0, rsrc, 0);
                    bpf_l4_csum_replace(skb, O_ICMP6_CSUM, 0, ropt, 0);
                    bpf_skb_store_bytes(skb, O_V6_SRC, s6.a, 16, 0);
                    bpf_skb_store_bytes(skb, O_NSNA_OPT, o4, 1, 0);
                }
            }
        }
    }
    return NEXT;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
