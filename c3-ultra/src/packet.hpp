#pragma once
#include "utils.hpp"
#include <cstdint>
#include <cstring>
#include <arpa/inet.h>

struct pseudo_header {
    uint32_t src;
    uint32_t dst;
    uint8_t  zero;
    uint8_t  proto;
    uint16_t len;
};

static inline uint16_t csum(const void* data, int len) {
    const uint16_t* p = (const uint16_t*)data;
    uint32_t sum = 0;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len) sum += *(uint8_t*)p;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return ~sum;
}

struct iphdr_t {
    uint8_t  ihl_ver;
    uint8_t  tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  proto;
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;
} __attribute__((packed));

struct tcphdr_t {
    uint16_t sport;
    uint16_t dport;
    uint32_t seq;
    uint32_t ack;
    uint8_t  off_res;
    uint8_t  flags;
    uint16_t window;
    uint16_t check;
    uint16_t urg;
} __attribute__((packed));

struct udphdr_t {
    uint16_t sport;
    uint16_t dport;
    uint16_t len;
    uint16_t check;
} __attribute__((packed));

struct icmphdr_t {
    uint8_t  type;
    uint8_t  code;
    uint16_t check;
    uint16_t id;
    uint16_t seq;
} __attribute__((packed));

inline void build_ip(iphdr_t* ip, uint32_t src, uint32_t dst, uint8_t proto, uint16_t payload_len, uint8_t ttl = 64) {
    ip->ihl_ver  = (4 << 4) | 5;
    ip->tos      = 0;
    ip->tot_len  = htons(sizeof(iphdr_t) + payload_len);
    ip->id       = htons((uint16_t)g_rng());
    ip->frag_off = 0;
    ip->ttl      = ttl;
    ip->proto    = proto;
    ip->check    = 0;
    ip->saddr    = src;
    ip->daddr    = dst;
    ip->check    = csum(ip, sizeof(iphdr_t));
}
