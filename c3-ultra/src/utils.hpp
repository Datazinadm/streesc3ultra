#pragma once
#include <string>
#include <vector>
#include <fstream>
#include <random>
#include <mutex>
#include <cstdio>
#include <cstdint>

static std::mt19937_64 g_rng(std::random_device{}());
inline uint32_t rnd32() { return (uint32_t)g_rng(); }
inline uint16_t rnd16() { return (uint16_t)g_rng(); }
inline uint16_t rnd_port() { return 1024 + (rnd16() % 60000); }

inline std::vector<std::string> load_lines(const std::string& path) {
    std::vector<std::string> out;
    std::ifstream f(path);
    if (!f.is_open()) return out;
    std::string s;
    while (std::getline(f, s)) {
        if (!s.empty() && s[0] != '#') out.push_back(s);
    }
    return out;
}

inline std::string pick(const std::vector<std::string>& v) {
    if (v.empty()) return "";
    return v[rnd32() % v.size()];
}

inline std::string random_ip_str() {
    char buf[32];
    snprintf(buf, sizeof(buf), "%d.%d.%d.%d",
             (rnd32() % 223) + 1, rnd32() % 256, rnd32() % 256, rnd32() % 256);
    return buf;
}

inline std::string random_hex(int n) {
    static const char* h = "0123456789abcdef";
    std::string s; s.reserve(n);
    for (int i = 0; i < n; i++) s += h[rnd32() % 16];
    return s;
}
