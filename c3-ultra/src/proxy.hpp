#pragma once
#include "utils.hpp"
#include <mutex>

struct Proxy { std::string host; int port; bool socks5; };
inline std::vector<Proxy> g_proxies;
inline std::mutex g_proxy_mtx;

inline bool load_proxies(const std::string& path) {
    auto lines = load_lines(path);
    std::lock_guard<std::mutex> lk(g_proxy_mtx);
    g_proxies.clear();
    for (auto& line : lines) {
        Proxy p{}; p.socks5 = false;
        std::string l = line;
        if (l.rfind("socks5://", 0) == 0) { p.socks5 = true; l = l.substr(9); }
        else if (l.rfind("http://", 0) == 0) l = l.substr(7);
        auto c = l.find(':');
        if (c == std::string::npos) continue;
        p.host = l.substr(0, c);
        try { p.port = std::stoi(l.substr(c + 1)); } catch (...) { continue; }
        g_proxies.push_back(p);
    }
    return !g_proxies.empty();
}

inline Proxy pick_proxy() {
    std::lock_guard<std::mutex> lk(g_proxy_mtx);
    if (g_proxies.empty()) return {"", 0, false};
    return g_proxies[rnd32() % g_proxies.size()];
}
