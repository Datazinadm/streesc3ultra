#pragma once
#include <string>
#include <cstdio>
#include <cstdlib>
#include <iostream>

struct ConfigL3L4 { std::string ip; int port; int threads; int time_sec; long long rps; int method; };
struct ConfigL7  { std::string ip; int port; int threads; int time_sec; long long rps; int method; std::string path; };

inline std::string read_line(const char* prompt) {
    std::string s;
    printf("\033[1;36m%s\033[0m", prompt);
    std::getline(std::cin, s);
    return s;
}

inline bool parse_int(const std::string& s, long long& out) {
    try { size_t p; out = std::stoll(s, &p); return p == s.size(); }
    catch (...) { return false; }
}

inline int choose_mode() {
    printf("\033[1;33m[+] Escolha o modo:\033[0m\n");
    printf("    1) L3 + L4  (rede, transporte)\n");
    printf("    2) L7       (HTTP + HTTPS/TLS + CF bypass)\n");
    while (true) {
        std::string s = read_line("[?] Modo [1-2]: ");
        long long v;
        if (parse_int(s, v) && v >= 1 && v <= 2) return (int)v;
    }
}

inline ConfigL3L4 run_cli_l3l4() {
    ConfigL3L4 c{};
    while (true) { std::string s = read_line("[?] IP alvo: "); if (!s.empty()) { c.ip = s; break; } }
    while (true) { std::string s = read_line("[?] Porta (0 = padrão): "); long long v; if (parse_int(s, v) && v >= 0 && v <= 65535) { c.port = (int)v; break; } }
    while (true) { std::string s = read_line("[?] Threads: "); long long v; if (parse_int(s, v) && v > 0) { c.threads = (int)v; break; } }
    while (true) { std::string s = read_line("[?] Tempo (s): "); long long v; if (parse_int(s, v) && v > 0) { c.time_sec = (int)v; break; } }
    while (true) { std::string s = read_line("[?] RPS (0 = ilimitado): "); long long v; if (parse_int(s, v) && v >= 0) { c.rps = v; break; } }
    printf("\n\033[1;33m[+] Métodos L3+L4:\033[0m\n");
    printf("     1) ICMP FLOOD\n");
    printf("     2) ICMP SMURF\n");
    printf("     3) UDP FLOOD\n");
    printf("     4) TCP SYN\n");
    printf("     5) TCP ACK\n");
    printf("     6) TCP RST\n");
    printf("     7) TCP XMAS\n");
    printf("     8) TCP NULL\n");
    printf("     9) TCP FIN\n");
    printf("    10) TCP PSH\n");
    printf("    11) TCP SYN FRAG\n");
    printf("    12) UDP BYPASS\n");
    printf("    13) UDP AMP DNS\n");
    printf("    14) UDP AMP NTP\n");
    printf("    15) UDP RAW SPOOF\n");
    printf("    16) TCP CONNECT\n");
    while (true) { std::string s = read_line("[?] Método [1-16]: "); long long v; if (parse_int(s, v) && v >= 1 && v <= 16) { c.method = (int)v; break; } }
    return c;
}

inline ConfigL7 run_cli_l7() {
    ConfigL7 c{};
    while (true) { std::string s = read_line("[?] IP alvo: "); if (!s.empty()) { c.ip = s; break; } }
    while (true) { std::string s = read_line("[?] Porta (80/443): "); long long v; if (parse_int(s, v) && v > 0 && v <= 65535) { c.port = (int)v; break; } }
    while (true) { std::string s = read_line("[?] Threads: "); long long v; if (parse_int(s, v) && v > 0) { c.threads = (int)v; break; } }
    while (true) { std::string s = read_line("[?] Tempo (s): "); long long v; if (parse_int(s, v) && v > 0) { c.time_sec = (int)v; break; } }
    while (true) { std::string s = read_line("[?] RPS (0 = ilimitado): "); long long v; if (parse_int(s, v) && v >= 0) { c.rps = v; break; } }
    printf("\n\033[1;33m[+] Métodos L7:\033[0m\n");
    printf("     1) HTTP GET\n");
    printf("     2) HTTP POST\n");
    printf("     3) GET + POST MIX\n");
    printf("     4) HTTP BYPASS\n");
    printf("     5) HTTP SLOW\n");
    printf("     6) HTTP KEEPALIVE\n");
    printf("     7) HTTP PIPELINE\n");
    printf("     8) HTTP RANGE\n");
    printf("     9) HTTP HEAD\n");
    printf("    10) HTTP RANDOM\n");
    printf("    11) HTTPS GET\n");
    printf("    12) HTTPS POST\n");
    printf("    13) TLS BYPASS\n");
    printf("    14) CLOUDFLARE BYPASS\n");
    printf("    15) TLS RANDOM\n");
    printf("    16) HTTP CHUNKED\n");
    printf("    17) HTTP JSON\n");
    printf("    18) HTTP MULTIPART\n");
    printf("    19) HTTP COOKIE\n");
    printf("    20) HTTP WS UPGRADE\n");
    while (true) { std::string s = read_line("[?] Método [1-20]: "); long long v; if (parse_int(s, v) && v >= 1 && v <= 20) { c.method = (int)v; break; } }
    std::string p = read_line("[?] Caminho (ENTER = /): ");
    c.path = p.empty() ? "/" : p;
    return c;
}
