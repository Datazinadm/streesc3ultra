<div align="center">

# 🚀 C3 ULTRA — STRESS CENTRAL

### `v3.0` — L3 + L4 + L7 Stress Tester

![C++](https://img.shields.io/badge/C%2B%2B-17-blue?style=for-the-badge&logo=c%2B%2B)
![OpenSSL](https://img.shields.io/badge/OpenSSL-3.x-green?style=for-the-badge&logo=openssl)
![Linux](https://img.shields.io/badge/Linux-x86__64-orange?style=for-the-badge&logo=linux)
![License](https://img.shields.io/badge/license-MIT-red?style=for-the-badge)

**20 métodos L3+L4 · 20 métodos L7 · TLS real · Cloudflare bypass · Amplificação**

</div>

---

## 📖 Índice

- [O que é](#-o-que-é)
- [Camadas explicadas](#-camadas-explicadas)
  - [L3 — Network](#-l3--network)
  - [L4 — Transport](#-l4--transport)
  - [L7 — Application](#-l7--application)
- [Métodos L3+L4](#-métodos-l3l4-16)
- [Métodos L7](#-métodos-l7-20)
- [Instalação](#-instalação)
- [Build](#-build)
- [Uso](#-uso)
- [Configuração](#-configuração)
- [Stats ao vivo](#-stats-ao-vivo)
- [Troubleshooting](#-troubleshooting)
- [Aviso](#-aviso)

---

## 🎯 O que é

**C3 ULTRA** é uma ferramenta de stress test multi-camada escrita em C++17. Combina ataques de rede (L3), transporte (L4) e aplicação (L7) num binário só, com menu interativo, TLS real via OpenSSL, e rotação de proxies.

Foi construída para testar **resiliência de infraestrutura própria** ou sob autorização. Não é pra atacar terceiros.

### ✨ Destaques

| Feature | Descrição |
|---------|-----------|
| ⚡ **sendmmsg** | Batch de 512-1024 pacotes por syscall — 10x mais throughput |
| 🔀 **IP Spoof** | Src aleatório em cada pacote (L3/L4) |
| 🎭 **TTL variável** | 32-232, evita fingerprint de OS |
| 🧩 **Fragment fake** | Flag MF em UDP BYPASS e TCP SYN FRAG |
| 🔐 **TLS real** | OpenSSL com cipher downgrade e SNI falso |
| ☁️ **CF Bypass** | Headers Cloudflare fakes |
| 🎲 **UA rotation** | Chrome 156, Firefox 158, Safari 27 (2026) |
| 🌐 **Proxy rotativo** | HTTP e SOCKS5, por request |
| 📊 **Stats ao vivo** | pps e Mbps em tempo real |
| 🛑 **Ctrl+C limpo** | Signal handler, sem zumbi |

---

## 🧱 Camadas explicadas

### 🌐 L3 — Network

**O que é:** camada de **rede** do modelo OSI. Trabalha com pacotes IP crus. Aqui você forja o cabeçalho IP inteiro — endereço de origem, destino, TTL, fragmentação, protocolo.

**O que faz:** testa roteadores, firewalls de borda, e a capacidade da rede de absorver pacotes.

**Vantagens:**
- Spoof de IP real (o alvo não sabe de onde vem)
- Controle total do pacote
- Difícil de filtrar sem bloquear tráfego legítimo

**Limitação:** precisa root e `IP_HDRINCL`.

**Métodos desta camada:**
- `ICMP FLOOD` — enxurrada de echo request
- `ICMP SMURF` — src = dst = alvo, amplifica na rede local

---

### 🔌 L4 — Transport

**O que é:** camada de **transporte**. Trabalha com TCP e UDP. Aqui você controla a porta, os flags do TCP, e o payload do segmento.

**O que faz:** esgota tabelas de conexão, derruba pools do sistema operacional, amplifica via refletores.

**Vantagens:**
- Handshake real ou forjado (você escolhe)
- Flags malformados (XMAS, NULL) confundem IDS
- Amplificação multiplica volume por 10-50x

**Limitação:** TCP spoof requer raw socket; UDP amp depende de refletor vulnerável.

**Métodos desta camada:**
- `UDP FLOOD` — datagramas em batch de 1024
- `TCP SYN/ACK/RST/XMAS/NULL/FIN/PSH` — cada um com um flag diferente
- `TCP SYN FRAG` — SYN + fragmento falso
- `UDP BYPASS` — UDP raw + fragmento + spoof
- `UDP AMP DNS/NTP` — query amplificada
- `UDP RAW SPOOF` — payload variável 64-1400B
- `TCP CONNECT` — handshake real

---

### 🌍 L7 — Application

**O que é:** camada de **aplicação**. Trabalha com HTTP, HTTPS, WebSocket. Aqui você monta requests que parecem tráfego legítimo de navegador.

**O que faz:** esgota o servidor web (Apache, Nginx, IIS), satura o pool de workers, força processamento de payload inútil.

**Vantagens:**
- Parece tráfego real (difícil filtrar sem bloquear usuário)
- Bypassa WAF com headers e UAs corretos
- Funciona com TLS real na 443

**Limitação:** precisa de proxy rotativo contra CDN grande; HTTPS requer OpenSSL.

**Métodos desta camada:**
- `HTTP GET/POST/MIX` — clássicos
- `HTTP BYPASS` — method aleatório, headers malformados
- `HTTP SLOW` — Slowloris, 300 conexões lentas
- `HTTP KEEPALIVE/PIPELINE` — requests encadeados
- `HTTP RANGE/HEAD` — processamento pesado com payload leve
- `HTTP RANDOM` — mistura tudo
- `HTTPS GET/POST` — com TLS
- `TLS BYPASS` — cipher fraco + SNI falso
- `CF BYPASS` — headers Cloudflare fakes
- `TLS RANDOM` — mistura TLS
- `HTTP CHUNKED` — Transfer-Encoding chunked
- `HTTP JSON` — POST application/json
- `HTTP MULTIPART` — upload multipart
- `HTTP COOKIE` — cookies aleatórios
- `HTTP WS UPGRADE` — WebSocket handshake

---

## 🔥 Métodos L3+L4 (16)

<div align="center">

| # | Método | Camada | O que faz | Quando usar |
|:-:|--------|:------:|-----------|-------------|
| 1 | 🏓 **ICMP FLOOD** | L3 | Echo request com spoof, batch 512 | Rede sem filtro ICMP |
| 2 | 💥 **ICMP SMURF** | L3 | Src = dst = alvo, amplifica em rede local | Rede com broadcast aberto |
| 3 | 📦 **UDP FLOOD** | L4 | DGRAM batch 1024, payload 1472B | Serviço UDP exposto |
| 4 | 🤝 **TCP SYN** | L4 | Flag 0x02, spoof de IP, TTL variável | Esgota tabela de conexão |
| 5 | ✅ **TCP ACK** | L4 | Flag 0x10, evasão de filtro SYN | Firewall só bloqueia SYN |
| 6 | 🚫 **TCP RST** | L4 | Flag 0x04, derruba conexões | Derrubar sessões ativas |
| 7 | 🎄 **TCP XMAS** | L4 | FIN+PSH+URG, pacote malformado | Confundir IDS |
| 8 | ⬜ **TCP NULL** | L4 | Sem flags, evasão pura | Evadir IDS moderno |
| 9 | 🏁 **TCP FIN** | L4 | Flag 0x01 | Derrubar conexão sem handshake |
| 10 | 📤 **TCP PSH** | L4 | Flag 0x08 | Testar stack TCP |
| 11 | 🧩 **TCP SYN FRAG** | L4 | SYN + fragmento (flag MF) | Evadir firewall L4 |
| 12 | 🚪 **UDP BYPASS** | L4 | UDP raw + fragmento + spoof | Furar DPI simples |
| 13 | 📡 **UDP AMP DNS** | L4 | Query ANY, amplifica resposta | Refletor DNS aberto |
| 14 | ⏰ **UDP AMP NTP** | L4 | Monlist request | Refletor NTP aberto |
| 15 | 🎭 **UDP RAW SPOOF** | L4 | Payload 64-1400B variável, spoof total | Volume máximo UDP |
| 16 | 🔗 **TCP CONNECT** | L4 | Handshake real, esgota pool | Servidor TCP real |

</div>

---

## 🌐 Métodos L7 (20)

<div align="center">

| # | Método | O que faz | Quando usar |
|:-:|--------|-----------|-------------|
| 1 | 📥 **HTTP GET** | Request GET direto | Site HTTP simples |
| 2 | 📤 **HTTP POST** | POST com body aleatório | API que aceita POST |
| 3 | 🔄 **GET + POST MIX** | Alterna GET/POST | Variedade de tráfego |
| 4 | 🥷 **HTTP BYPASS** | Method aleatório, headers malformados | WAF fraco |
| 5 | 🐌 **HTTP SLOW** | Slowloris — 300 conexões lentas | Apache com pool limitado |
| 6 | 🔁 **HTTP KEEPALIVE** | 20 requests por conexão | Servidor com rate limit por IP |
| 7 | 📚 **HTTP PIPELINE** | 50 requests crus por conexão | Testar pipeline HTTP/1.1 |
| 8 | 📏 **HTTP RANGE** | Range gigante, processamento pesado | Servidor que serve arquivos |
| 9 | 👁️ **HTTP HEAD** | Leve, muitas conexões | Rate limit por request |
| 10 | 🎲 **HTTP RANDOM** | Mistura 1-9 | Bypass de assinatura |
| 11 | 🔐 **HTTPS GET** | GET com TLS real | Site HTTPS |
| 12 | 🔐 **HTTPS POST** | POST com TLS real | API HTTPS |
| 13 | 🕵️ **TLS BYPASS** | Cipher fraco + SNI falso | Filtro SNI-based |
| 14 | ☁️ **CLOUDFLARE BYPASS** | Headers CF fakes | Site atrás de CF |
| 15 | 🌀 **TLS RANDOM** | Mistura 11-14 | Evasão de WAF |
| 16 | 🧱 **HTTP CHUNKED** | Transfer-Encoding chunked | WAF que não inspeciona chunk |
| 17 | 📋 **HTTP JSON** | POST application/json | API REST |
| 18 | 📎 **HTTP MULTIPART** | Upload multipart | Formulário de upload |
| 19 | 🍪 **HTTP COOKIE** | Cookies aleatórios por request | Sessão fake |
| 20 | 🔌 **HTTP WS UPGRADE** | WebSocket handshake flood | Servidor com WS |
| DEV| FEITO POR @EXUMIRIN BY: GHOSTC3
</div>

---

## 📥 Instalação

### 🐧 Debian / Ubuntu / Kali

```bash
sudo apt update
sudo apt install -y g++ make libssl-dev zlib1g-dev
