#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "MinHook.h"

#ifndef IP_UNICAST_IF
#define IP_UNICAST_IF 31
#endif

#ifndef IF_TYPE_SOFTWARE_LOOPBACK
#define IF_TYPE_SOFTWARE_LOOPBACK 24
#endif

#define SNC_SHM_MAGIC   0x534E4331u /* "SNC1" */
#define SNC_SHM_VERSION 1u

static const GUID SNC_WSAID_CONNECTEX = {
    0x25a207b9, 0xddf3, 0x4660, { 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e }
};

static const GUID SNC_WSAID_WSASENDMSG = {
    0xa441e712, 0x754f, 0x43ca, { 0x84, 0xa7, 0x0d, 0xee, 0x44, 0xcf, 0x60, 0x6d }
};

enum {
    MODE_NONE  = 0,
    MODE_POOL1 = 1,
    MODE_POOL2 = 2
};

typedef struct SncLiveConfig {
    uint32_t magic;
    uint32_t version;
    uint32_t mode;
    uint32_t tunIpNet;
    uint32_t tunIfIndex;
    uint32_t xrayPid;
    uint32_t hideKey;
    uint32_t hideMask;
    uint32_t hasHideIp;
    uint32_t generation;
    uint32_t extraTunIf[3];
    uint32_t extraXrayPid[2];
    uint32_t extraTunIp1;
    uint32_t physIfIndex;
} SncLiveConfig;

static int      g_mode           = MODE_NONE;
static int      g_poolSlot       = -1; /* 0..3 when attached via multi-pool watcher/launcher */
static uint32_t g_tunIP          = 0; /* network byte order */
static DWORD    g_tunIfIndex     = 0;
static DWORD    g_physIfIndex    = 0; /* physical NIC ifIndex for MODE_POOL2 bypass in system-wide mode */
static DWORD    g_xrayPid        = 0;
static DWORD    g_selfPid        = 0;
static uint32_t g_hideKey        = 0;
static uint32_t g_hideMask       = 0;
static int      g_hasHideIP      = 0;
static DWORD    g_extraTunIf[3]  = {0, 0, 0};
static DWORD    g_extraXrayPid[2]= {0, 0};
static uint32_t g_extraTunIp1    = 0;
static uint32_t g_lastGen        = 0;
static LONG     g_dnsSeq         = 100;
static int      g_envPinned      = 0;
static CRITICAL_SECTION g_extHookLock;
static volatile LONG g_directConnectExHooked  = 0;
static volatile LONG g_directWSASendMsgHooked = 0;
static volatile LONG g_shuttingDown           = 0;
static ULONGLONG g_lastPidPollMs = 0;
static CRITICAL_SECTION g_cfgLock;
static int      g_locksReady     = 0;
static WCHAR    g_dllPathW[MAX_PATH] = {0};

static HANDLE               g_liveMap  = NULL;
static const SncLiveConfig *g_liveView = NULL;

static void refresh_live_state(void);

static int is_any_tun_if(DWORD ifIdx) {
    if (ifIdx == 0) return 0;
    if (g_tunIfIndex != 0 && ifIdx == g_tunIfIndex) return 1;
    for (int i = 0; i < 3; i++) {
        if (g_extraTunIf[i] != 0 && ifIdx == g_extraTunIf[i]) return 1;
    }
    return 0;
}

static int is_any_xray_pid(DWORD pid) {
    if (pid == 0) return 0;
    if (g_xrayPid != 0 && pid == g_xrayPid) return 1;
    for (int i = 0; i < 2; i++) {
        if (g_extraXrayPid[i] != 0 && pid == g_extraXrayPid[i]) return 1;
    }
    return 0;
}

/* Track our own DNS allocations so freeaddrinfo/FreeAddrInfoW/FreeAddrInfoExW never mis-free system nodes. */
typedef struct DnsTrackNode {
    void *ptr;
    struct DnsTrackNode *next;
} DnsTrackNode;

static CRITICAL_SECTION g_dnsLock;
static DnsTrackNode    *g_dnsTracked = NULL;

/* Original function pointers */
typedef BOOL  (WINAPI *PFN_CreateProcessW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef BOOL  (WINAPI *PFN_CreateProcessA)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
typedef BOOL  (WINAPI *PFN_CreateProcessAsUserW)(HANDLE, LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef ULONG (WINAPI *PFN_GetAdaptersAddresses)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
typedef ULONG (WINAPI *PFN_GetAdaptersInfo)(PIP_ADAPTER_INFO, PULONG);
typedef DWORD (WINAPI *PFN_GetIpAddrTable)(PMIB_IPADDRTABLE, PULONG, BOOL);
typedef DWORD (WINAPI *PFN_GetIpForwardTable)(PMIB_IPFORWARDTABLE, PULONG, BOOL);
typedef DWORD (WINAPI *PFN_GetIpForwardTable2)(ADDRESS_FAMILY, PMIB_IPFORWARD_TABLE2 *);
typedef DWORD (WINAPI *PFN_GetExtendedTcpTable)(PVOID, PDWORD, BOOL, ULONG, TCP_TABLE_CLASS, ULONG);
typedef DWORD (WINAPI *PFN_GetExtendedUdpTable)(PVOID, PDWORD, BOOL, ULONG, UDP_TABLE_CLASS, ULONG);

typedef int  (WSAAPI *PFN_connect)(SOCKET, const struct sockaddr *, int);
typedef int  (WSAAPI *PFN_WSAConnect)(SOCKET, const struct sockaddr *, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
typedef int  (WSAAPI *PFN_sendto)(SOCKET, const char *, int, int, const struct sockaddr *, int);
typedef int  (WSAAPI *PFN_WSASendTo)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const struct sockaddr *, int, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int  (WSAAPI *PFN_WSAIoctl)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef INT  (WSAAPI *PFN_getaddrinfo)(PCSTR, PCSTR, const ADDRINFOA *, PADDRINFOA *);
typedef INT  (WSAAPI *PFN_GetAddrInfoW)(PCWSTR, PCWSTR, const ADDRINFOW *, PADDRINFOW *);
typedef VOID (WSAAPI *PFN_freeaddrinfo)(PADDRINFOA);
typedef VOID (WINAPI *PFN_FreeAddrInfoW)(PADDRINFOW);
typedef INT  (WSAAPI *PFN_GetAddrInfoExW)(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW *, PADDRINFOEXW *, PTIMEVAL, LPOVERLAPPED, LPLOOKUPSERVICE_COMPLETION_ROUTINE, LPHANDLE);
typedef VOID (WSAAPI *PFN_FreeAddrInfoExW)(PADDRINFOEXW);

static PFN_CreateProcessW       orig_CreateProcessW       = NULL;
static PFN_CreateProcessA       orig_CreateProcessA       = NULL;
static PFN_CreateProcessAsUserW orig_CreateProcessAsUserW = NULL;
static PFN_GetAdaptersAddresses orig_GetAdaptersAddresses = NULL;
static PFN_GetAdaptersInfo      orig_GetAdaptersInfo      = NULL;
static PFN_GetIpAddrTable       orig_GetIpAddrTable       = NULL;
static PFN_GetIpForwardTable    orig_GetIpForwardTable    = NULL;
static PFN_GetIpForwardTable2   orig_GetIpForwardTable2   = NULL;
static PFN_GetExtendedTcpTable  orig_GetExtendedTcpTable  = NULL;
static PFN_GetExtendedUdpTable  orig_GetExtendedUdpTable  = NULL;

static PFN_connect         orig_connect         = NULL;
static PFN_WSAConnect      orig_WSAConnect      = NULL;
static PFN_sendto          orig_sendto          = NULL;
static PFN_WSASendTo       orig_WSASendTo       = NULL;
static PFN_WSAIoctl        orig_WSAIoctl        = NULL;
static LPFN_CONNECTEX      orig_ConnectEx       = NULL;
static LPFN_WSASENDMSG     orig_WSASendMsg      = NULL;
static PFN_getaddrinfo     orig_getaddrinfo     = NULL;
static PFN_GetAddrInfoW    orig_GetAddrInfoW    = NULL;
static PFN_freeaddrinfo    orig_freeaddrinfo    = NULL;
static PFN_FreeAddrInfoW   orig_FreeAddrInfoW   = NULL;
static PFN_GetAddrInfoExW  orig_GetAddrInfoExW  = NULL;
static PFN_FreeAddrInfoExW orig_FreeAddrInfoExW = NULL;

static uint32_t parse_ipv4_net(const char *s) {
    unsigned int a, b, c, d;
    if (!s || sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
    if (a > 255 || b > 255 || c > 255 || d > 255) return 0;
    return (uint32_t)(a | (b << 8) | (c << 16) | (d << 24));
}

static uint32_t get_hidden_v4_net(void) {
    if (!g_hasHideIP) return 0;
    return g_hideMask ^ g_hideKey;
}

static int is_loopback_v4(uint32_t ipNet) {
    return (ipNet & 0xFFu) == 127u;
}

static const SncLiveConfig *open_shm_view(LPCWSTR baseName, HANDLE *outMap) {
    WCHAR full[128];
    static const LPCWSTR prefixes[2] = { L"Global\\", L"Local\\" };
    for (int i = 0; i < 2; i++) {
        _snwprintf(full, 128, L"%s%s", prefixes[i], baseName);
        full[127] = 0;
        HANDLE hMap = OpenFileMappingW(FILE_MAP_READ, FALSE, full);
        if (hMap) {
            const SncLiveConfig *view = (const SncLiveConfig *)MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, sizeof(SncLiveConfig));
            if (view && view->magic == SNC_SHM_MAGIC && view->version == SNC_SHM_VERSION) {
                *outMap = hMap;
                return view;
            }
            if (view) UnmapViewOfFile(view);
            CloseHandle(hMap);
        }
    }
    *outMap = NULL;
    return NULL;
}

/* Ancestor PID lookup fallback so sandboxed/env-stripped child processes still inherit watcher Pool mode. */
typedef struct {
    DWORD UniqueProcessId;
    DWORD Reserved2;
    PVOID Reserved3[4];
} snc_dummy_pad;

typedef struct _SNC_PBI {
    ULONG_PTR Reserved1;
    PVOID     PebBaseAddress;
    ULONG_PTR Reserved2[2];
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} SNC_PBI;

typedef LONG (NTAPI *PFN_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static DWORD get_parent_pid(DWORD pid) {
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (!hNt) return 0;
    PFN_NtQueryInformationProcess pNtQ = (PFN_NtQueryInformationProcess)(void *)GetProcAddress(hNt, "NtQueryInformationProcess");
    if (!pNtQ) return 0;

    HANDLE hProc = (pid == g_selfPid)
        ? GetCurrentProcess()
        : OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return 0;

    SNC_PBI pbi;
    memset(&pbi, 0, sizeof(pbi));
    ULONG retLen = 0;
    LONG st = pNtQ(hProc, 0 /* ProcessBasicInformation */, &pbi, sizeof(pbi), &retLen);
    if (pid != g_selfPid) CloseHandle(hProc);
    if (st != 0) return 0;
    return (DWORD)pbi.InheritedFromUniqueProcessId;
}

static void apply_shm_record(const SncLiveConfig *cfg) {
    if (!cfg) return;
    if (cfg->mode == MODE_POOL1 || cfg->mode == MODE_POOL2) g_mode = (int)cfg->mode;
    if (cfg->tunIpNet != 0) g_tunIP = cfg->tunIpNet;
    if (cfg->tunIfIndex != 0) g_tunIfIndex = cfg->tunIfIndex;
    if (cfg->xrayPid != 0) g_xrayPid = cfg->xrayPid;
    if (g_mode == MODE_POOL1 && cfg->extraTunIp1 >= 1 && cfg->extraTunIp1 <= 4) {
        g_poolSlot = (int)(cfg->extraTunIp1 - 1);
    } else if (g_mode != MODE_POOL1) {
        g_poolSlot = -1;
    }
    if (g_mode == MODE_POOL2) {
        for (int i = 0; i < 3; i++) g_extraTunIf[i] = cfg->extraTunIf[i];
        for (int i = 0; i < 2; i++) g_extraXrayPid[i] = cfg->extraXrayPid[i];
        g_extraTunIp1 = cfg->extraTunIp1;
        if (cfg->physIfIndex != 0) g_physIfIndex = cfg->physIfIndex;
        if (cfg->hasHideIp) {
            g_hideKey = cfg->hideKey;
            g_hideMask = cfg->hideMask;
            g_hasHideIP = 1;
        }
    }
}

static void close_live_view_locked(void) {
    if (g_liveView) {
        UnmapViewOfFile(g_liveView);
        g_liveView = NULL;
    }
    if (g_liveMap) {
        CloseHandle(g_liveMap);
        g_liveMap = NULL;
    }
    g_lastGen = 0;
}

static void reset_pool_runtime_locked(void) {
    g_tunIP = 0;
    g_tunIfIndex = 0;
    g_physIfIndex = 0;
    g_xrayPid = 0;
    g_hideKey = 0;
    g_hideMask = 0;
    g_hasHideIP = 0;
    g_extraTunIp1 = 0;
    memset(g_extraTunIf, 0, sizeof(g_extraTunIf));
    memset(g_extraXrayPid, 0, sizeof(g_extraXrayPid));
}

static int poll_pid_config_locked(void) {
    DWORD probePid = g_selfPid;
    for (int depth = 0; depth < 5 && probePid != 0; depth++) {
        WCHAR nameBuf[64];
        _snwprintf(nameBuf, 64, L"SNC_PidCfg_%lu", (unsigned long)probePid);
        nameBuf[63] = 0;
        HANDLE hPidMap = NULL;
        const SncLiveConfig *pidView = open_shm_view(nameBuf, &hPidMap);
        if (pidView) {
            int newMode = (pidView->mode == MODE_POOL1 || pidView->mode == MODE_POOL2) ? (int)pidView->mode : MODE_NONE;
            int newSlot = (newMode == MODE_POOL1 && pidView->extraTunIp1 >= 1 && pidView->extraTunIp1 <= 4)
                ? (int)(pidView->extraTunIp1 - 1)
                : -1;
            if (newMode != g_mode || newSlot != g_poolSlot) {
                close_live_view_locked();
                reset_pool_runtime_locked();
            }
            if (newMode == MODE_NONE) {
                g_mode = MODE_NONE;
                g_poolSlot = -1;
            } else {
                apply_shm_record(pidView);
            }
            UnmapViewOfFile(pidView);
            CloseHandle(hPidMap);
            return 1;
        }
        probePid = get_parent_pid(probePid);
    }
    if (!g_envPinned) {
        close_live_view_locked();
        reset_pool_runtime_locked();
        g_mode = MODE_NONE;
        g_poolSlot = -1;
    }
    return 0;
}

static void refresh_live_state(void) {
    EnterCriticalSection(&g_cfgLock);

    int tombstoned = (g_liveView && (g_liveView->magic != SNC_SHM_MAGIC || g_liveView->version != SNC_SHM_VERSION));
    if (tombstoned) {
        close_live_view_locked();
        if (!g_envPinned) {
            g_lastPidPollMs = GetTickCount64();
            poll_pid_config_locked();
        }
    } else if (!g_envPinned) {
        ULONGLONG now = GetTickCount64();
        if (g_lastPidPollMs == 0 || (now - g_lastPidPollMs) >= 1500) {
            g_lastPidPollMs = now;
            poll_pid_config_locked();
        }
    }

    if (g_mode == MODE_NONE) {
        LeaveCriticalSection(&g_cfgLock);
        return;
    }

    if (!g_liveView) {
        if (g_mode == MODE_POOL1 && g_poolSlot >= 0 && g_poolSlot < 4) {
            WCHAR slotName[64];
            _snwprintf(slotName, 64, L"SNC_PoolState_%d", g_poolSlot);
            slotName[63] = 0;
            g_liveView = open_shm_view(slotName, &g_liveMap);
        }
        if (!g_liveView && !(g_mode == MODE_POOL1 && g_poolSlot > 0)) {
            g_liveView = open_shm_view(L"SNC_LiveState_v1", &g_liveMap);
        }
    }
    if (!g_liveView) {
        LeaveCriticalSection(&g_cfgLock);
        return;
    }
    if (g_liveView->magic != SNC_SHM_MAGIC || g_liveView->version != SNC_SHM_VERSION) {
        close_live_view_locked();
        if (!g_envPinned) {
            g_lastPidPollMs = GetTickCount64();
            poll_pid_config_locked();
        }
        LeaveCriticalSection(&g_cfgLock);
        return;
    }

    uint32_t gen = g_liveView->generation;
    if (gen == 0 || gen == g_lastGen) {
        LeaveCriticalSection(&g_cfgLock);
        return;
    }

    if (g_liveView->tunIpNet != 0) g_tunIP = g_liveView->tunIpNet;
    if (g_liveView->tunIfIndex != 0) g_tunIfIndex = g_liveView->tunIfIndex;
    if (g_liveView->xrayPid != 0) g_xrayPid = g_liveView->xrayPid;
    if (g_mode == MODE_POOL2) {
        for (int i = 0; i < 3; i++) g_extraTunIf[i] = g_liveView->extraTunIf[i];
        for (int i = 0; i < 2; i++) g_extraXrayPid[i] = g_liveView->extraXrayPid[i];
        g_extraTunIp1 = g_liveView->extraTunIp1;
        if (g_liveView->physIfIndex != 0) g_physIfIndex = g_liveView->physIfIndex;
        if (g_liveView->hasHideIp) {
            g_hideKey = g_liveView->hideKey;
            g_hideMask = g_liveView->hideMask;
            g_hasHideIP = 1;
        }
    }
    g_lastGen = gen;
    LeaveCriticalSection(&g_cfgLock);
}

static void track_dns_ptr(void *p) {
    if (!p) return;
    DnsTrackNode *n = (DnsTrackNode *)HeapAlloc(GetProcessHeap(), 0, sizeof(DnsTrackNode));
    if (!n) return;
    n->ptr = p;
    EnterCriticalSection(&g_dnsLock);
    n->next = g_dnsTracked;
    g_dnsTracked = n;
    LeaveCriticalSection(&g_dnsLock);
}

static int untrack_dns_ptr(void *p) {
    int found = 0;
    if (!p) return 0;
    EnterCriticalSection(&g_dnsLock);
    DnsTrackNode **cur = &g_dnsTracked;
    while (*cur) {
        if ((*cur)->ptr == p) {
            DnsTrackNode *victim = *cur;
            *cur = victim->next;
            HeapFree(GetProcessHeap(), 0, victim);
            found = 1;
            break;
        }
        cur = &((*cur)->next);
    }
    LeaveCriticalSection(&g_dnsLock);
    return found;
}

/* Pin an outbound IPv4 socket strictly onto pool TUN (MODE_POOL1) or physical uplink (MODE_POOL2 in system-wide mode). */
static int enforce_pool1_socket(SOCKET s, const struct sockaddr *target) {
    refresh_live_state();
    if (!target) return 0;

    if (g_mode == MODE_POOL2) {
        if (target->sa_family == AF_INET6) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)target;
            static const uint8_t v4mapPrefix[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
            const uint8_t *b = (const uint8_t *)&sin6->sin6_addr;
            if (memcmp(b, v4mapPrefix, 12) == 0) {
                uint32_t mappedNet = 0;
                memcpy(&mappedNet, b + 12, 4);
                if (mappedNet == 0) return 0;
                if (is_loopback_v4(mappedNet)) {
                    uint16_t dstPort = ntohs(sin6->sin6_port);
                    if (dstPort >= 10811 && dstPort <= 10814) {
                        WSASetLastError(WSAECONNREFUSED);
                        return SOCKET_ERROR;
                    }
                    return 0;
                }
                if (g_physIfIndex != 0) {
                    DWORD ifNet = htonl(g_physIfIndex);
                    setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, (const char *)&ifNet, sizeof(ifNet));
                }
                return 0;
            }
            /* Allow IPv6 loopback (::1), unspecified (::), and link-local (fe80::/10); fail fast on global IPv6 so dual-stack apps immediately fall back to IPv4. */
            int isZero = 1;
            for (int i = 0; i < 16; i++) {
                if (b[i] != 0) { isZero = 0; break; }
            }
            int isLoopback6 = 1;
            for (int i = 0; i < 15; i++) {
                if (b[i] != 0) { isLoopback6 = 0; break; }
            }
            if (b[15] != 1) isLoopback6 = 0;
            int isLinkLocal6 = (b[0] == 0xfe && (b[1] & 0xc0) == 0x80);
            if (!isZero && !isLoopback6 && !isLinkLocal6) {
                WSASetLastError(WSAENETUNREACH);
                return SOCKET_ERROR;
            }
            return 0;
        }
        if (target->sa_family != AF_INET) return 0;
        const struct sockaddr_in *sin = (const struct sockaddr_in *)target;
        uint32_t dstNet = sin->sin_addr.s_addr;
        if (dstNet == 0) return 0;
        if (is_loopback_v4(dstNet)) {
            uint16_t dstPort = ntohs(sin->sin_port);
            /* Block probing of SNC internal cross-pool SOCKS5 relays (10811..10814) from DIRECT apps. */
            if (dstPort >= 10811 && dstPort <= 10814) {
                WSASetLastError(WSAECONNREFUSED);
                return SOCKET_ERROR;
            }
            return 0;
        }
        if (g_physIfIndex != 0) {
            DWORD ifNet = htonl(g_physIfIndex);
            setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, (const char *)&ifNet, sizeof(ifNet));
        }
        return 0;
    }

    if (g_mode != MODE_POOL1) return 0;

    if (target->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)target;
        static const uint8_t lo6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        static const uint8_t v4mapPrefix[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        const uint8_t *b = (const uint8_t *)&sin6->sin6_addr;
        if (memcmp(b, v4mapPrefix, 12) == 0) {
            uint32_t mappedNet = 0;
            memcpy(&mappedNet, b + 12, 4);
            if (mappedNet == 0 || is_loopback_v4(mappedNet)) return 0;
            if (g_tunIfIndex != 0) {
                DWORD ifNet = htonl(g_tunIfIndex);
                setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, (const char *)&ifNet, sizeof(ifNet));
            }
            return 0;
        }
        if (memcmp(b, lo6, 16) != 0) {
            WSASetLastError(WSAENETUNREACH);
            return SOCKET_ERROR;
        }
        return 0;
    }

    if (target->sa_family != AF_INET) return 0;
    const struct sockaddr_in *sin = (const struct sockaddr_in *)target;
    uint32_t dstNet = sin->sin_addr.s_addr;
    if (dstNet == 0 || is_loopback_v4(dstNet)) return 0;

    if (g_tunIfIndex != 0) {
        DWORD ifNet = htonl(g_tunIfIndex);
        setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, (const char *)&ifNet, sizeof(ifNet));
    }

    struct sockaddr_in localSa;
    int localLen = (int)sizeof(localSa);
    int bound = (getsockname(s, (struct sockaddr *)&localSa, &localLen) == 0);
    if (!bound && g_tunIP != 0) {
        struct sockaddr_in bindSa;
        memset(&bindSa, 0, sizeof(bindSa));
        bindSa.sin_family = AF_INET;
        bindSa.sin_addr.s_addr = g_tunIP;
        bindSa.sin_port = 0;
        bind(s, (const struct sockaddr *)&bindSa, sizeof(bindSa));
    }
    return 0;
}

/* Minimal RFC-1035 DNS A query over UDP pinned strictly to an explicit interface (TUN or physical NIC). */
static int query_single_dns_on_iface(const uint8_t *pkt, int pos, uint16_t txid, uint32_t dnsServerHostOrder, DWORD bindIfIndex, uint32_t bindLocalIpNet, uint32_t *outIPs, int maxIPs) {
    if (g_shuttingDown) return 0;

    /* WSA_FLAG_OVERLAPPED is mandatory on Windows so SO_RCVTIMEO/SO_SNDTIMEO are honored; we also use non-blocking select() below. */
    SOCKET s = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) {
        s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    }
    if (s == INVALID_SOCKET) return 0;

    DWORD timeoutMs = 750;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeoutMs, sizeof(timeoutMs));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeoutMs, sizeof(timeoutMs));
    if (bindIfIndex != 0) {
        DWORD ifNet = htonl(bindIfIndex);
        setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, (const char *)&ifNet, sizeof(ifNet));
    }
    if (bindLocalIpNet != 0) {
        struct sockaddr_in bsa;
        memset(&bsa, 0, sizeof(bsa));
        bsa.sin_family = AF_INET;
        bsa.sin_addr.s_addr = bindLocalIpNet;
        bind(s, (const struct sockaddr *)&bsa, sizeof(bsa));
    }

    struct sockaddr_in dnsAddr;
    memset(&dnsAddr, 0, sizeof(dnsAddr));
    dnsAddr.sin_family = AF_INET;
    dnsAddr.sin_port = htons(53);
    dnsAddr.sin_addr.s_addr = htonl(dnsServerHostOrder);

    int sent = orig_sendto
        ? orig_sendto(s, (const char *)pkt, pos, 0, (const struct sockaddr *)&dnsAddr, sizeof(dnsAddr))
        : sendto(s, (const char *)pkt, pos, 0, (const struct sockaddr *)&dnsAddr, sizeof(dnsAddr));
    if (sent != pos) {
        closesocket(s);
        return 0;
    }

    u_long nonBlocking = 1;
    ioctlsocket(s, FIONBIO, &nonBlocking);

    uint8_t resp[1024];
    int rlen = -1;
    int gotMatch = 0;
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)timeoutMs;
    while (!g_shuttingDown) {
        ULONGLONG now = GetTickCount64();
        if (now >= deadline) break;
        ULONGLONG remMs = deadline - now;

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        struct timeval tv;
        tv.tv_sec = (long)(remMs / 1000);
        tv.tv_usec = (long)((remMs % 1000) * 1000);

        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (sel <= 0) break;

        int nread = recv(s, (char *)resp, sizeof(resp), 0);
        if (nread < 0) {
            if (WSAGetLastError() == WSAEWOULDBLOCK) continue;
            break;
        }
        if (nread >= 12 && (((uint16_t)resp[0] << 8) | resp[1]) == txid) {
            rlen = nread;
            gotMatch = 1;
            break;
        }
    }
    closesocket(s);
    if (!gotMatch || rlen < 12) return 0;
    uint16_t qd = ((uint16_t)resp[4] << 8) | resp[5];
    uint16_t an = ((uint16_t)resp[6] << 8) | resp[7];

    int off = 12;
    for (uint16_t i = 0; i < qd; i++) {
        while (off < rlen) {
            uint8_t l = resp[off];
            if (l == 0) { off++; break; }
            if ((l & 0xC0) == 0xC0) { off += 2; break; }
            off += 1 + l;
        }
        off += 4;
        if (off > rlen) return 0;
    }

    int count = 0;
    for (uint16_t i = 0; i < an && count < maxIPs; i++) {
        if (off >= rlen) break;
        if ((resp[off] & 0xC0) == 0xC0) {
            off += 2;
        } else {
            while (off < rlen) {
                uint8_t l = resp[off];
                if (l == 0) { off++; break; }
                if ((l & 0xC0) == 0xC0) { off += 2; break; }
                off += 1 + l;
            }
        }
        if (off + 10 > rlen) break;
        uint16_t rtype  = ((uint16_t)resp[off] << 8) | resp[off + 1];
        uint16_t rclass = ((uint16_t)resp[off + 2] << 8) | resp[off + 3];
        uint16_t rdlen  = ((uint16_t)resp[off + 8] << 8) | resp[off + 9];
        off += 10;
        if (off + rdlen > rlen) break;
        if (rtype == 1 && rclass == 1 && rdlen == 4) {
            uint32_t ipNet;
            memcpy(&ipNet, resp + off, 4);
            outIPs[count++] = ipNet;
        }
        off += rdlen;
    }
    return count;
}

static int resolve_dns_with_servers(const char *host, const uint32_t *dnsServers, int serverCount, DWORD bindIfIndex, uint32_t bindLocalIpNet, uint32_t *outIPs, int maxIPs) {
    if (!host || !outIPs || maxIPs <= 0 || !dnsServers || serverCount <= 0) return 0;

    uint8_t pkt[512];
    memset(pkt, 0, sizeof(pkt));
    uint16_t txid = (uint16_t)InterlockedIncrement(&g_dnsSeq);
    pkt[0] = (uint8_t)(txid >> 8);
    pkt[1] = (uint8_t)(txid & 0xFF);
    pkt[2] = 0x01; /* RD = 1 */
    pkt[5] = 0x01; /* QDCOUNT = 1 */

    int pos = 12;
    const char *p = host;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t labelLen = dot ? (size_t)(dot - p) : strlen(p);
        if (labelLen == 0) {
            if (dot) { p = dot + 1; continue; }
            break;
        }
        if (labelLen > 63 || pos + 1 + (int)labelLen + 6 >= (int)sizeof(pkt)) return 0;
        pkt[pos++] = (uint8_t)labelLen;
        memcpy(pkt + pos, p, labelLen);
        pos += (int)labelLen;
        p = dot ? (dot + 1) : (p + labelLen);
    }
    pkt[pos++] = 0x00; /* root */
    pkt[pos++] = 0x00; pkt[pos++] = 0x01; /* QTYPE = A */
    pkt[pos++] = 0x00; pkt[pos++] = 0x01; /* QCLASS = IN */

    for (int i = 0; i < serverCount; i++) {
        if (g_shuttingDown) return 0;
        int count = query_single_dns_on_iface(pkt, pos, txid, dnsServers[i], bindIfIndex, bindLocalIpNet, outIPs, maxIPs);
        if (count > 0) return count;
    }
    return 0;
}

static int resolve_dns_over_tun(const char *host, uint32_t *outIPs, int maxIPs) {
    refresh_live_state();
    static const uint32_t dnsServers[2] = { 0x01010101u, 0x08080808u }; /* 1.1.1.1, 8.8.8.8 */
    return resolve_dns_with_servers(host, dnsServers, 2, g_tunIfIndex, g_tunIP, outIPs, maxIPs);
}

static int resolve_dns_over_phys(const char *host, uint32_t *outIPs, int maxIPs) {
    refresh_live_state();
    static const uint32_t dnsServers[4] = { 0x4D580808u, 0x4D580801u, 0x08080808u, 0x01010101u }; /* 77.88.8.8, 77.88.8.1, 8.8.8.8, 1.1.1.1 */
    return resolve_dns_with_servers(host, dnsServers, 4, g_physIfIndex, 0, outIPs, maxIPs);
}

static int is_literal_or_localhost(const char *name) {
    if (!name || !name[0]) return 1;
    if (_stricmp(name, "localhost") == 0) return 1;
    if (parse_ipv4_net(name) != 0) return 1;
    if (strchr(name, ':') != NULL) return 1;
    return 0;
}

static uint16_t parse_port_str(const char *svc) {
    if (!svc || !svc[0]) return 0;
    int v = atoi(svc);
    if (v > 0 && v <= 65535) return (uint16_t)v;
    if (_stricmp(svc, "http") == 0) return 80;
    if (_stricmp(svc, "https") == 0) return 443;
    return 0;
}

static INT WSAAPI Hook_getaddrinfo(PCSTR pNodeName, PCSTR pServiceName, const ADDRINFOA *pHints, PADDRINFOA *ppResult) {
    refresh_live_state();
    int isMode1 = (g_mode == MODE_POOL1 && g_tunIfIndex != 0 && g_tunIP != 0);
    int isMode2 = (g_mode == MODE_POOL2 && g_physIfIndex != 0);
    if ((!isMode1 && !isMode2) || is_literal_or_localhost(pNodeName)) {
        return orig_getaddrinfo(pNodeName, pServiceName, pHints, ppResult);
    }
    if (pHints && pHints->ai_family == AF_INET6) {
        if (ppResult) *ppResult = NULL;
        return WSAHOST_NOT_FOUND;
    }
    if (!ppResult) return WSAEINVAL;

    uint32_t ips[8];
    int n = isMode1 ? resolve_dns_over_tun(pNodeName, ips, 8) : resolve_dns_over_phys(pNodeName, ips, 8);
    if (n <= 0) {
        if (isMode2) {
            return orig_getaddrinfo(pNodeName, pServiceName, pHints, ppResult);
        }
        *ppResult = NULL;
        return WSAHOST_NOT_FOUND;
    }
    *ppResult = NULL;

    uint16_t port = parse_port_str(pServiceName);
    int socktype = pHints ? pHints->ai_socktype : SOCK_STREAM;
    int proto    = pHints ? pHints->ai_protocol : IPPROTO_TCP;

    PADDRINFOA head = NULL, tail = NULL;
    for (int i = 0; i < n; i++) {
        PADDRINFOA ai = (PADDRINFOA)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ADDRINFOA) + sizeof(struct sockaddr_in));
        if (!ai) break;
        struct sockaddr_in *sa = (struct sockaddr_in *)(ai + 1);
        sa->sin_family = AF_INET;
        sa->sin_port = htons(port);
        sa->sin_addr.s_addr = ips[i];
        ai->ai_family = AF_INET;
        ai->ai_socktype = socktype;
        ai->ai_protocol = proto;
        ai->ai_addrlen = sizeof(struct sockaddr_in);
        ai->ai_addr = (struct sockaddr *)sa;
        if (!head) head = ai; else tail->ai_next = ai;
        tail = ai;
    }
    if (!head) return WSA_NOT_ENOUGH_MEMORY;
    track_dns_ptr(head);
    *ppResult = head;
    return 0;
}

static INT WSAAPI Hook_GetAddrInfoW(PCWSTR pNodeName, PCWSTR pServiceName, const ADDRINFOW *pHints, PADDRINFOW *ppResult) {
    refresh_live_state();
    int isMode1 = (g_mode == MODE_POOL1 && g_tunIfIndex != 0 && g_tunIP != 0);
    int isMode2 = (g_mode == MODE_POOL2 && g_physIfIndex != 0);
    if ((!isMode1 && !isMode2) || !pNodeName) {
        return orig_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    }
    char hostUtf8[256];
    char svcUtf8[64];
    hostUtf8[0] = 0;
    svcUtf8[0] = 0;
    WideCharToMultiByte(CP_UTF8, 0, pNodeName, -1, hostUtf8, sizeof(hostUtf8), NULL, NULL);
    if (pServiceName) {
        WideCharToMultiByte(CP_UTF8, 0, pServiceName, -1, svcUtf8, sizeof(svcUtf8), NULL, NULL);
    }
    if (is_literal_or_localhost(hostUtf8)) {
        return orig_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    }
    if (pHints && pHints->ai_family == AF_INET6) {
        if (ppResult) *ppResult = NULL;
        return WSAHOST_NOT_FOUND;
    }
    if (!ppResult) return WSAEINVAL;

    uint32_t ips[8];
    int n = isMode1 ? resolve_dns_over_tun(hostUtf8, ips, 8) : resolve_dns_over_phys(hostUtf8, ips, 8);
    if (n <= 0) {
        if (isMode2) {
            return orig_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
        }
        *ppResult = NULL;
        return WSAHOST_NOT_FOUND;
    }
    *ppResult = NULL;

    uint16_t port = parse_port_str(svcUtf8);
    int socktype = pHints ? pHints->ai_socktype : SOCK_STREAM;
    int proto    = pHints ? pHints->ai_protocol : IPPROTO_TCP;

    PADDRINFOW head = NULL, tail = NULL;
    for (int i = 0; i < n; i++) {
        PADDRINFOW ai = (PADDRINFOW)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ADDRINFOW) + sizeof(struct sockaddr_in));
        if (!ai) break;
        struct sockaddr_in *sa = (struct sockaddr_in *)(ai + 1);
        sa->sin_family = AF_INET;
        sa->sin_port = htons(port);
        sa->sin_addr.s_addr = ips[i];
        ai->ai_family = AF_INET;
        ai->ai_socktype = socktype;
        ai->ai_protocol = proto;
        ai->ai_addrlen = sizeof(struct sockaddr_in);
        ai->ai_addr = (struct sockaddr *)sa;
        if (!head) head = ai; else tail->ai_next = ai;
        tail = ai;
    }
    if (!head) return WSA_NOT_ENOUGH_MEMORY;
    track_dns_ptr(head);
    *ppResult = head;
    return 0;
}

static INT WSAAPI Hook_GetAddrInfoExW(
    PCWSTR pName, PCWSTR pServiceName, DWORD dwNameSpace, LPGUID lpNspId,
    const ADDRINFOEXW *pHints, PADDRINFOEXW *ppResult,
    PTIMEVAL timeout, LPOVERLAPPED lpOverlapped,
    LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine, LPHANDLE lpNameHandle
) {
    refresh_live_state();
    int isMode1 = (g_mode == MODE_POOL1 && g_tunIfIndex != 0 && g_tunIP != 0);
    int isMode2 = (g_mode == MODE_POOL2 && g_physIfIndex != 0);
    if ((!isMode1 && !isMode2) || !pName) {
        return orig_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, pHints, ppResult, timeout, lpOverlapped, lpCompletionRoutine, lpNameHandle);
    }
    char hostUtf8[256];
    char svcUtf8[64];
    hostUtf8[0] = 0;
    svcUtf8[0] = 0;
    WideCharToMultiByte(CP_UTF8, 0, pName, -1, hostUtf8, sizeof(hostUtf8), NULL, NULL);
    if (pServiceName) {
        WideCharToMultiByte(CP_UTF8, 0, pServiceName, -1, svcUtf8, sizeof(svcUtf8), NULL, NULL);
    }
    if (is_literal_or_localhost(hostUtf8)) {
        return orig_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, pHints, ppResult, timeout, lpOverlapped, lpCompletionRoutine, lpNameHandle);
    }
    if (pHints && pHints->ai_family == AF_INET6) {
        if (ppResult) *ppResult = NULL;
        if (lpNameHandle) *lpNameHandle = NULL;
        return WSAHOST_NOT_FOUND;
    }
    if (lpOverlapped != NULL || lpCompletionRoutine != NULL) {
        if (!pHints || pHints->ai_family == AF_UNSPEC) {
            ADDRINFOEXW localHints;
            if (pHints) {
                memcpy(&localHints, pHints, sizeof(localHints));
            } else {
                memset(&localHints, 0, sizeof(localHints));
            }
            localHints.ai_family = AF_INET;
            return orig_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, &localHints, ppResult, timeout, lpOverlapped, lpCompletionRoutine, lpNameHandle);
        }
        return orig_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, pHints, ppResult, timeout, lpOverlapped, lpCompletionRoutine, lpNameHandle);
    }
    if (!ppResult) return WSAEINVAL;

    uint32_t ips[8];
    int n = isMode1 ? resolve_dns_over_tun(hostUtf8, ips, 8) : resolve_dns_over_phys(hostUtf8, ips, 8);
    if (n <= 0) {
        if (isMode2) {
            return orig_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, pHints, ppResult, timeout, lpOverlapped, lpCompletionRoutine, lpNameHandle);
        }
        *ppResult = NULL;
        if (lpNameHandle) *lpNameHandle = NULL;
        return WSAHOST_NOT_FOUND;
    }
    *ppResult = NULL;
    if (lpNameHandle) *lpNameHandle = NULL;

    uint16_t port = parse_port_str(svcUtf8);
    int socktype = pHints ? pHints->ai_socktype : SOCK_STREAM;
    int proto    = pHints ? pHints->ai_protocol : IPPROTO_TCP;

    PADDRINFOEXW head = NULL, tail = NULL;
    for (int i = 0; i < n; i++) {
        PADDRINFOEXW ai = (PADDRINFOEXW)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ADDRINFOEXW) + sizeof(struct sockaddr_in));
        if (!ai) break;
        struct sockaddr_in *sa = (struct sockaddr_in *)(ai + 1);
        sa->sin_family = AF_INET;
        sa->sin_port = htons(port);
        sa->sin_addr.s_addr = ips[i];
        ai->ai_family = AF_INET;
        ai->ai_socktype = socktype;
        ai->ai_protocol = proto;
        ai->ai_addrlen = sizeof(struct sockaddr_in);
        ai->ai_addr = (struct sockaddr *)sa;
        if (!head) {
            head = ai;
        } else {
            *(PADDRINFOEXW *)&tail->ai_next = ai;
        }
        tail = ai;
    }
    if (!head) return WSA_NOT_ENOUGH_MEMORY;
    track_dns_ptr(head);
    *ppResult = head;
    return NO_ERROR;
}

static VOID WSAAPI Hook_freeaddrinfo(PADDRINFOA pAddrInfo) {
    if (untrack_dns_ptr(pAddrInfo)) {
        while (pAddrInfo) {
            PADDRINFOA next = pAddrInfo->ai_next;
            HeapFree(GetProcessHeap(), 0, pAddrInfo);
            pAddrInfo = next;
        }
        return;
    }
    orig_freeaddrinfo(pAddrInfo);
}

static VOID WINAPI Hook_FreeAddrInfoW(PADDRINFOW pAddrInfo) {
    if (untrack_dns_ptr(pAddrInfo)) {
        while (pAddrInfo) {
            PADDRINFOW next = pAddrInfo->ai_next;
            HeapFree(GetProcessHeap(), 0, pAddrInfo);
            pAddrInfo = next;
        }
        return;
    }
    orig_FreeAddrInfoW(pAddrInfo);
}

static VOID WSAAPI Hook_FreeAddrInfoExW(PADDRINFOEXW pAddrInfo) {
    if (untrack_dns_ptr(pAddrInfo)) {
        while (pAddrInfo) {
            PADDRINFOEXW next = *(PADDRINFOEXW *)&pAddrInfo->ai_next;
            HeapFree(GetProcessHeap(), 0, pAddrInfo);
            pAddrInfo = next;
        }
        return;
    }
    orig_FreeAddrInfoExW(pAddrInfo);
}

static int WSAAPI Hook_connect(SOCKET s, const struct sockaddr *name, int namelen) {
    if (enforce_pool1_socket(s, name) == SOCKET_ERROR) return SOCKET_ERROR;
    return orig_connect(s, name, namelen);
}

static int WSAAPI Hook_WSAConnect(SOCKET s, const struct sockaddr *name, int namelen, LPWSABUF lpCallerData, LPWSABUF lpCalleeData, LPQOS lpSQOS, LPQOS lpGQOS) {
    if (enforce_pool1_socket(s, name) == SOCKET_ERROR) return SOCKET_ERROR;
    return orig_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
}

static int WSAAPI Hook_sendto(SOCKET s, const char *buf, int len, int flags, const struct sockaddr *to, int tolen) {
    if (enforce_pool1_socket(s, to) == SOCKET_ERROR) return SOCKET_ERROR;
    return orig_sendto(s, buf, len, flags, to, tolen);
}

static int WSAAPI Hook_WSASendTo(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent, DWORD dwFlags, const struct sockaddr *lpTo, int iTolen, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (enforce_pool1_socket(s, lpTo) == SOCKET_ERROR) return SOCKET_ERROR;
    return orig_WSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpTo, iTolen, lpOverlapped, lpCompletionRoutine);
}

static BOOL PASCAL Hook_ConnectEx(SOCKET s, const struct sockaddr *name, int namelen, PVOID lpSendBuffer, DWORD dwSendDataLength, LPDWORD lpdwBytesSent, LPOVERLAPPED lpOverlapped) {
    if (enforce_pool1_socket(s, name) == SOCKET_ERROR) return FALSE;
    return orig_ConnectEx(s, name, namelen, lpSendBuffer, dwSendDataLength, lpdwBytesSent, lpOverlapped);
}

static INT WSAAPI Hook_WSASendMsg(
    SOCKET s, LPWSAMSG lpMsg, DWORD dwFlags,
    LPDWORD lpNumberOfBytesSent, LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
) {
    if (lpMsg && lpMsg->name && lpMsg->namelen > 0) {
        if (enforce_pool1_socket(s, lpMsg->name) == SOCKET_ERROR) return SOCKET_ERROR;
    }
    return orig_WSASendMsg(s, lpMsg, dwFlags, lpNumberOfBytesSent, lpOverlapped, lpCompletionRoutine);
}

static int WSAAPI Hook_WSAIoctl(
    SOCKET s, DWORD dwIoControlCode, LPVOID lpvInBuffer, DWORD cbInBuffer,
    LPVOID lpvOutBuffer, DWORD cbOutBuffer, LPDWORD lpcbBytesReturned,
    LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
) {
    int rc = orig_WSAIoctl(s, dwIoControlCode, lpvInBuffer, cbInBuffer, lpvOutBuffer, cbOutBuffer, lpcbBytesReturned, lpOverlapped, lpCompletionRoutine);
    refresh_live_state();
    if (rc == 0 && (g_mode == MODE_POOL1 || g_mode == MODE_POOL2) &&
        dwIoControlCode == SIO_GET_EXTENSION_FUNCTION_POINTER &&
        lpvInBuffer && cbInBuffer >= sizeof(GUID) && lpvOutBuffer) {
        if (cbOutBuffer >= sizeof(LPFN_CONNECTEX) && memcmp(lpvInBuffer, &SNC_WSAID_CONNECTEX, sizeof(GUID)) == 0) {
            EnterCriticalSection(&g_extHookLock);
            if (!g_directConnectExHooked) {
                LPFN_CONNECTEX *outFn = (LPFN_CONNECTEX *)lpvOutBuffer;
                if (*outFn && *outFn != Hook_ConnectEx) {
                    orig_ConnectEx = *outFn;
                    *outFn = Hook_ConnectEx;
                }
            }
            LeaveCriticalSection(&g_extHookLock);
        } else if (cbOutBuffer >= sizeof(LPFN_WSASENDMSG) && memcmp(lpvInBuffer, &SNC_WSAID_WSASENDMSG, sizeof(GUID)) == 0) {
            EnterCriticalSection(&g_extHookLock);
            if (!g_directWSASendMsgHooked) {
                LPFN_WSASENDMSG *outFn = (LPFN_WSASENDMSG *)lpvOutBuffer;
                if (*outFn && *outFn != Hook_WSASendMsg) {
                    orig_WSASendMsg = *outFn;
                    *outFn = Hook_WSASendMsg;
                }
            }
            LeaveCriticalSection(&g_extHookLock);
        }
    }
    return rc;
}

static int should_keep_adapter(DWORD ifIndex, DWORD ipv6IfIndex, DWORD ifType) {
    refresh_live_state();
    if (g_mode == MODE_POOL1) {
        int isOwnTun = (g_tunIfIndex != 0 && (ifIndex == g_tunIfIndex || ipv6IfIndex == g_tunIfIndex));
        return isOwnTun || (ifType == IF_TYPE_SOFTWARE_LOOPBACK);
    }
    if (g_mode == MODE_POOL2) {
        return !is_any_tun_if(ifIndex) && !is_any_tun_if(ipv6IfIndex);
    }
    return 1;
}

static ULONG WINAPI Hook_GetAdaptersAddresses(ULONG Family, ULONG Flags, PVOID Reserved, PIP_ADAPTER_ADDRESSES AdapterAddresses, PULONG SizePointer) {
    ULONG rc = orig_GetAdaptersAddresses(Family, Flags, Reserved, AdapterAddresses, SizePointer);
    refresh_live_state();
    if (rc != ERROR_SUCCESS || !AdapterAddresses || g_mode == MODE_NONE) return rc;

    PIP_ADAPTER_ADDRESSES kept[128];
    int count = 0;
    for (PIP_ADAPTER_ADDRESSES cur = AdapterAddresses; cur && count < 128; cur = cur->Next) {
        if (should_keep_adapter(cur->IfIndex, cur->Ipv6IfIndex, cur->IfType)) {
            kept[count++] = cur;
        }
    }
    if (count == 0) return ERROR_NO_DATA;

    if (kept[0] != AdapterAddresses) {
        ULONG copySz = kept[0]->Length;
        if (copySz == 0 || copySz > sizeof(IP_ADAPTER_ADDRESSES)) copySz = sizeof(IP_ADAPTER_ADDRESSES);
        memmove(AdapterAddresses, kept[0], copySz);
        kept[0] = AdapterAddresses;
    }
    for (int i = 0; i < count - 1; i++) {
        kept[i]->Next = kept[i + 1];
    }
    kept[count - 1]->Next = NULL;
    return ERROR_SUCCESS;
}

static ULONG WINAPI Hook_GetAdaptersInfo(PIP_ADAPTER_INFO AdapterInfo, PULONG SizePointer) {
    ULONG rc = orig_GetAdaptersInfo(AdapterInfo, SizePointer);
    refresh_live_state();
    if (rc != ERROR_SUCCESS || !AdapterInfo || g_mode == MODE_NONE) return rc;

    PIP_ADAPTER_INFO kept[128];
    int count = 0;
    for (PIP_ADAPTER_INFO cur = AdapterInfo; cur && count < 128; cur = cur->Next) {
        if (should_keep_adapter(cur->Index, 0, cur->Type)) {
            kept[count++] = cur;
        }
    }
    if (count == 0) return ERROR_NO_DATA;

    if (kept[0] != AdapterInfo) {
        memmove(AdapterInfo, kept[0], sizeof(IP_ADAPTER_INFO));
        kept[0] = AdapterInfo;
    }
    for (int i = 0; i < count - 1; i++) {
        kept[i]->Next = kept[i + 1];
    }
    kept[count - 1]->Next = NULL;
    return ERROR_SUCCESS;
}

static DWORD WINAPI Hook_GetIpAddrTable(PMIB_IPADDRTABLE pIpAddrTable, PULONG pdwSize, BOOL bOrder) {
    DWORD rc = orig_GetIpAddrTable(pIpAddrTable, pdwSize, bOrder);
    refresh_live_state();
    if (rc != NO_ERROR || !pIpAddrTable || g_mode == MODE_NONE) return rc;

    DWORD out = 0;
    for (DWORD i = 0; i < pIpAddrTable->dwNumEntries; i++) {
        MIB_IPADDRROW *row = &pIpAddrTable->table[i];
        int keep = 1;
        if (g_mode == MODE_POOL1) {
            int isOwnTun = (g_tunIfIndex != 0 && row->dwIndex == g_tunIfIndex) || (g_tunIP != 0 && row->dwAddr == g_tunIP);
            keep = isOwnTun || is_loopback_v4(row->dwAddr);
        } else if (g_mode == MODE_POOL2) {
            int isAnyTun = is_any_tun_if(row->dwIndex) ||
                           (g_tunIP != 0 && row->dwAddr == g_tunIP) ||
                           (g_extraTunIp1 != 0 && row->dwAddr == g_extraTunIp1);
            keep = !isAnyTun;
        }
        if (keep) {
            if (out != i) pIpAddrTable->table[out] = *row;
            out++;
        }
    }
    pIpAddrTable->dwNumEntries = out;
    return NO_ERROR;
}

static DWORD WINAPI Hook_GetIpForwardTable(PMIB_IPFORWARDTABLE pIpForwardTable, PULONG pdwSize, BOOL bOrder) {
    DWORD rc = orig_GetIpForwardTable(pIpForwardTable, pdwSize, bOrder);
    refresh_live_state();
    if (rc != NO_ERROR || !pIpForwardTable || g_mode == MODE_NONE) return rc;

    DWORD out = 0;
    for (DWORD i = 0; i < pIpForwardTable->dwNumEntries; i++) {
        MIB_IPFORWARDROW *row = &pIpForwardTable->table[i];
        int keep = 1;
        if (g_mode == MODE_POOL2) {
            if (is_any_tun_if(row->dwForwardIfIndex)) keep = 0;
        } else if (g_mode == MODE_POOL1) {
            int isOwnTun = (g_tunIfIndex != 0 && row->dwForwardIfIndex == g_tunIfIndex);
            keep = isOwnTun || is_loopback_v4(row->dwForwardDest);
        }
        if (keep) {
            if (out != i) pIpForwardTable->table[out] = *row;
            out++;
        }
    }
    pIpForwardTable->dwNumEntries = out;
    return NO_ERROR;
}

static DWORD WINAPI Hook_GetIpForwardTable2(ADDRESS_FAMILY Family, PMIB_IPFORWARD_TABLE2 *Table) {
    DWORD rc = orig_GetIpForwardTable2(Family, Table);
    refresh_live_state();
    if (rc != NO_ERROR || !Table || !(*Table) || g_mode == MODE_NONE) return rc;

    PMIB_IPFORWARD_TABLE2 tbl = *Table;
    ULONG out = 0;
    for (ULONG i = 0; i < tbl->NumEntries; i++) {
        MIB_IPFORWARD_ROW2 *row = &tbl->Table[i];
        int keep = 1;
        if (g_mode == MODE_POOL2) {
            if (is_any_tun_if(row->InterfaceIndex)) keep = 0;
        } else if (g_mode == MODE_POOL1) {
            int isOwnTun = (g_tunIfIndex != 0 && row->InterfaceIndex == g_tunIfIndex);
            keep = isOwnTun || row->InterfaceIndex == 1;
        }
        if (keep) {
            if (out != i) tbl->Table[out] = *row;
            out++;
        }
    }
    tbl->NumEntries = out;
    return NO_ERROR;
}

static int keep_v4_row(uint32_t localAddr, uint32_t remoteAddr, DWORD pid, int hasPid) {
    if (g_mode == MODE_POOL1) {
        if (hasPid && pid == g_selfPid) return 1;
        if (g_tunIP != 0 && localAddr == g_tunIP) return 1;
        return 0;
    }
    if (g_mode == MODE_POOL2) {
        if (hasPid && is_any_xray_pid(pid)) return 0;
        if (g_tunIP != 0 && localAddr == g_tunIP) return 0;
        if (g_extraTunIp1 != 0 && localAddr == g_extraTunIp1) return 0;
        uint32_t hideIP = get_hidden_v4_net();
        if (hideIP != 0 && remoteAddr == hideIP) return 0;
        return 1;
    }
    return 1;
}

static void compact_table(void *baseRows, DWORD *pNumEntries, size_t rowSize, int isV4, size_t offLocal, size_t offRemote, int hasRemote, size_t offPid, int hasPid) {
    DWORD n = *pNumEntries;
    DWORD out = 0;
    uint8_t *rows = (uint8_t *)baseRows;
    for (DWORD i = 0; i < n; i++) {
        uint8_t *r = rows + (size_t)i * rowSize;
        int keep = 1;
        if (isV4) {
            uint32_t laddr = *(uint32_t *)(r + offLocal);
            uint32_t raddr = hasRemote ? *(uint32_t *)(r + offRemote) : 0;
            DWORD pid = hasPid ? *(DWORD *)(r + offPid) : 0;
            keep = keep_v4_row(laddr, raddr, pid, hasPid);
        } else if (hasPid) {
            DWORD pid = *(DWORD *)(r + offPid);
            if (g_mode == MODE_POOL1) keep = (pid == g_selfPid);
            else if (g_mode == MODE_POOL2 && is_any_xray_pid(pid)) keep = 0;
        }
        if (keep) {
            if (out != i) memmove(rows + (size_t)out * rowSize, r, rowSize);
            out++;
        }
    }
    *pNumEntries = out;
}

static DWORD WINAPI Hook_GetExtendedTcpTable(PVOID pTcpTable, PDWORD pdwSize, BOOL bOrder, ULONG ulAf, TCP_TABLE_CLASS TableClass, ULONG Reserved) {
    DWORD rc = orig_GetExtendedTcpTable(pTcpTable, pdwSize, bOrder, ulAf, TableClass, Reserved);
    refresh_live_state();
    if (rc != NO_ERROR || !pTcpTable || g_mode == MODE_NONE) return rc;

    if (ulAf == AF_INET) {
        switch (TableClass) {
        case TCP_TABLE_BASIC_LISTENER:
        case TCP_TABLE_BASIC_CONNECTIONS:
        case TCP_TABLE_BASIC_ALL: {
            PMIB_TCPTABLE t = (PMIB_TCPTABLE)pTcpTable;
            compact_table(t->table, &t->dwNumEntries, sizeof(MIB_TCPROW), 1,
                offsetof(MIB_TCPROW, dwLocalAddr), offsetof(MIB_TCPROW, dwRemoteAddr), 1, 0, 0);
            break;
        }
        case TCP_TABLE_OWNER_PID_LISTENER:
        case TCP_TABLE_OWNER_PID_CONNECTIONS:
        case TCP_TABLE_OWNER_PID_ALL: {
            PMIB_TCPTABLE_OWNER_PID t = (PMIB_TCPTABLE_OWNER_PID)pTcpTable;
            compact_table(t->table, &t->dwNumEntries, sizeof(MIB_TCPROW_OWNER_PID), 1,
                offsetof(MIB_TCPROW_OWNER_PID, dwLocalAddr), offsetof(MIB_TCPROW_OWNER_PID, dwRemoteAddr), 1,
                offsetof(MIB_TCPROW_OWNER_PID, dwOwningPid), 1);
            break;
        }
        case TCP_TABLE_OWNER_MODULE_LISTENER:
        case TCP_TABLE_OWNER_MODULE_CONNECTIONS:
        case TCP_TABLE_OWNER_MODULE_ALL: {
            PMIB_TCPTABLE_OWNER_MODULE t = (PMIB_TCPTABLE_OWNER_MODULE)pTcpTable;
            compact_table(t->table, &t->dwNumEntries, sizeof(MIB_TCPROW_OWNER_MODULE), 1,
                offsetof(MIB_TCPROW_OWNER_MODULE, dwLocalAddr), offsetof(MIB_TCPROW_OWNER_MODULE, dwRemoteAddr), 1,
                offsetof(MIB_TCPROW_OWNER_MODULE, dwOwningPid), 1);
            break;
        }
        default:
            break;
        }
    } else if (ulAf == AF_INET6) {
        if (TableClass == TCP_TABLE_OWNER_PID_LISTENER || TableClass == TCP_TABLE_OWNER_PID_CONNECTIONS || TableClass == TCP_TABLE_OWNER_PID_ALL) {
            PMIB_TCP6TABLE_OWNER_PID t = (PMIB_TCP6TABLE_OWNER_PID)pTcpTable;
            compact_table(t->table, &t->dwNumEntries, sizeof(MIB_TCP6ROW_OWNER_PID), 0,
                0, 0, 0, offsetof(MIB_TCP6ROW_OWNER_PID, dwOwningPid), 1);
        } else if (TableClass == TCP_TABLE_OWNER_MODULE_LISTENER || TableClass == TCP_TABLE_OWNER_MODULE_CONNECTIONS || TableClass == TCP_TABLE_OWNER_MODULE_ALL) {
            PMIB_TCP6TABLE_OWNER_MODULE t = (PMIB_TCP6TABLE_OWNER_MODULE)pTcpTable;
            compact_table(t->table, &t->dwNumEntries, sizeof(MIB_TCP6ROW_OWNER_MODULE), 0,
                0, 0, 0, offsetof(MIB_TCP6ROW_OWNER_MODULE, dwOwningPid), 1);
        }
    }
    return NO_ERROR;
}

static DWORD WINAPI Hook_GetExtendedUdpTable(PVOID pUdpTable, PDWORD pdwSize, BOOL bOrder, ULONG ulAf, UDP_TABLE_CLASS TableClass, ULONG Reserved) {
    DWORD rc = orig_GetExtendedUdpTable(pUdpTable, pdwSize, bOrder, ulAf, TableClass, Reserved);
    refresh_live_state();
    if (rc != NO_ERROR || !pUdpTable || g_mode == MODE_NONE) return rc;

    if (ulAf == AF_INET) {
        switch (TableClass) {
        case UDP_TABLE_BASIC: {
            PMIB_UDPTABLE t = (PMIB_UDPTABLE)pUdpTable;
            compact_table(t->table, &t->dwNumEntries, sizeof(MIB_UDPROW), 1,
                offsetof(MIB_UDPROW, dwLocalAddr), 0, 0, 0, 0);
            break;
        }
        case UDP_TABLE_OWNER_PID: {
            PMIB_UDPTABLE_OWNER_PID t = (PMIB_UDPTABLE_OWNER_PID)pUdpTable;
            compact_table(t->table, &t->dwNumEntries, sizeof(MIB_UDPROW_OWNER_PID), 1,
                offsetof(MIB_UDPROW_OWNER_PID, dwLocalAddr), 0, 0,
                offsetof(MIB_UDPROW_OWNER_PID, dwOwningPid), 1);
            break;
        }
        case UDP_TABLE_OWNER_MODULE: {
            PMIB_UDPTABLE_OWNER_MODULE t = (PMIB_UDPTABLE_OWNER_MODULE)pUdpTable;
            compact_table(t->table, &t->dwNumEntries, sizeof(MIB_UDPROW_OWNER_MODULE), 1,
                offsetof(MIB_UDPROW_OWNER_MODULE, dwLocalAddr), 0, 0,
                offsetof(MIB_UDPROW_OWNER_MODULE, dwOwningPid), 1);
            break;
        }
        default:
            break;
        }
    } else if (ulAf == AF_INET6) {
        if (TableClass == UDP_TABLE_OWNER_PID) {
            PMIB_UDP6TABLE_OWNER_PID t = (PMIB_UDP6TABLE_OWNER_PID)pUdpTable;
            compact_table(t->table, &t->dwNumEntries, sizeof(MIB_UDP6ROW_OWNER_PID), 0,
                0, 0, 0, offsetof(MIB_UDP6ROW_OWNER_PID, dwOwningPid), 1);
        } else if (TableClass == UDP_TABLE_OWNER_MODULE) {
            PMIB_UDP6TABLE_OWNER_MODULE t = (PMIB_UDP6TABLE_OWNER_MODULE)pUdpTable;
            compact_table(t->table, &t->dwNumEntries, sizeof(MIB_UDP6ROW_OWNER_MODULE), 0,
                0, 0, 0, offsetof(MIB_UDP6ROW_OWNER_MODULE, dwOwningPid), 1);
        }
    }
    return NO_ERROR;
}

static void inject_same_bitness(HANDLE hProcess, LPCWSTR dllPath) {
    if (!hProcess || !dllPath || dllPath[0] == 0) return;

    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    if (!hKernel32) return;
    LPTHREAD_START_ROUTINE pLoadLibraryW = (LPTHREAD_START_ROUTINE)(void *)GetProcAddress(hKernel32, "LoadLibraryW");
    if (!pLoadLibraryW) return;

    SIZE_T byteLen = (wcslen(dllPath) + 1) * sizeof(WCHAR);
    LPVOID remoteMem = VirtualAllocEx(hProcess, NULL, byteLen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteMem) return;

    SIZE_T written = 0;
    if (WriteProcessMemory(hProcess, remoteMem, dllPath, byteLen, &written) && written == byteLen) {
        HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, pLoadLibraryW, remoteMem, 0, NULL);
        if (hThread) {
            WaitForSingleObject(hThread, 10000);
            CloseHandle(hThread);
        }
    }
    VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
}

static void build_sibling_path(WCHAR *out, size_t cap, LPCWSTR fileName) {
    wcsncpy(out, g_dllPathW, cap - 1);
    out[cap - 1] = 0;
    WCHAR *slash = wcsrchr(out, L'\\');
    if (slash) {
        *(slash + 1) = 0;
    } else {
        out[0] = 0;
    }
    if (wcslen(out) + wcslen(fileName) + 1 < cap) {
        wcscat(out, fileName);
    }
}

typedef BOOL (WINAPI *PFN_GetProcessMitigationPolicy)(HANDLE, DWORD, PVOID, SIZE_T);

static int has_blocking_mitigations(HANDLE hProc) {
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    if (!hK32) return 0;
    PFN_GetProcessMitigationPolicy pGet = (PFN_GetProcessMitigationPolicy)(void *)GetProcAddress(hK32, "GetProcessMitigationPolicy");
    if (!pGet) return 0;
    DWORD dynFlags = 0;
    if (pGet(hProc, 2 /* ProcessDynamicCodePolicy */, &dynFlags, sizeof(dynFlags))) {
        if (dynFlags & 0x1u) return 1; /* ProhibitDynamicCode (ACG) */
    }
    DWORD sigFlags = 0;
    if (pGet(hProc, 8 /* ProcessSignaturePolicy */, &sigFlags, sizeof(sigFlags))) {
        if (sigFlags & 0x1u) return 1; /* MicrosoftSignedOnly (CIG) */
    }
    return 0;
}

static int is_chromium_subprocess_w(LPCWSTR cmdLine) {
    return (cmdLine != NULL && wcsstr(cmdLine, L"--type=") != NULL);
}

static int is_chromium_subprocess_a(LPCSTR cmdLine) {
    return (cmdLine != NULL && strstr(cmdLine, "--type=") != NULL);
}

static void inject_child_process(HANDLE hProcess, DWORD childPid) {
    if (!hProcess || childPid == 0 || g_dllPathW[0] == 0) return;
    if (has_blocking_mitigations(hProcess)) return;

#ifdef _WIN64
    const BOOL selfIsX64 = TRUE;
#else
    const BOOL selfIsX64 = FALSE;
#endif

    BOOL childIsWow64 = FALSE;
    BOOL childIsX64 = selfIsX64;
    if (IsWow64Process(hProcess, &childIsWow64)) {
        childIsX64 = !childIsWow64;
    }

    WCHAR targetDll[MAX_PATH];
    build_sibling_path(targetDll, MAX_PATH, childIsX64 ? L"snc-env-guard-x64.dll" : L"snc-env-guard-x86.dll");
    if (GetFileAttributesW(targetDll) == INVALID_FILE_ATTRIBUTES) {
        if (selfIsX64 == childIsX64) {
            wcsncpy(targetDll, g_dllPathW, MAX_PATH - 1);
            targetDll[MAX_PATH - 1] = 0;
        } else {
            return;
        }
    }

    if (selfIsX64 == childIsX64) {
        inject_same_bitness(hProcess, targetDll);
        return;
    }

    /* Cross-architecture (x64 <-> x86): spawn matched helper via orig_CreateProcessW to avoid recursion. */
    WCHAR helperExe[MAX_PATH];
    build_sibling_path(helperExe, MAX_PATH, childIsX64 ? L"snc-inject-x64.exe" : L"snc-inject-x86.exe");
    if (GetFileAttributesW(helperExe) == INVALID_FILE_ATTRIBUTES) return;

    WCHAR cmdLine[MAX_PATH * 2 + 64];
    _snwprintf(cmdLine, (MAX_PATH * 2 + 64), L"\"%s\" %lu \"%s\"", helperExe, (unsigned long)childPid, targetDll);
    cmdLine[MAX_PATH * 2 + 63] = 0;

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);

    PFN_CreateProcessW fnCP = orig_CreateProcessW ? orig_CreateProcessW : CreateProcessW;
    if (fnCP(helperExe, cmdLine, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static BOOL post_create_process_hook(BOOL ok, BOOL callerSuspended, BOOL skipInject, LPPROCESS_INFORMATION lpProcessInformation) {
    if (!ok) {
        DWORD lastErr = GetLastError();
        SetLastError(lastErr);
        return FALSE;
    }
    if (lpProcessInformation != NULL) {
        if (!skipInject && lpProcessInformation->hProcess != NULL && lpProcessInformation->dwProcessId != 0 && g_dllPathW[0] != 0) {
            inject_child_process(lpProcessInformation->hProcess, lpProcessInformation->dwProcessId);
        }
        if (!callerSuspended && lpProcessInformation->hThread != NULL) {
            ResumeThread(lpProcessInformation->hThread);
        }
    }
    return TRUE;
}

static BOOL WINAPI Hook_CreateProcessW(
    LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation
) {
    refresh_live_state();
    if (g_mode == MODE_NONE) {
        return orig_CreateProcessW(
            lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
            bInheritHandles, dwCreationFlags, lpEnvironment,
            lpCurrentDirectory, lpStartupInfo, lpProcessInformation
        );
    }
    BOOL callerSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    BOOL skipInject = (callerSuspended && is_chromium_subprocess_w(lpCommandLine));
    BOOL ok = orig_CreateProcessW(
        lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
        bInheritHandles, dwCreationFlags | CREATE_SUSPENDED, lpEnvironment,
        lpCurrentDirectory, lpStartupInfo, lpProcessInformation
    );
    return post_create_process_hook(ok, callerSuspended, skipInject, lpProcessInformation);
}

static BOOL WINAPI Hook_CreateProcessA(
    LPCSTR lpApplicationName, LPSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCSTR lpCurrentDirectory, LPSTARTUPINFOA lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation
) {
    refresh_live_state();
    if (g_mode == MODE_NONE) {
        return orig_CreateProcessA(
            lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
            bInheritHandles, dwCreationFlags, lpEnvironment,
            lpCurrentDirectory, lpStartupInfo, lpProcessInformation
        );
    }
    BOOL callerSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    BOOL skipInject = (callerSuspended && is_chromium_subprocess_a(lpCommandLine));
    BOOL ok = orig_CreateProcessA(
        lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
        bInheritHandles, dwCreationFlags | CREATE_SUSPENDED, lpEnvironment,
        lpCurrentDirectory, lpStartupInfo, lpProcessInformation
    );
    return post_create_process_hook(ok, callerSuspended, skipInject, lpProcessInformation);
}

static BOOL WINAPI Hook_CreateProcessAsUserW(
    HANDLE hToken, LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation
) {
    refresh_live_state();
    if (g_mode == MODE_NONE) {
        return orig_CreateProcessAsUserW(
            hToken, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
            bInheritHandles, dwCreationFlags, lpEnvironment,
            lpCurrentDirectory, lpStartupInfo, lpProcessInformation
        );
    }
    BOOL callerSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    BOOL skipInject = callerSuspended;
    BOOL ok = orig_CreateProcessAsUserW(
        hToken, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
        bInheritHandles, dwCreationFlags | CREATE_SUSPENDED, lpEnvironment,
        lpCurrentDirectory, lpStartupInfo, lpProcessInformation
    );
    return post_create_process_hook(ok, callerSuspended, skipInject, lpProcessInformation);
}

/* Force static IAT bindings to iphlpapi.dll and advapi32.dll so hooks never hit MH_ERROR_MODULE_NOT_FOUND. */
__declspec(dllexport) void *snc_anchor_imports(void) {
    if ((uintptr_t)g_selfPid == 0xFFFFFFFFu) {
        return (void *)&CreateProcessAsUserW;
    }
    return (void *)&GetAdaptersAddresses;
}

static void init_config_from_env_and_shm(void) {
    char buf[128];
    g_selfPid = GetCurrentProcessId();

    if (GetEnvironmentVariableA("SNC_POOL_MODE", buf, sizeof(buf)) > 0) {
        if (_stricmp(buf, "POOL1") == 0) {
            g_mode = MODE_POOL1;
            g_envPinned = 1;
        } else if (_stricmp(buf, "POOL2") == 0) {
            g_mode = MODE_POOL2;
            g_envPinned = 1;
        }
    }
    if (GetEnvironmentVariableA("SNC_TUN_IP", buf, sizeof(buf)) > 0) {
        g_tunIP = parse_ipv4_net(buf);
    }
    if (GetEnvironmentVariableA("SNC_TUN_IFINDEX", buf, sizeof(buf)) > 0) {
        g_tunIfIndex = (DWORD)strtoul(buf, NULL, 10);
    }
    if (GetEnvironmentVariableA("SNC_XRAY_PID", buf, sizeof(buf)) > 0) {
        g_xrayPid = (DWORD)strtoul(buf, NULL, 10);
    }
    if (GetEnvironmentVariableA("SNC_POOL_SLOT", buf, sizeof(buf)) > 0) {
        int sl = atoi(buf);
        if (sl >= 0 && sl < 4) g_poolSlot = sl;
    }
    if (GetEnvironmentVariableA("SNC_HIDE_V4_KEY", buf, sizeof(buf)) > 0) {
        g_hideKey = (uint32_t)strtoul(buf, NULL, 16);
        if (GetEnvironmentVariableA("SNC_HIDE_V4_MASK", buf, sizeof(buf)) > 0) {
            g_hideMask = (uint32_t)strtoul(buf, NULL, 16);
            g_hasHideIP = 1;
        }
    }

    if (g_mode == MODE_NONE) {
        DWORD probePid = g_selfPid;
        for (int depth = 0; depth < 5 && probePid != 0 && g_mode == MODE_NONE; depth++) {
            WCHAR nameBuf[64];
            _snwprintf(nameBuf, 64, L"SNC_PidCfg_%lu", (unsigned long)probePid);
            nameBuf[63] = 0;
            HANDLE hPidMap = NULL;
            const SncLiveConfig *pidView = open_shm_view(nameBuf, &hPidMap);
            if (pidView) {
                apply_shm_record(pidView);
                UnmapViewOfFile(pidView);
                CloseHandle(hPidMap);
                break;
            }
            probePid = get_parent_pid(probePid);
        }
    }

    refresh_live_state();
}

static DWORD WINAPI ext_hook_init_thread(LPVOID lpParam) {
    (void)lpParam;
    Sleep(50);
    if (g_shuttingDown || !GetModuleHandleW(L"ws2_32.dll")) return 0;

    WSADATA wsa;
    int needCleanup = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    if (!g_shuttingDown) {
        SOCKET tcpSock = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (tcpSock != INVALID_SOCKET) {
            LPFN_CONNECTEX pConnectEx = NULL;
            DWORD bytes = 0;
            int rc = orig_WSAIoctl
                ? orig_WSAIoctl(tcpSock, SIO_GET_EXTENSION_FUNCTION_POINTER, (LPVOID)&SNC_WSAID_CONNECTEX, sizeof(GUID), &pConnectEx, sizeof(pConnectEx), &bytes, NULL, NULL)
                : WSAIoctl(tcpSock, SIO_GET_EXTENSION_FUNCTION_POINTER, (LPVOID)&SNC_WSAID_CONNECTEX, sizeof(GUID), &pConnectEx, sizeof(pConnectEx), &bytes, NULL, NULL);
            if (!g_shuttingDown && rc == 0 && pConnectEx && pConnectEx != Hook_ConnectEx) {
                LPFN_CONNECTEX tramp = NULL;
                if (MH_CreateHook((LPVOID)pConnectEx, (LPVOID)Hook_ConnectEx, (LPVOID *)&tramp) == MH_OK) {
                    EnterCriticalSection(&g_extHookLock);
                    orig_ConnectEx = tramp;
                    g_directConnectExHooked = 1;
                    LeaveCriticalSection(&g_extHookLock);
                    MH_EnableHook((LPVOID)pConnectEx);
                }
            }
            closesocket(tcpSock);
        }
    }

    if (!g_shuttingDown) {
        SOCKET udpSock = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (udpSock != INVALID_SOCKET) {
            LPFN_WSASENDMSG pWSASendMsg = NULL;
            DWORD bytes = 0;
            int rc = orig_WSAIoctl
                ? orig_WSAIoctl(udpSock, SIO_GET_EXTENSION_FUNCTION_POINTER, (LPVOID)&SNC_WSAID_WSASENDMSG, sizeof(GUID), &pWSASendMsg, sizeof(pWSASendMsg), &bytes, NULL, NULL)
                : WSAIoctl(udpSock, SIO_GET_EXTENSION_FUNCTION_POINTER, (LPVOID)&SNC_WSAID_WSASENDMSG, sizeof(GUID), &pWSASendMsg, sizeof(pWSASendMsg), &bytes, NULL, NULL);
            if (!g_shuttingDown && rc == 0 && pWSASendMsg && pWSASendMsg != Hook_WSASendMsg) {
                LPFN_WSASENDMSG tramp = NULL;
                if (MH_CreateHook((LPVOID)pWSASendMsg, (LPVOID)Hook_WSASendMsg, (LPVOID *)&tramp) == MH_OK) {
                    EnterCriticalSection(&g_extHookLock);
                    orig_WSASendMsg = tramp;
                    g_directWSASendMsgHooked = 1;
                    LeaveCriticalSection(&g_extHookLock);
                    MH_EnableHook((LPVOID)pWSASendMsg);
                }
            }
            closesocket(udpSock);
        }
    }

    if (needCleanup) WSACleanup();
    return 0;
}

static void install_hooks(void) {
    if (MH_Initialize() != MH_OK) return;

    MH_CreateHookApi(L"kernel32.dll", "CreateProcessW",       Hook_CreateProcessW,       (LPVOID *)&orig_CreateProcessW);
    MH_CreateHookApi(L"kernel32.dll", "CreateProcessA",       Hook_CreateProcessA,       (LPVOID *)&orig_CreateProcessA);
    MH_CreateHookApi(L"advapi32.dll", "CreateProcessAsUserW", Hook_CreateProcessAsUserW, (LPVOID *)&orig_CreateProcessAsUserW);
    MH_CreateHookApi(L"iphlpapi.dll", "GetAdaptersAddresses", Hook_GetAdaptersAddresses, (LPVOID *)&orig_GetAdaptersAddresses);
    MH_CreateHookApi(L"iphlpapi.dll", "GetAdaptersInfo",      Hook_GetAdaptersInfo,      (LPVOID *)&orig_GetAdaptersInfo);
    MH_CreateHookApi(L"iphlpapi.dll", "GetIpAddrTable",       Hook_GetIpAddrTable,       (LPVOID *)&orig_GetIpAddrTable);
    MH_CreateHookApi(L"iphlpapi.dll", "GetIpForwardTable",    Hook_GetIpForwardTable,    (LPVOID *)&orig_GetIpForwardTable);
    MH_CreateHookApi(L"iphlpapi.dll", "GetIpForwardTable2",   Hook_GetIpForwardTable2,   (LPVOID *)&orig_GetIpForwardTable2);
    MH_CreateHookApi(L"iphlpapi.dll", "GetExtendedTcpTable",  Hook_GetExtendedTcpTable,  (LPVOID *)&orig_GetExtendedTcpTable);
    MH_CreateHookApi(L"iphlpapi.dll", "GetExtendedUdpTable",  Hook_GetExtendedUdpTable,  (LPVOID *)&orig_GetExtendedUdpTable);

    MH_CreateHookApi(L"ws2_32.dll", "connect",         Hook_connect,         (LPVOID *)&orig_connect);
    MH_CreateHookApi(L"ws2_32.dll", "WSAConnect",      Hook_WSAConnect,      (LPVOID *)&orig_WSAConnect);
    MH_CreateHookApi(L"ws2_32.dll", "sendto",          Hook_sendto,          (LPVOID *)&orig_sendto);
    MH_CreateHookApi(L"ws2_32.dll", "WSASendTo",       Hook_WSASendTo,       (LPVOID *)&orig_WSASendTo);
    MH_CreateHookApi(L"ws2_32.dll", "WSAIoctl",        Hook_WSAIoctl,        (LPVOID *)&orig_WSAIoctl);
    MH_CreateHookApi(L"ws2_32.dll", "getaddrinfo",     Hook_getaddrinfo,     (LPVOID *)&orig_getaddrinfo);
    MH_CreateHookApi(L"ws2_32.dll", "GetAddrInfoW",    Hook_GetAddrInfoW,    (LPVOID *)&orig_GetAddrInfoW);
    MH_CreateHookApi(L"ws2_32.dll", "freeaddrinfo",    Hook_freeaddrinfo,    (LPVOID *)&orig_freeaddrinfo);
    MH_CreateHookApi(L"ws2_32.dll", "FreeAddrInfoW",   Hook_FreeAddrInfoW,   (LPVOID *)&orig_FreeAddrInfoW);
    MH_CreateHookApi(L"ws2_32.dll", "GetAddrInfoExW",  Hook_GetAddrInfoExW,  (LPVOID *)&orig_GetAddrInfoExW);
    MH_CreateHookApi(L"ws2_32.dll", "FreeAddrInfoExW", Hook_FreeAddrInfoExW, (LPVOID *)&orig_FreeAddrInfoExW);

    MH_EnableHook(MH_ALL_HOOKS);
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    (void)lpReserved;
    switch (ul_reason_for_call) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hModule);
        if (has_blocking_mitigations(GetCurrentProcess())) return TRUE;
        GetModuleFileNameW(hModule, g_dllPathW, MAX_PATH);
        g_dllPathW[MAX_PATH - 1] = 0;
        InitializeCriticalSection(&g_dnsLock);
        InitializeCriticalSection(&g_cfgLock);
        InitializeCriticalSection(&g_extHookLock);
        g_locksReady = 1;
        init_config_from_env_and_shm();
        if (g_mode != MODE_NONE) {
            install_hooks();
            HANDLE hTh = CreateThread(NULL, 0, ext_hook_init_thread, NULL, 0, NULL);
            if (hTh) CloseHandle(hTh);
        }
        break;
    case DLL_PROCESS_DETACH:
        InterlockedExchange(&g_shuttingDown, 1);
        /* Only unhook/destroy locks on explicit FreeLibrary (lpReserved == NULL). During ExitProcess
         * (lpReserved != NULL), sibling threads (including ext_hook_init_thread) may already have
         * been terminated mid-operation, so calling MH_DisableHook can spin forever on MinHook's lock. */
        if (lpReserved == NULL && g_locksReady) {
            MH_DisableHook(MH_ALL_HOOKS);
            MH_Uninitialize();
            close_live_view_locked();
            DeleteCriticalSection(&g_extHookLock);
            DeleteCriticalSection(&g_cfgLock);
            DeleteCriticalSection(&g_dnsLock);
        }
        break;
    }
    return TRUE;
}
