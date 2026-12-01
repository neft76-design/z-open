#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdlib.h>

/*
 * Tiny architecture-matched injector helper (build both 32-bit x86 and 64-bit x64).
 * Usage: snc-inject-<arch>.exe <pid> <full_dll_path>
 */
int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nShowCmd) {
    (void)hInstance;
    (void)hPrevInstance;
    (void)lpCmdLine;
    (void)nShowCmd;

    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv || argc < 3) {
        if (argv) LocalFree(argv);
        return 2;
    }

    DWORD pid = (DWORD)_wtoi(argv[1]);
    LPCWSTR dllPath = argv[2];
    if (pid == 0 || !dllPath || dllPath[0] == 0) {
        LocalFree(argv);
        return 3;
    }

    HANDLE hProc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE,
        pid
    );
    if (!hProc) {
        LocalFree(argv);
        return 4;
    }

    int rc = 1;
    SIZE_T byteLen = (wcslen(dllPath) + 1) * sizeof(WCHAR);
    LPVOID remoteMem = VirtualAllocEx(hProc, NULL, byteLen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remoteMem) {
        SIZE_T written = 0;
        if (WriteProcessMemory(hProc, remoteMem, dllPath, byteLen, &written) && written == byteLen) {
            HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
            LPTHREAD_START_ROUTINE pLoadLibraryW = hKernel32
                ? (LPTHREAD_START_ROUTINE)(void *)GetProcAddress(hKernel32, "LoadLibraryW")
                : NULL;
            if (pLoadLibraryW) {
                HANDLE hThread = CreateRemoteThread(hProc, NULL, 0, pLoadLibraryW, remoteMem, 0, NULL);
                if (hThread) {
                    if (WaitForSingleObject(hThread, 10000) == WAIT_OBJECT_0) {
                        DWORD modExit = 0;
                        if (GetExitCodeThread(hThread, &modExit) && modExit != 0) {
                            rc = 0;
                        }
                    }
                    CloseHandle(hThread);
                }
            }
        }
        VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
    }

    CloseHandle(hProc);
    LocalFree(argv);
    return rc;
}
