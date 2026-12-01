/* gnoc launchers for the bundled Windows build.
 *
 * One source, two programs:
 *   gnoc.exe       (console)  runs  python\python.exe  app\gnoc-launcher.py <args>   and returns its exit code
 *   gnoc-chat.exe  (window)   runs  python\pythonw.exe app\gnoc-launcher.py gui <args>   with no console at all
 * Both look for python\ and app\ next to themselves, so the folder can live anywhere (Program Files, a USB
 * stick, the portable build's cache) and be moved as a whole. They set GNOC_BUNDLED=1, which tells the launcher
 * to use the bundled Python as it is (no private venv to build: its packages are already installed).
 *
 * Build (MSVC):  cl /O2 /DUNICODE /D_UNICODE launcher.c /Fe:gnoc.exe /link /SUBSYSTEM:CONSOLE gnoc.res
 *                cl /O2 /DUNICODE /D_UNICODE /DGNOC_GUI launcher.c /Fe:gnoc-chat.exe /link /SUBSYSTEM:WINDOWS gnoc.res
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <wchar.h>

#ifdef GNOC_GUI
#define PYEXE L"pythonw.exe"
#define FIXED L" gui"
#else
#define PYEXE L"python.exe"
#define FIXED L""
#endif

/* The command line after argv[0], exactly as typed (quotes and all), so arguments pass through untouched. */
static const wchar_t *args_after_program(const wchar_t *cmd) {
    int quoted = 0;
    while (*cmd && (quoted || (*cmd != L' ' && *cmd != L'\t'))) {
        if (*cmd == L'"') quoted = !quoted;
        cmd++;
    }
    while (*cmd == L' ' || *cmd == L'\t') cmd++;
    return cmd;
}

static void fail(const wchar_t *what, const wchar_t *path) {
    wchar_t msg[2048];
    _snwprintf(msg, 2047, L"gnoc could not start: %ls\n%ls\n\nReinstall gnoc chat, or download it again.", what, path);
    msg[2047] = 0;
#ifdef GNOC_GUI
    MessageBoxW(NULL, msg, L"gnoc chat", MB_OK | MB_ICONERROR);
#else
    fwprintf(stderr, L"%ls\n", msg);
#endif
}

#ifdef GNOC_GUI
int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, PWSTR cmdline_unused, int show) {
    (void)inst; (void)prev; (void)cmdline_unused; (void)show;
#else
int wmain(void) {
#endif
    wchar_t self[MAX_PATH * 4], dir[MAX_PATH * 4], py[MAX_PATH * 4], script[MAX_PATH * 4];
    DWORD n = GetModuleFileNameW(NULL, self, MAX_PATH * 4);
    if (n == 0 || n >= MAX_PATH * 4) { fail(L"cannot find my own folder", L""); return 1; }
    wcscpy(dir, self);
    wchar_t *slash = wcsrchr(dir, L'\\');
    if (slash) *slash = 0;
    _snwprintf(py, MAX_PATH * 4, L"%ls\\python\\%ls", dir, PYEXE);
    _snwprintf(script, MAX_PATH * 4, L"%ls\\app\\gnoc-launcher.py", dir);
    if (GetFileAttributesW(py) == INVALID_FILE_ATTRIBUTES) { fail(L"the bundled Python is missing", py); return 1; }
    if (GetFileAttributesW(script) == INVALID_FILE_ATTRIBUTES) { fail(L"the program files are missing", script); return 1; }

    const wchar_t *rest = args_after_program(GetCommandLineW());
    size_t len = wcslen(py) + wcslen(script) + wcslen(rest) + 64;
    wchar_t *cmd = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, len * sizeof(wchar_t));
    if (!cmd) return 1;
    _snwprintf(cmd, len, L"\"%ls\" \"%ls\"%ls%ls%ls", py, script, FIXED, *rest ? L" " : L"", rest);
    cmd[len - 1] = 0;

    SetEnvironmentVariableW(L"GNOC_BUNDLED", L"1");
    SetEnvironmentVariableW(L"PYTHONNOUSERSITE", L"1");   /* never mix in packages from a Python of the user's */
    SetEnvironmentVariableW(L"PYTHONHOME", NULL);
    SetEnvironmentVariableW(L"PYTHONPATH", NULL);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
#ifndef GNOC_GUI
    SetConsoleCtrlHandler(NULL, TRUE);   /* Ctrl-C belongs to gnoc (it interrupts a turn), not to this wrapper */
#endif
    if (!CreateProcessW(py, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        fail(L"Python did not start", py);
        return 1;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}
