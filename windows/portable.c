/* gnoc-chat-portable.exe: the whole bundled build in one file, nothing installed.
 *
 * The bundled folder (gnoc.exe, gnoc-chat.exe, python\, app\) is a zip inside this program's resources (RCDATA
 * "PAYLOAD"), so a code signature over the program covers it. On first run it is unpacked, with Windows' own tar
 * (Windows 10 1803 and later), into %LOCALAPPDATA%\gnoc-chat\portable\<version>, and every later run reuses it.
 * Nothing else is written: no Start menu entry, no PATH change, no registry. Your settings live in
 * %USERPROFILE%\.gnoc as with the installed build, so the two share them.
 *
 *   gnoc-chat-portable.exe                opens the window
 *   gnoc-chat-portable.exe --code [dir]   opens the window in Code mode
 *   gnoc-chat-portable.exe chat|help|...  from a terminal: the gnoc command line, in that terminal
 *
 * Build (MSVC): rc portable.rc && cl /O2 /DUNICODE /D_UNICODE portable.c portable.res
 *               /Fe:gnoc-chat-portable.exe /link /SUBSYSTEM:WINDOWS shell32.lib
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>

#include "version.h"   /* written by the build: #define GNOC_VERSION L"<version>" */

static void fail(const wchar_t *what, const wchar_t *detail) {
    wchar_t msg[2048];
    _snwprintf(msg, 2047, L"gnoc chat (portable) could not start: %ls\n%ls", what, detail ? detail : L"");
    msg[2047] = 0;
    MessageBoxW(NULL, msg, L"gnoc chat", MB_OK | MB_ICONERROR);
}

static const wchar_t *args_after_program(const wchar_t *cmd) {
    int quoted = 0;
    while (*cmd && (quoted || (*cmd != L' ' && *cmd != L'\t'))) {
        if (*cmd == L'"') quoted = !quoted;
        cmd++;
    }
    while (*cmd == L' ' || *cmd == L'\t') cmd++;
    return cmd;
}

static int run(const wchar_t *exe, const wchar_t *cmdline, int wait) {
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    size_t len = wcslen(cmdline) + 1;
    wchar_t *buf = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, len * sizeof(wchar_t));
    if (!buf) return 1;
    wcscpy(buf, cmdline);
    if (!CreateProcessW(exe, buf, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return -1;
    DWORD code = 0;
    if (wait) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

/* "rmdir /s /q <path>" through the system's own cmd.exe. CreateProcess with no application name searches the
 * folder this program was started from FIRST, so a cmd.exe sitting next to gnoc-chat-portable.exe in Downloads
 * ran instead of Windows' (binary planting, CWE-427; GUI security pass 2026-12-01). The full System32 path has no
 * search at all. */
static void remove_tree(const wchar_t *path) {
    wchar_t sys[MAX_PATH], cmdexe[MAX_PATH + 16], cmd[MAX_PATH * 6];
    UINT n = GetSystemDirectoryW(sys, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    _snwprintf(cmdexe, MAX_PATH + 16, L"%ls\\cmd.exe", sys);
    cmdexe[MAX_PATH + 15] = 0;
    _snwprintf(cmd, MAX_PATH * 6, L"\"%ls\" /d /c rmdir /s /q \"%ls\" 2>nul", cmdexe, path);
    cmd[MAX_PATH * 6 - 1] = 0;
    run(cmdexe, cmd, 1);
}

/* Unpack the payload into dir (once): payload.zip -> tar -xf -> a "complete" marker written last, so an unpack
 * that was cut short is redone next time instead of half-used. */
static int unpack(const wchar_t *dir) {
    wchar_t marker[MAX_PATH * 2], zip[MAX_PATH * 2], tmpdir[MAX_PATH * 2], cmd[MAX_PATH * 6], tar[MAX_PATH];
    _snwprintf(marker, MAX_PATH * 2, L"%ls\\.complete", dir);
    if (GetFileAttributesW(marker) != INVALID_FILE_ATTRIBUTES) return 0;

    HRSRC res = FindResourceW(NULL, L"PAYLOAD", MAKEINTRESOURCEW(10) /* RT_RCDATA */);
    if (!res) { fail(L"this copy has no program inside it", L"Download gnoc-chat-portable.exe again."); return 1; }
    HGLOBAL h = LoadResource(NULL, res);
    DWORD size = SizeofResource(NULL, res);
    const void *data = LockResource(h);
    if (!data || !size) { fail(L"the program inside this copy cannot be read", NULL); return 1; }

    _snwprintf(tmpdir, MAX_PATH * 2, L"%ls.unpacking", dir);
    remove_tree(tmpdir);
    if (!CreateDirectoryW(tmpdir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        fail(L"cannot create the folder", tmpdir);
        return 1;
    }
    _snwprintf(zip, MAX_PATH * 2, L"%ls\\payload.zip", tmpdir);
    HANDLE f = CreateFileW(zip, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) { fail(L"cannot write", zip); return 1; }
    DWORD wrote = 0;
    BOOL ok = WriteFile(f, data, size, &wrote, NULL);
    CloseHandle(f);
    if (!ok || wrote != size) { fail(L"cannot write (is the disk full?)", zip); return 1; }

    GetSystemDirectoryW(tar, MAX_PATH);
    wcscat(tar, L"\\tar.exe");
    if (GetFileAttributesW(tar) == INVALID_FILE_ATTRIBUTES) {
        fail(L"this Windows has no tar.exe (Windows 10 version 1803 or newer is needed)", tar);
        return 1;
    }
    _snwprintf(cmd, MAX_PATH * 6, L"\"%ls\" -xf \"%ls\" -C \"%ls\"", tar, zip, tmpdir);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    if (!CreateProcessW(tar, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        fail(L"cannot run tar.exe", tar);
        return 1;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    DeleteFileW(zip);
    if (code != 0) { fail(L"unpacking failed", tmpdir); return 1; }

    remove_tree(dir);
    if (!MoveFileExW(tmpdir, dir, MOVEFILE_WRITE_THROUGH)) { fail(L"cannot finish unpacking into", dir); return 1; }
    f = CreateFileW(marker, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    return 0;
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, PWSTR cmdline_unused, int show) {
    (void)inst; (void)prev; (void)cmdline_unused; (void)show;
    /* DLLs this program loads later come from System32 only, never from the download folder it runs from */
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    wchar_t base[MAX_PATH * 2], dir[MAX_PATH * 2], exe[MAX_PATH * 2];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", base, MAX_PATH * 2);
    if (!n || n >= MAX_PATH * 2) { fail(L"LOCALAPPDATA is not set", NULL); return 1; }
    _snwprintf(dir, MAX_PATH * 2, L"%ls\\gnoc-chat", base);
    CreateDirectoryW(dir, NULL);
    _snwprintf(dir, MAX_PATH * 2, L"%ls\\gnoc-chat\\portable", base);
    CreateDirectoryW(dir, NULL);
    _snwprintf(dir, MAX_PATH * 2, L"%ls\\gnoc-chat\\portable\\%ls", base, GNOC_VERSION);
    if (unpack(dir)) return 1;

    const wchar_t *rest = args_after_program(GetCommandLineW());
    /* a command line (chat, help, setup ...) from a terminal: run the console gnoc in that terminal */
    int cli = *rest && wcsncmp(rest, L"--code", 6) != 0 && AttachConsole(ATTACH_PARENT_PROCESS);
    _snwprintf(exe, MAX_PATH * 2, L"%ls\\%ls", dir, cli ? L"gnoc.exe" : L"gnoc-chat.exe");
    size_t len = wcslen(exe) + wcslen(rest) + 8;
    wchar_t *cmd = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, len * sizeof(wchar_t));
    if (!cmd) return 1;
    _snwprintf(cmd, len, L"\"%ls\"%ls%ls", exe, *rest ? L" " : L"", rest);
    cmd[len - 1] = 0;
    int rc = run(exe, cmd, cli);
    if (rc == -1) { fail(L"cannot start", exe); return 1; }
    return rc;
}
