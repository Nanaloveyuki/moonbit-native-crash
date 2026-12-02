#include <moonbit.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <dbghelp.h>
#ifdef _MSC_VER
#include <intrin.h>
#endif

typedef BOOL (WINAPI *write_dump_fn)(
    HANDLE, DWORD, HANDLE, MINIDUMP_TYPE, PMINIDUMP_EXCEPTION_INFORMATION,
    PMINIDUMP_USER_STREAM_INFORMATION, PMINIDUMP_CALLBACK_INFORMATION);

static wchar_t dump_path[32768];
static write_dump_fn write_minidump;

static LONG CALLBACK save_dump(EXCEPTION_POINTERS *exception) {
    if (exception->ExceptionRecord->ExceptionCode != EXCEPTION_ILLEGAL_INSTRUCTION)
        return EXCEPTION_CONTINUE_SEARCH;

    HANDLE file = CreateFileW(dump_path, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        ExitProcess(2);

    MINIDUMP_EXCEPTION_INFORMATION info = {GetCurrentThreadId(), exception, FALSE};
    BOOL saved = write_minidump(GetCurrentProcess(), GetCurrentProcessId(), file,
                               MiniDumpNormal, &info, NULL, NULL);
    CloseHandle(file);
    if (!saved)
        DeleteFileW(dump_path);
    ExitProcess(saved ? 1 : 2);
}

static int prepare_minidump(void) {
    DWORD length = GetEnvironmentVariableW(L"NATIVE_CRASH_FIXTURE_DUMP", dump_path, 32768);
    if (!length || length >= 32768)
        return 0;

    HMODULE dbghelp = LoadLibraryExW(L"Dbghelp.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dbghelp)
        return 0;
    write_minidump = (write_dump_fn)GetProcAddress(dbghelp, "MiniDumpWriteDump");
    return write_minidump && AddVectoredExceptionHandler(1, save_dump);
}
#endif

MOONBIT_FFI_EXPORT int32_t moonbit_native_crash_fixture_prepare(void) {
    const char *enabled = getenv("NATIVE_CRASH_FIXTURE");
    if (!enabled || strcmp(enabled, "1") != 0)
        return 0;
#ifdef _WIN32
    if (!prepare_minidump())
        return -1;
#endif
    return 1;
}

MOONBIT_FFI_EXPORT void moonbit_native_crash_fixture_fault(int32_t build) {
    if (build == 0)
        return;
#ifdef _MSC_VER
    __ud2();
#else
    __builtin_trap();
#endif
}
