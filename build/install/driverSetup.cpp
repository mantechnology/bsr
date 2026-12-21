// Windows x64 installer resource. Only the two BSR driver INFs are accepted.
#include <windows.h>
#include <setupapi.h>
#include <stdio.h>
#include <string>

#pragma comment(lib, "setupapi.lib")

struct QueueState {
    PVOID defaults;
    bool reboot;
};

static UINT CALLBACK onFile(PVOID context, UINT event, UINT_PTR first, UINT_PTR second)
{
    QueueState *state = static_cast<QueueState *>(context);
    switch (event) {
    case SPFILENOTIFY_FILEOPDELAYED:
        state->reboot = true;
        return 0;
    case SPFILENOTIFY_NEEDMEDIA: {
        const SOURCE_MEDIA_W *media = reinterpret_cast<const SOURCE_MEDIA_W *>(first);
        if (!media->SourcePath || !media->SourceFile)
            return FILEOP_ABORT;
        std::wstring file = std::wstring(media->SourcePath) + L"\\" + media->SourceFile;
        return GetFileAttributesW(file.c_str()) == INVALID_FILE_ATTRIBUTES ?
            FILEOP_ABORT : FILEOP_DOIT;
    }
    case SPFILENOTIFY_COPYERROR:
    case SPFILENOTIFY_RENAMEERROR:
    case SPFILENOTIFY_DELETEERROR:
        return FILEOP_ABORT;
    case SPFILENOTIFY_TARGETNEWER:
    case SPFILENOTIFY_TARGETEXISTS:
        return FILEOP_SKIP;
    default:
        return SetupDefaultQueueCallbackW(state->defaults, event, first, second);
    }
}

static int failed(const char *operation, DWORD error)
{
    fprintf(stderr, "%s failed (Windows error %lu)\n", operation, error);
    return 1;
}

static int applyInf(HINF inf, const wchar_t *section, const wchar_t *directory)
{
    QueueState state = { SetupInitDefaultQueueCallback(NULL), false };
    if (!state.defaults)
        return failed("SetupInitDefaultQueueCallback", GetLastError());

    BOOL ok = SetupInstallFromInfSectionW(NULL, inf, section, SPINST_ALL, NULL,
        directory, SP_COPY_NEWER, onFile, &state, NULL, NULL);
    DWORD error = GetLastError();
    SetupTermDefaultQueueCallback(state.defaults);
    if (!ok)
        return failed("SetupInstallFromInfSection", error);

    std::wstring services = std::wstring(section) + L".Services";
    SetLastError(ERROR_SUCCESS);
    ok = SetupInstallServicesFromInfSectionW(inf, services.c_str(), 0);
    error = GetLastError();
    if (!ok)
        return failed("SetupInstallServicesFromInfSection", error);
    return state.reboot || error == ERROR_SUCCESS_REBOOT_REQUIRED ?
        ERROR_SUCCESS_REBOOT_REQUIRED : ERROR_SUCCESS;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc != 3 || (wcscmp(argv[1], L"install") && wcscmp(argv[1], L"uninstall")))
        return ERROR_INVALID_PARAMETER;

    const std::wstring path(argv[2]);
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos)
        return ERROR_INVALID_PARAMETER;
    const wchar_t *name = path.c_str() + slash + 1;
    if (_wcsicmp(name, L"bsrfsflt.inf") && _wcsicmp(name, L"bsrvflt.inf"))
        return ERROR_INVALID_PARAMETER;

    const wchar_t *section = wcscmp(argv[1], L"install") == 0 ?
        L"DefaultInstall.NTamd64" : L"DefaultUninstall.NTamd64";
    HINF inf = SetupOpenInfFileW(path.c_str(), NULL, INF_STYLE_WIN4, NULL);
    if (inf == INVALID_HANDLE_VALUE)
        return failed("SetupOpenInfFile", GetLastError());
    int result = applyInf(inf, section, path.substr(0, slash).c_str());
    SetupCloseInfFile(inf);
    return result;
}
