/*===========================================================================
  win32_fileshim.c -- the Win32 file-system services ExKernel's Side-by-Side
                      layer uses, emulated on Linux over a directory tree that
                      stands in for the Windows drives.

  Host-test only; never part of a Windows build. A Windows path "X:\a\b" maps
  to "<root>/X/a/b", where <root> is the directory the suite sets with
  HostSetWindowsRoot(). Windows file names are case-insensitive, so every path
  component is matched case-insensitively against the real directory listing
  (the fixtures can therefore be written in any case, and the code under test
  must not depend on case). The Windows directory is configurable
  (HostSetWindowsDirectory) so the suite can prove the layer derives it from
  the system rather than assuming C:\WINNT.

  Handles: files, file mappings and find searches are small heap objects with a
  type tag; CloseHandle/FindClose release them. Views are mmap(2)ed read-only.
===========================================================================*/
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "excore.h"

void SetLastError(DWORD error);

#define HOST_ERROR_FILE_NOT_FOUND   2u
#define HOST_ERROR_NO_MORE_FILES    18u
#define HOST_INVALID_HANDLE         ((HANDLE)(LONG_PTR)-1)
#define HOST_ATTRIBUTE_DIRECTORY    0x10u
#define HOST_ATTRIBUTE_NORMAL       0x80u

static char  g_windowsRoot[1024];
static WCHAR g_windowsDirectory[260] = { 'C',':','\\','W','I','N','N','T', 0 };

void HostSetWindowsRoot(const char *root)
{
    snprintf(g_windowsRoot, sizeof(g_windowsRoot), "%s", root);
}

void HostSetWindowsDirectory(const char *windowsDirectory)
{
    size_t i;
    for (i = 0; windowsDirectory[i] != 0 && i < 259; i++) g_windowsDirectory[i] = (WCHAR)windowsDirectory[i];
    g_windowsDirectory[i] = 0;
}

/*---------------------------------------------------------------------------
  Path translation.
---------------------------------------------------------------------------*/
static void HostWideToUtf8(const WCHAR *wide, char *out, size_t capacity)
{
    size_t i = 0;
    for (; *wide != 0 && i + 1 < capacity; wide++) out[i++] = (*wide < 0x80) ? (char)*wide : '?';
    out[i] = 0;
}

/* Find `component` in the host directory `directory` case-insensitively;
   append the real name to `directory` on success. */
static int HostAppendComponent(char *directory, size_t capacity, const char *component)
{
    DIR *listing = opendir(directory);
    struct dirent *entry;
    if (listing == NULL) return 0;
    while ((entry = readdir(listing)) != NULL) {
        if (strcasecmp(entry->d_name, component) == 0) {
            size_t used = strlen(directory);
            snprintf(directory + used, capacity - used, "/%s", entry->d_name);
            closedir(listing);
            return 1;
        }
    }
    closedir(listing);
    return 0;
}

/* Translate "X:\a\b" (or "\??\X:\a\b") into an existing host path. With
   `allowMissingLast`, the final component may be absent (returned as typed). */
static int HostTranslate(const WCHAR *windowsPath, char *hostPath, size_t capacity, int allowMissingLast)
{
    char path[1024], *cursor, *component;
    HostWideToUtf8(windowsPath, path, sizeof(path));
    cursor = path;
    if (strncmp(cursor, "\\??\\", 4) == 0) cursor += 4;
    if (!((cursor[0] >= 'A' && cursor[0] <= 'Z') || (cursor[0] >= 'a' && cursor[0] <= 'z')) || cursor[1] != ':')
        return 0;                                  /* only absolute drive paths */
    snprintf(hostPath, capacity, "%s/%c", g_windowsRoot, (cursor[0] >= 'a') ? cursor[0] - 32 : cursor[0]);
    cursor += 2;
    for (component = strtok(cursor, "\\/"); component != NULL; component = strtok(NULL, "\\/")) {
        if (strcmp(component, ".") == 0) continue;
        if (!HostAppendComponent(hostPath, capacity, component)) {
            char *next = strtok(NULL, "\\/");
            if (allowMissingLast && next == NULL) {
                size_t used = strlen(hostPath);
                snprintf(hostPath + used, capacity - used, "/%s", component);
                return 1;
            }
            return 0;
        }
    }
    return 1;
}

/*---------------------------------------------------------------------------
  Handles.
---------------------------------------------------------------------------*/
enum { HOST_FILE = 1, HOST_MAPPING = 2, HOST_FIND = 3 };
typedef struct {
    int    type;
    int    descriptor;
    size_t size;
    char **names;          /* find: matching entry names            */
    int   *isDirectory;
    int    count, next;
} HOST_HANDLE;

HANDLE CreateFileW(LPCWSTR name, DWORD access, DWORD share, PVOID security, DWORD disposition,
                   DWORD flags, HANDLE templateFile)
{
    char hostPath[1024];
    HOST_HANDLE *handle;
    struct stat info;
    int descriptor;
    (void)access; (void)share; (void)security; (void)disposition; (void)flags; (void)templateFile;
    if (!HostTranslate(name, hostPath, sizeof(hostPath), 0) || stat(hostPath, &info) != 0 || S_ISDIR(info.st_mode)) {
        SetLastError(HOST_ERROR_FILE_NOT_FOUND);
        return HOST_INVALID_HANDLE;
    }
    descriptor = open(hostPath, O_RDONLY);
    if (descriptor < 0) { SetLastError(HOST_ERROR_FILE_NOT_FOUND); return HOST_INVALID_HANDLE; }
    handle = (HOST_HANDLE *)calloc(1, sizeof(HOST_HANDLE));
    handle->type = HOST_FILE;
    handle->descriptor = descriptor;
    handle->size = (size_t)info.st_size;
    return (HANDLE)handle;
}

DWORD GetFileSize(HANDLE file, PDWORD high)
{
    HOST_HANDLE *handle = (HOST_HANDLE *)file;
    if (high != NULL) *high = 0;
    return (handle != NULL && handle->type == HOST_FILE) ? (DWORD)handle->size : 0xFFFFFFFFu;
}

BOOL ReadFile(HANDLE file, PVOID buffer, DWORD bytes, PDWORD bytesRead, PVOID overlapped)
{
    HOST_HANDLE *handle = (HOST_HANDLE *)file;
    ssize_t got;
    (void)overlapped;
    if (handle == NULL || handle->type != HOST_FILE) return FALSE;
    got = read(handle->descriptor, buffer, bytes);
    if (got < 0) return FALSE;
    if (bytesRead != NULL) *bytesRead = (DWORD)got;
    return TRUE;
}

/* (From the beginning alone, as the modules under test use it.) */
DWORD SetFilePointer(HANDLE file, LONG distance, LONG *distanceHigh, DWORD method)
{
    HOST_HANDLE *handle = (HOST_HANDLE *)file;
    if (handle == NULL || handle->type != HOST_FILE || method != 0) return 0xFFFFFFFFu;
    (void)distanceHigh;
    return (DWORD)lseek(handle->descriptor, (off_t)(DWORD)distance, SEEK_SET);
}

BOOL CloseHandle(HANDLE object)
{
    HOST_HANDLE *handle = (HOST_HANDLE *)object;
    if (handle == NULL || handle == HOST_INVALID_HANDLE) return FALSE;
    if (handle->type == HOST_FILE || handle->type == HOST_MAPPING) close(handle->descriptor);
    free(handle);
    return TRUE;
}

DWORD GetFileAttributesW(LPCWSTR name)
{
    char hostPath[1024];
    struct stat info;
    if (!HostTranslate(name, hostPath, sizeof(hostPath), 0) || stat(hostPath, &info) != 0) {
        SetLastError(HOST_ERROR_FILE_NOT_FOUND);
        return 0xFFFFFFFFu;
    }
    return S_ISDIR(info.st_mode) ? HOST_ATTRIBUTE_DIRECTORY : HOST_ATTRIBUTE_NORMAL;
}

UINT GetWindowsDirectoryW(LPWSTR buffer, UINT size)
{
    UINT length = 0, i;
    while (g_windowsDirectory[length] != 0) length++;
    if (length + 1 > size) return length + 1;
    for (i = 0; i <= length; i++) buffer[i] = g_windowsDirectory[i];
    return length;
}

/* The shared Windows directory: the same folder on the emulated machine (no
   Terminal Services per-user Windows folders here). */
UINT GetSystemWindowsDirectoryW(LPWSTR buffer, UINT size)
{
    return GetWindowsDirectoryW(buffer, size);
}

UINT GetSystemDirectoryW(LPWSTR buffer, UINT size)
{
    static const WCHAR kSystem32[] = { '\\','s','y','s','t','e','m','3','2', 0 };
    UINT length = GetWindowsDirectoryW(buffer, size), i;
    if (length == 0 || length + 10 > size) return length + 10;
    for (i = 0; i < 10; i++) buffer[length + i] = kSystem32[i];
    return length + 9;
}

/*---------------------------------------------------------------------------
  File mappings and views (read-only).
---------------------------------------------------------------------------*/
typedef struct { const void *address; size_t size; } HOST_VIEW;
static HOST_VIEW g_views[64];

HANDLE CreateFileMappingW(HANDLE file, PVOID security, DWORD protect, DWORD sizeHigh, DWORD sizeLow, LPCWSTR name)
{
    HOST_HANDLE *source = (HOST_HANDLE *)file, *mapping;
    (void)security; (void)protect; (void)sizeHigh; (void)sizeLow; (void)name;
    if (source == NULL || source->type != HOST_FILE || source->size == 0) return NULL;
    mapping = (HOST_HANDLE *)calloc(1, sizeof(HOST_HANDLE));
    mapping->type = HOST_MAPPING;
    mapping->descriptor = dup(source->descriptor);
    mapping->size = source->size;
    return (HANDLE)mapping;
}

PVOID MapViewOfFile(HANDLE mappingHandle, DWORD access, DWORD offsetHigh, DWORD offsetLow, SIZE_T bytes)
{
    HOST_HANDLE *mapping = (HOST_HANDLE *)mappingHandle;
    void *view;
    int i;
    (void)access; (void)offsetHigh; (void)offsetLow; (void)bytes;
    if (mapping == NULL || mapping->type != HOST_MAPPING) return NULL;
    view = mmap(NULL, mapping->size, PROT_READ, MAP_PRIVATE, mapping->descriptor, 0);
    if (view == MAP_FAILED) return NULL;
    for (i = 0; i < 64; i++)
        if (g_views[i].address == NULL) { g_views[i].address = view; g_views[i].size = mapping->size; break; }
    return view;
}

BOOL UnmapViewOfFile(PVOID view)
{
    int i;
    for (i = 0; i < 64; i++)
        if (g_views[i].address == view) {
            munmap((void *)g_views[i].address, g_views[i].size);
            g_views[i].address = NULL;
            return TRUE;
        }
    return FALSE;
}

/*---------------------------------------------------------------------------
  Directory searches: FindFirstFileW / FindNextFileW / FindClose, with '*'
  and '?' wildcards matched case-insensitively, as on Windows.
---------------------------------------------------------------------------*/
typedef struct {
    DWORD dwFileAttributes;
    DWORD times[6];
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR cFileName[260];
    WCHAR cAlternateFileName[14];
} HOST_FIND_DATA;

static int HostWildcardMatch(const char *mask, const char *name)
{
    if (*mask == 0) return *name == 0;
    if (*mask == '*') return HostWildcardMatch(mask + 1, name) || (*name != 0 && HostWildcardMatch(mask, name + 1));
    if (*name == 0) return 0;
    if (*mask == '?' || (char)((*mask >= 'A' && *mask <= 'Z') ? *mask + 32 : *mask) ==
                        (char)((*name >= 'A' && *name <= 'Z') ? *name + 32 : *name))
        return HostWildcardMatch(mask + 1, name + 1);
    return 0;
}

static void HostFillFindData(HOST_HANDLE *search, HOST_FIND_DATA *data)
{
    int i;
    memset(data, 0, sizeof(*data));
    data->dwFileAttributes = search->isDirectory[search->next] ? HOST_ATTRIBUTE_DIRECTORY : HOST_ATTRIBUTE_NORMAL;
    for (i = 0; search->names[search->next][i] != 0 && i < 259; i++)
        data->cFileName[i] = (WCHAR)(unsigned char)search->names[search->next][i];
    search->next++;
}

HANDLE FindFirstFileW(LPCWSTR pattern, PVOID findData)
{
    WCHAR directoryPart[1024];
    char hostDirectory[1024], mask[260], entryPath[1300];
    const WCHAR *lastSeparator = NULL, *at;
    HOST_HANDLE *search;
    DIR *listing;
    struct dirent *entry;
    size_t length;

    for (at = pattern; *at != 0; at++) if (*at == '\\' || *at == '/') lastSeparator = at;
    if (lastSeparator == NULL) { SetLastError(HOST_ERROR_FILE_NOT_FOUND); return HOST_INVALID_HANDLE; }
    length = (size_t)(lastSeparator - pattern);
    memcpy(directoryPart, pattern, length * sizeof(WCHAR));
    directoryPart[length] = 0;
    HostWideToUtf8(lastSeparator + 1, mask, sizeof(mask));
    if (!HostTranslate(directoryPart, hostDirectory, sizeof(hostDirectory), 0) ||
        (listing = opendir(hostDirectory)) == NULL) {
        SetLastError(HOST_ERROR_FILE_NOT_FOUND);
        return HOST_INVALID_HANDLE;
    }
    search = (HOST_HANDLE *)calloc(1, sizeof(HOST_HANDLE));
    search->type = HOST_FIND;
    while ((entry = readdir(listing)) != NULL) {
        struct stat info;
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) continue;
        if (!HostWildcardMatch(mask, entry->d_name)) continue;
        snprintf(entryPath, sizeof(entryPath), "%s/%s", hostDirectory, entry->d_name);
        search->names = (char **)realloc(search->names, (search->count + 1) * sizeof(char *));
        search->isDirectory = (int *)realloc(search->isDirectory, (search->count + 1) * sizeof(int));
        search->names[search->count] = strdup(entry->d_name);
        search->isDirectory[search->count] = (stat(entryPath, &info) == 0 && S_ISDIR(info.st_mode));
        search->count++;
    }
    closedir(listing);
    if (search->count == 0) {
        free(search);
        SetLastError(HOST_ERROR_FILE_NOT_FOUND);
        return HOST_INVALID_HANDLE;
    }
    HostFillFindData(search, (HOST_FIND_DATA *)findData);
    return (HANDLE)search;
}

BOOL FindNextFileW(HANDLE find, PVOID findData)
{
    HOST_HANDLE *search = (HOST_HANDLE *)find;
    if (search == NULL || search->type != HOST_FIND || search->next >= search->count) {
        SetLastError(HOST_ERROR_NO_MORE_FILES);
        return FALSE;
    }
    HostFillFindData(search, (HOST_FIND_DATA *)findData);
    return TRUE;
}

BOOL FindClose(HANDLE find)
{
    HOST_HANDLE *search = (HOST_HANDLE *)find;
    int i;
    if (search == NULL || search->type != HOST_FIND) return FALSE;
    for (i = 0; i < search->count; i++) free(search->names[i]);
    free(search->names);
    free(search->isDirectory);
    free(search);
    return TRUE;
}

/*---------------------------------------------------------------------------
  SearchPathW over an explicit ';'-separated path, as the loader searches.
---------------------------------------------------------------------------*/
DWORD SearchPathW(LPCWSTR path, LPCWSTR fileName, LPCWSTR extension, DWORD bufferLength, LPWSTR buffer,
                  LPWSTR *filePart)
{
    WCHAR candidate[1024];
    int hasExtension = 0;
    const WCHAR *at, *element = path;
    for (at = fileName; *at != 0; at++) if (*at == '.') hasExtension = 1;
    while (element != NULL && *element != 0) {
        const WCHAR *end = element;
        size_t length = 0, i;
        while (*end != 0 && *end != ';') end++;
        for (i = 0; element + i < end && length < 900; i++) candidate[length++] = element[i];
        if (length != 0 && candidate[length - 1] != '\\') candidate[length++] = '\\';
        for (i = 0; fileName[i] != 0 && length < 1000; i++) candidate[length++] = fileName[i];
        if (!hasExtension && extension != NULL)
            for (i = 0; extension[i] != 0 && length < 1020; i++) candidate[length++] = extension[i];
        candidate[length] = 0;
        if (GetFileAttributesW(candidate) == HOST_ATTRIBUTE_NORMAL) {
            if (length + 1 > bufferLength) return (DWORD)(length + 1);
            memcpy(buffer, candidate, (length + 1) * sizeof(WCHAR));
            if (filePart != NULL) *filePart = NULL;
            return (DWORD)length;
        }
        element = (*end == ';') ? end + 1 : NULL;
    }
    SetLastError(HOST_ERROR_FILE_NOT_FOUND);
    return 0;
}

/*---------------------------------------------------------------------------
  Module resources (only CreateActCtx with ACTCTX_FLAG_HMODULE_VALID reads a
  loaded module's resources; no module is loaded in a host test).
---------------------------------------------------------------------------*/
HANDLE FindResourceW(HMODULE module, LPCWSTR name, LPCWSTR type) { (void)module; (void)name; (void)type; return NULL; }
HANDLE LoadResource(HMODULE module, HANDLE resource) { (void)module; (void)resource; return NULL; }
PVOID  LockResource(HANDLE resourceData) { (void)resourceData; return NULL; }
DWORD  SizeofResource(HMODULE module, HANDLE resource) { (void)module; (void)resource; return 0; }
