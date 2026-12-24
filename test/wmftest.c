/*===========================================================================
  wmftest.c -- WMFTEST.EXE: the Windows Media Format runtime Windows XP SP3
               carries (wmvcore.dll, its codecs and its DRM client), as the
               ExWrapper installer puts it on Windows 2000 from the user's
               own XP SP3 media (tools/xp_system_payload.py, Section 10c of
               modules/exsetupgui/exwrapsetup.c).

  WHY
  ---
  Windows 2000 has no Windows Media Format runtime: no wmvcore.dll, no
  Windows Media Audio/Video codecs as DirectX Media Objects, no DMO runtime
  (msdmo.dll), and a Windows Media DRM client of the Windows Media Player 6.4
  era (drmclien.dll 1.1) that lacks what wmvcore.dll imports. Every program
  that reads or writes Windows Media files through the Format SDK -- After
  Effects CS4's Windows Media importer (WMImport.AEX), Adobe Media Encoder's
  WMV exporter, Movie Maker-era editors, games with WMV cut-scenes -- finds
  nothing there. Windows XP sets the runtime up with wmfsdk.inf: it copies
  the files and registers the codecs (their own DllRegisterServer, which
  calls msdmo!DMORegister) and the format SDK's lists of codecs.

  WHAT IS TESTED
  --------------
  A round trip through the runtime with nothing but its own parts: a two
  second clip -- a 320x240 picture that is red for one second and blue for
  the next, and a 1 kHz tone -- is written with the Format SDK's writer to a
  Windows Media file (the system profile "Windows Media Video 8 for Local
  Area Network (256 Kbps)": Windows Media Video 8 and Windows Media Audio 8,
  so the encoder DMOs are found through their registration), then read back
  with its synchronous reader (the decoder DMOs, likewise) as RGB pictures
  and PCM sound. One report line per check, "WMFTEST: ...":
    runtime        wmvcore.dll loads, and exports WMCreateProfileManager,
                   WMCreateWriter and WMCreateSyncReader;
    drm-client     the DRM client loaded with it is Windows XP's (it
                   exports InitAppCerts, which drmclien.dll 1.1 lacks);
    profile        the system profile loads by its GUID, with 2 streams;
    writer         the writer takes the profile and the output file name;
    inputs         it has an audio and a video input, and accepts RGB24
                   pictures of the stream's size and 16-bit PCM sound;
    write          60 pictures and 2 seconds of sound are written, and the
                   file is there;
    reader         the synchronous reader opens the file: 2 outputs, the
                   video one set to deliver RGB24;
    read-video     about 60 pictures come back (55 or more);
    picture-red    the middle of an early picture is clearly red;
    picture-blue   the middle of a late picture is clearly blue;
    read-audio     about 2 seconds of sound come back (1.8 s or more), and it
                   is not silent (its mean level is high).
  The clip goes into the TEMP folder and is deleted at the end.
  Output: console + COM1 (the acceptance run reads the serial log).
  Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"

#define REPORT_PREFIX               "WMFTEST: "
#define SERIAL_LINE_CAPACITY        240
#define SERIAL_OPEN_ATTEMPTS        25
#define SERIAL_RETRY_DELAY_MS       4
#define GENERIC_READ_ACCESS         0x80000000UL
#define GENERIC_WRITE_ACCESS        0x40000000UL
#define OPEN_EXISTING_DISPOSITION   3UL
#define FILE_SHARE_READ_FLAG        0x00000001UL

/* The clip: what the system profile's streams carry (its video stream is
   320x240 at 30 pictures a second; its audio codec takes 32 kHz stereo). */
#define CLIP_WIDTH                  320
#define CLIP_HEIGHT                 240
#define CLIP_BYTES_PER_PIXEL        3                      /* RGB24 */
#define CLIP_PICTURE_BYTES          (CLIP_WIDTH * CLIP_HEIGHT * CLIP_BYTES_PER_PIXEL)
#define CLIP_PICTURE_COUNT          60                     /* two seconds */
#define CLIP_PICTURE_DURATION       333333ULL              /* 100-ns units: 1/30 s */
#define CLIP_AUDIO_RATE             32000
#define CLIP_AUDIO_CHANNELS         2
#define CLIP_AUDIO_BITS             16
#define CLIP_AUDIO_CHUNK_SAMPLES    3200                   /* 100 ms per chunk */
#define CLIP_AUDIO_CHUNK_COUNT      20                     /* two seconds */
#define CLIP_AUDIO_CHUNK_DURATION   1000000ULL             /* 100-ns units: 100 ms */
#define CLIP_TONE_PERIOD_SAMPLES    32                     /* 32 kHz / 1 kHz */
#define CLIP_TONE_AMPLITUDE         12000                  /* of 32767 */

/* The colours of the two halves of the clip, and what "clearly" that colour
   means for a decoded picture (the codec is lossy). */
#define RED_PICTURE_R               210
#define RED_PICTURE_G               30
#define RED_PICTURE_B               30
#define BLUE_PICTURE_R              30
#define BLUE_PICTURE_G              30
#define BLUE_PICTURE_B              210
#define COLOUR_DOMINANCE_MARGIN     80     /* the colour beats the other two by this much */
#define MOVING_BLOCK_SIZE           32     /* the white block that makes each picture new */
#define MOVING_BLOCK_STEP           4      /* pixels it moves per picture                 */
#define EARLY_PICTURE_INDEX         10     /* well inside the red second            */
#define LATE_PICTURE_INDEX          50     /* well inside the blue second           */
#define MINIMUM_PICTURES_BACK       55
#define MINIMUM_SAMPLE_FRAMES_BACK  ((CLIP_AUDIO_RATE * 18) / 10)  /* 1.8 seconds  */
#define MINIMUM_MEAN_LEVEL          1500   /* mean |sample| of the tone after the codec */
#define LEVEL_SUM_SCALE             16     /* the level sum keeps 1/16 of each |sample|, so
                                              two seconds of 32-bit sums cannot overflow
                                              (and no 64-bit division is needed)          */

/* Windows Media Format SDK's codes this test looks for. */
#define NS_E_NO_MORE_SAMPLES        ((HRESULT)0xC00D0BCFL)
#define WAVE_FORMAT_PCM_TAG         1
#define BI_RGB_COMPRESSION          0

typedef LONG HRESULT;
typedef ULONGLONG QWORD;

typedef struct TEST_GUID {
    DWORD Data1;
    WORD  Data2, Data3;
    BYTE  Data4[8];
} TEST_GUID;

/* The system profile, by the GUID Windows XP's wmvcore.dll gives it
   (WMProfile_V80_256Video of the Format SDK's wmsysprf.h). */
static const TEST_GUID kProfileWmv8Lan256 =
    { 0xBBC75500, 0x33D2, 0x4466, { 0xB8, 0x6B, 0x12, 0x2B, 0x20, 0x1C, 0xC9, 0xAE } };
/* DirectShow's media type GUIDs, which the Format SDK uses as they are. */
static const TEST_GUID kMediaTypeVideo =
    { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const TEST_GUID kMediaTypeAudio =
    { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const TEST_GUID kMediaSubtypeRgb24 =
    { 0xE436EB7D, 0x524F, 0x11CE, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const TEST_GUID kMediaSubtypePcm =
    { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const TEST_GUID kFormatVideoInfo =
    { 0x05589F80, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };
static const TEST_GUID kFormatWaveFormatEx =
    { 0x05589F81, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };

/* WM_MEDIA_TYPE (= DirectShow's AM_MEDIA_TYPE) and the two format blocks. */
typedef struct TEST_WM_MEDIA_TYPE {
    TEST_GUID majortype, subtype;
    BOOL      bFixedSizeSamples, bTemporalCompression;
    ULONG     lSampleSize;
    TEST_GUID formattype;
    void     *pUnk;
    ULONG     cbFormat;
    BYTE     *pbFormat;
} TEST_WM_MEDIA_TYPE;

typedef struct TEST_RECT { LONG left, top, right, bottom; } TEST_RECT;
typedef struct TEST_BITMAPINFOHEADER {
    DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount;
    DWORD biCompression, biSizeImage; LONG biXPelsPerMeter, biYPelsPerMeter;
    DWORD biClrUsed, biClrImportant;
} TEST_BITMAPINFOHEADER;
typedef struct TEST_VIDEOINFOHEADER {
    TEST_RECT rcSource, rcTarget;
    DWORD     dwBitRate, dwBitErrorRate;
    LONGLONG  AvgTimePerFrame;
    TEST_BITMAPINFOHEADER bmiHeader;
} TEST_VIDEOINFOHEADER;
#pragma pack(push, 2)
typedef struct TEST_WAVEFORMATEX {
    WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize;
} TEST_WAVEFORMATEX;
#pragma pack(pop)

/*---------------------------------------------------------------------------
  The Format SDK's interfaces this test calls, in their vtable order
  (wmsdkidl.idl). Only the methods used are typed; the others are slots.
---------------------------------------------------------------------------*/
typedef struct INSS_BUFFER INSS_BUFFER;
typedef struct INSS_BUFFER_VTABLE {
    HRESULT (WINAPI *QueryInterface)(INSS_BUFFER *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(INSS_BUFFER *);
    ULONG   (WINAPI *Release)(INSS_BUFFER *);
    HRESULT (WINAPI *GetLength)(INSS_BUFFER *, DWORD *length);
    HRESULT (WINAPI *SetLength)(INSS_BUFFER *, DWORD length);
    HRESULT (WINAPI *GetMaxLength)(INSS_BUFFER *, DWORD *length);
    HRESULT (WINAPI *GetBuffer)(INSS_BUFFER *, BYTE **buffer);
    HRESULT (WINAPI *GetBufferAndLength)(INSS_BUFFER *, BYTE **buffer, DWORD *length);
} INSS_BUFFER_VTABLE;
struct INSS_BUFFER { const INSS_BUFFER_VTABLE *Vtbl; };

/* IWMInputMediaProps and IWMOutputMediaProps: IWMMediaProps's three methods
   first, then two name queries of their own. */
typedef struct WM_MEDIA_PROPS WM_MEDIA_PROPS;
typedef struct WM_MEDIA_PROPS_VTABLE {
    HRESULT (WINAPI *QueryInterface)(WM_MEDIA_PROPS *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(WM_MEDIA_PROPS *);
    ULONG   (WINAPI *Release)(WM_MEDIA_PROPS *);
    HRESULT (WINAPI *GetType)(WM_MEDIA_PROPS *, TEST_GUID *majorType);
    HRESULT (WINAPI *GetMediaType)(WM_MEDIA_PROPS *, TEST_WM_MEDIA_TYPE *type, DWORD *typeBytes);
    HRESULT (WINAPI *SetMediaType)(WM_MEDIA_PROPS *, TEST_WM_MEDIA_TYPE *type);
    void    *NameQuerySlots[2];
} WM_MEDIA_PROPS_VTABLE;
struct WM_MEDIA_PROPS { const WM_MEDIA_PROPS_VTABLE *Vtbl; };

typedef struct WM_PROFILE WM_PROFILE;
typedef struct WM_PROFILE_VTABLE {
    HRESULT (WINAPI *QueryInterface)(WM_PROFILE *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(WM_PROFILE *);
    ULONG   (WINAPI *Release)(WM_PROFILE *);
    void    *GetVersion, *GetName, *SetName, *GetDescription, *SetDescription;
    HRESULT (WINAPI *GetStreamCount)(WM_PROFILE *, DWORD *count);
    /* GetStream, GetStreamByNumber, ... -- not used */
} WM_PROFILE_VTABLE;
struct WM_PROFILE { const WM_PROFILE_VTABLE *Vtbl; };

typedef struct WM_PROFILE_MANAGER WM_PROFILE_MANAGER;
typedef struct WM_PROFILE_MANAGER_VTABLE {
    HRESULT (WINAPI *QueryInterface)(WM_PROFILE_MANAGER *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(WM_PROFILE_MANAGER *);
    ULONG   (WINAPI *Release)(WM_PROFILE_MANAGER *);
    void    *CreateEmptyProfile;
    HRESULT (WINAPI *LoadProfileByID)(WM_PROFILE_MANAGER *, const TEST_GUID *profileId, WM_PROFILE **profile);
    /* LoadProfileByData, SaveProfile, GetSystemProfileCount, LoadSystemProfile -- not used */
} WM_PROFILE_MANAGER_VTABLE;
struct WM_PROFILE_MANAGER { const WM_PROFILE_MANAGER_VTABLE *Vtbl; };

typedef struct WM_WRITER WM_WRITER;
typedef struct WM_WRITER_VTABLE {
    HRESULT (WINAPI *QueryInterface)(WM_WRITER *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(WM_WRITER *);
    ULONG   (WINAPI *Release)(WM_WRITER *);
    HRESULT (WINAPI *SetProfileByID)(WM_WRITER *, const TEST_GUID *profileId);
    HRESULT (WINAPI *SetProfile)(WM_WRITER *, WM_PROFILE *profile);
    HRESULT (WINAPI *SetOutputFilename)(WM_WRITER *, const WCHAR *fileName);
    HRESULT (WINAPI *GetInputCount)(WM_WRITER *, DWORD *count);
    HRESULT (WINAPI *GetInputProps)(WM_WRITER *, DWORD input, WM_MEDIA_PROPS **props);
    HRESULT (WINAPI *SetInputProps)(WM_WRITER *, DWORD input, WM_MEDIA_PROPS *props);
    HRESULT (WINAPI *GetInputFormatCount)(WM_WRITER *, DWORD input, DWORD *count);
    HRESULT (WINAPI *GetInputFormat)(WM_WRITER *, DWORD input, DWORD format, WM_MEDIA_PROPS **props);
    HRESULT (WINAPI *BeginWriting)(WM_WRITER *);
    HRESULT (WINAPI *EndWriting)(WM_WRITER *);
    HRESULT (WINAPI *AllocateSample)(WM_WRITER *, DWORD bytes, INSS_BUFFER **sample);
    HRESULT (WINAPI *WriteSample)(WM_WRITER *, DWORD input, QWORD sampleTime, DWORD flags, INSS_BUFFER *sample);
    HRESULT (WINAPI *Flush)(WM_WRITER *);
} WM_WRITER_VTABLE;
struct WM_WRITER { const WM_WRITER_VTABLE *Vtbl; };

typedef struct WM_SYNC_READER WM_SYNC_READER;
typedef struct WM_SYNC_READER_VTABLE {
    HRESULT (WINAPI *QueryInterface)(WM_SYNC_READER *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(WM_SYNC_READER *);
    ULONG   (WINAPI *Release)(WM_SYNC_READER *);
    HRESULT (WINAPI *Open)(WM_SYNC_READER *, const WCHAR *fileName);
    HRESULT (WINAPI *Close)(WM_SYNC_READER *);
    void    *SetRange, *SetRangeByFrame;
    HRESULT (WINAPI *GetNextSample)(WM_SYNC_READER *, WORD streamNumber, INSS_BUFFER **sample, QWORD *sampleTime,
                                    QWORD *duration, DWORD *flags, DWORD *outputNumber, WORD *sampleStream);
    void    *SetStreamsSelected, *GetStreamSelected, *SetReadStreamSamples, *GetReadStreamSamples;
    void    *GetOutputSetting, *SetOutputSetting;
    HRESULT (WINAPI *GetOutputCount)(WM_SYNC_READER *, DWORD *count);
    HRESULT (WINAPI *GetOutputProps)(WM_SYNC_READER *, DWORD output, WM_MEDIA_PROPS **props);
    HRESULT (WINAPI *SetOutputProps)(WM_SYNC_READER *, DWORD output, WM_MEDIA_PROPS *props);
    HRESULT (WINAPI *GetOutputFormatCount)(WM_SYNC_READER *, DWORD output, DWORD *count);
    HRESULT (WINAPI *GetOutputFormat)(WM_SYNC_READER *, DWORD output, DWORD format, WM_MEDIA_PROPS **props);
    /* GetOutputNumberForStream, ... OpenStream -- not used */
} WM_SYNC_READER_VTABLE;
struct WM_SYNC_READER { const WM_SYNC_READER_VTABLE *Vtbl; };

typedef HRESULT (WINAPI *PFN_WMCreateProfileManager)(WM_PROFILE_MANAGER **manager);
typedef HRESULT (WINAPI *PFN_WMCreateWriter)(void *certificate, WM_WRITER **writer);
typedef HRESULT (WINAPI *PFN_WMCreateSyncReader)(void *certificate, DWORD rights, WM_SYNC_READER **reader);

__declspec(dllimport) HMODULE WINAPI LoadLibraryW(const WCHAR *);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(const WCHAR *);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, const char *);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, WCHAR *, DWORD);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, WCHAR *);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(const WCHAR *);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(const WCHAR *, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE, DWORD *);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, PVOID);
__declspec(dllimport) void    WINAPI Sleep(DWORD);
__declspec(dllimport) void    WINAPI ExitProcess(UINT);
__declspec(dllimport) HRESULT WINAPI CoInitialize(PVOID reserved);
__declspec(dllimport) void    WINAPI CoUninitialize(void);

static ULONG g_passed, g_failed;

/*---------------------------------------------------------------------------
  Output: each line goes to the console and, whole, to COM1 -- the serial log
  is how the acceptance run reads the report. COM1 is opened per line (other
  programs of the run write to it between our lines) and retried briefly
  while another writer holds it.
---------------------------------------------------------------------------*/
static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_ACCESS, 0, NULL, OPEN_EXISTING_DISPOSITION, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Print(const char *text)
{
    DWORD length = 0, written, index;
    while (text[length]) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (index = 0; index < length; index++) {
        g_serialLine[g_serialLineLength++] = text[index];
        if (text[index] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

/* Text helpers without the C runtime. */
static char *AppendText(char *to, const char *text)
{
    while (*text) *to++ = *text++;
    *to = 0;
    return to;
}

static char *AppendHex(char *to, ULONG value)
{
    static const char kHexDigits[] = "0123456789ABCDEF";
    int shift;
    to = AppendText(to, "0x");
    for (shift = 28; shift >= 0; shift -= 4) *to++ = kHexDigits[(value >> shift) & 0xF];
    *to = 0;
    return to;
}

static char *AppendDecimal(char *to, ULONG value)
{
    char digits[12];
    int count = 0;
    do { digits[count++] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    while (count > 0) *to++ = digits[--count];
    *to = 0;
    return to;
}

/* A path for the report: characters outside ASCII become '?' (the report is
   read as bytes from the serial log). */
static char *AppendPath(char *to, const WCHAR *path, ULONG capacity)
{
    ULONG index;
    for (index = 0; path[index] && index + 1 < capacity; index++)
        *to++ = path[index] < 0x80 ? (char)path[index] : '?';
    *to = 0;
    return to;
}

/* One report line: "WMFTEST: PASS|FAIL|INFO <check> <detail>". */
static void Report(const char *verdict, const char *check, const char *detail)
{
    char line[SERIAL_LINE_CAPACITY], *end = line;
    end = AppendText(end, REPORT_PREFIX);
    end = AppendText(end, verdict);
    end = AppendText(end, " ");
    end = AppendText(end, check);
    if (detail != NULL && detail[0]) {
        end = AppendText(end, " ");
        end = AppendText(end, detail);
    }
    AppendText(end, "\r\n");
    Print(line);
}

static BOOL Check(BOOL passed, const char *check, const char *detail)
{
    if (passed) g_passed++; else g_failed++;
    Report(passed ? "PASS" : "FAIL", check, detail);
    return passed;
}

/* "hr=0x........" for a check's detail. */
static const char *ResultDetail(char *buffer, const char *label, HRESULT result)
{
    char *end = AppendText(buffer, label);
    AppendHex(end, (ULONG)result);
    return buffer;
}

static void PrintResult(void)
{
    char line[80], *end = line;
    end = AppendText(end, REPORT_PREFIX "RESULT pass=");
    end = AppendDecimal(end, g_passed);
    end = AppendText(end, " fail=");
    end = AppendDecimal(end, g_failed);
    AppendText(end, "\r\n");
    Print(line);
}

static BOOL SameGuid(const TEST_GUID *first, const TEST_GUID *second)
{
    const BYTE *a = (const BYTE *)first, *b = (const BYTE *)second;
    ULONG index;
    for (index = 0; index < sizeof(TEST_GUID); index++) if (a[index] != b[index]) return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  Media types. A media props object holds one WM_MEDIA_TYPE with its format
  block right behind it; GetMediaType copies both into the caller's buffer.
---------------------------------------------------------------------------*/
#define MEDIA_TYPE_BUFFER_BYTES 4096
static union { TEST_WM_MEDIA_TYPE type; BYTE bytes[MEDIA_TYPE_BUFFER_BYTES]; ULONGLONG alignment; } g_mediaType;

/* The props' media type into g_mediaType; NULL when it does not fit. */
static TEST_WM_MEDIA_TYPE *ReadMediaType(WM_MEDIA_PROPS *props)
{
    DWORD bytes = 0;
    if (props->Vtbl->GetMediaType(props, NULL, &bytes) < 0 || bytes == 0 || bytes > MEDIA_TYPE_BUFFER_BYTES)
        return NULL;
    if (props->Vtbl->GetMediaType(props, &g_mediaType.type, &bytes) < 0) return NULL;
    return &g_mediaType.type;
}

/* The writer's video input set to RGB24 pictures of the clip's size: the
   input's offered RGB24 format, with the size checked against the stream's. */
static BOOL SetVideoInput(WM_WRITER *writer, DWORD input, char *detail)
{
    DWORD formatCount = 0, format;
    if (writer->Vtbl->GetInputFormatCount(writer, input, &formatCount) < 0) {
        AppendText(detail, "video formats unreadable");
        return FALSE;
    }
    for (format = 0; format < formatCount; format++) {
        WM_MEDIA_PROPS *props = NULL;
        TEST_WM_MEDIA_TYPE *type;
        TEST_VIDEOINFOHEADER *video;
        HRESULT result;
        if (writer->Vtbl->GetInputFormat(writer, input, format, &props) < 0 || props == NULL) continue;
        type = ReadMediaType(props);
        if (type == NULL || !SameGuid(&type->subtype, &kMediaSubtypeRgb24) ||
            !SameGuid(&type->formattype, &kFormatVideoInfo) || type->cbFormat < sizeof(TEST_VIDEOINFOHEADER)) {
            props->Vtbl->Release(props);
            continue;
        }
        /* The offered format names the stream's size; the clip is made for
           the profile's 320x240. */
        video = (TEST_VIDEOINFOHEADER *)type->pbFormat;
        video->bmiHeader.biWidth = CLIP_WIDTH;
        video->bmiHeader.biHeight = CLIP_HEIGHT;
        video->bmiHeader.biBitCount = 24;
        video->bmiHeader.biCompression = BI_RGB_COMPRESSION;
        video->bmiHeader.biSizeImage = CLIP_PICTURE_BYTES;
        video->AvgTimePerFrame = (LONGLONG)CLIP_PICTURE_DURATION;
        type->bFixedSizeSamples = TRUE;
        type->bTemporalCompression = FALSE;
        type->lSampleSize = CLIP_PICTURE_BYTES;
        result = props->Vtbl->SetMediaType(props, type);
        if (result >= 0) result = writer->Vtbl->SetInputProps(writer, input, props);
        props->Vtbl->Release(props);
        if (result < 0) {
            ResultDetail(detail, "video RGB24 refused hr=", result);
            return FALSE;
        }
        return TRUE;
    }
    AppendText(detail, "no RGB24 video input format");
    return FALSE;
}

/* The writer's audio input set to 16-bit stereo PCM, at 32 kHz when it is
   offered (the codec's own rate), else the first such format offered. */
static BOOL SetAudioInput(WM_WRITER *writer, DWORD input, DWORD *chosenRate, char *detail)
{
    DWORD formatCount = 0, format, pass;
    if (writer->Vtbl->GetInputFormatCount(writer, input, &formatCount) < 0) {
        AppendText(detail, "audio formats unreadable");
        return FALSE;
    }
    for (pass = 0; pass < 2; pass++) {
        for (format = 0; format < formatCount; format++) {
            WM_MEDIA_PROPS *props = NULL;
            TEST_WM_MEDIA_TYPE *type;
            TEST_WAVEFORMATEX *wave;
            HRESULT result;
            if (writer->Vtbl->GetInputFormat(writer, input, format, &props) < 0 || props == NULL) continue;
            type = ReadMediaType(props);
            wave = type != NULL && SameGuid(&type->formattype, &kFormatWaveFormatEx) &&
                   type->cbFormat >= 16 ? (TEST_WAVEFORMATEX *)type->pbFormat : NULL;
            if (wave == NULL || !SameGuid(&type->subtype, &kMediaSubtypePcm) ||
                wave->wFormatTag != WAVE_FORMAT_PCM_TAG || wave->nChannels != CLIP_AUDIO_CHANNELS ||
                wave->wBitsPerSample != CLIP_AUDIO_BITS ||
                (pass == 0 && wave->nSamplesPerSec != CLIP_AUDIO_RATE)) {
                props->Vtbl->Release(props);
                continue;
            }
            *chosenRate = wave->nSamplesPerSec;
            result = writer->Vtbl->SetInputProps(writer, input, props);
            props->Vtbl->Release(props);
            if (result < 0) {
                ResultDetail(detail, "audio PCM refused hr=", result);
                return FALSE;
            }
            return TRUE;
        }
    }
    AppendText(detail, "no 16-bit stereo PCM audio input format");
    return FALSE;
}

/*---------------------------------------------------------------------------
  The clip's content.
---------------------------------------------------------------------------*/
/* One picture of the clip: the half's colour, with a white block that moves
   along the bottom rows (RGB24 is stored bottom-up), so that no two pictures
   are the same -- the encoder stores a picture identical to the previous one
   as no picture at all, and the reader then returns none for it. The middle
   of the picture, where the colour is measured, is never covered. */
static void FillPicture(BYTE *picture, ULONG pictureIndex)
{
    BOOL red = pictureIndex < CLIP_PICTURE_COUNT / 2;
    BYTE r = red ? RED_PICTURE_R : BLUE_PICTURE_R, g = red ? RED_PICTURE_G : BLUE_PICTURE_G,
         b = red ? RED_PICTURE_B : BLUE_PICTURE_B;
    ULONG row, column, blockLeft = (pictureIndex * MOVING_BLOCK_STEP) % (CLIP_WIDTH - MOVING_BLOCK_SIZE);
    for (row = 0; row < CLIP_HEIGHT; row++) {
        BYTE *pixel = picture + row * CLIP_WIDTH * CLIP_BYTES_PER_PIXEL;
        for (column = 0; column < CLIP_WIDTH; column++, pixel += CLIP_BYTES_PER_PIXEL) {
            BOOL inBlock = row < MOVING_BLOCK_SIZE && column >= blockLeft && column < blockLeft + MOVING_BLOCK_SIZE;
            pixel[0] = inBlock ? 255 : b;                    /* RGB24 is stored B, G, R */
            pixel[1] = inBlock ? 255 : g;
            pixel[2] = inBlock ? 255 : r;
        }
    }
}

/* A 1 kHz triangle tone (no floating point or C runtime needed), the same in
   both channels; sampleRate samples a second. */
static void FillToneChunk(SHORT *samples, ULONG frameCount, ULONG firstFrame, ULONG sampleRate)
{
    ULONG frame, periodFrames = sampleRate / 1000;
    if (periodFrames < 4) periodFrames = CLIP_TONE_PERIOD_SAMPLES;
    for (frame = 0; frame < frameCount; frame++) {
        ULONG phase = (firstFrame + frame) % periodFrames, half = periodFrames / 2;
        LONG level = phase < half ? (LONG)(phase * 4 * CLIP_TONE_AMPLITUDE / periodFrames) - CLIP_TONE_AMPLITUDE
                                  : CLIP_TONE_AMPLITUDE - (LONG)((phase - half) * 4 * CLIP_TONE_AMPLITUDE / periodFrames);
        samples[frame * 2] = samples[frame * 2 + 1] = (SHORT)level;
    }
}

/*---------------------------------------------------------------------------
  Writing the clip.
---------------------------------------------------------------------------*/
static BOOL WriteClip(PFN_WMCreateProfileManager createProfileManager, PFN_WMCreateWriter createWriter,
                      const WCHAR *clipPath)
{
    WM_PROFILE_MANAGER *manager = NULL;
    WM_PROFILE *profile = NULL;
    WM_WRITER *writer = NULL;
    DWORD streamCount = 0, inputCount = 0, input, videoInput = (DWORD)-1, audioInput = (DWORD)-1;
    DWORD audioRate = CLIP_AUDIO_RATE;
    char detail[160];
    HRESULT result;
    BOOL ok = FALSE, inputsOk;
    ULONG picture, chunk, picturesWritten = 0, chunksWritten = 0;

    detail[0] = 0;
    result = createProfileManager(&manager);
    if (result >= 0) result = manager->Vtbl->LoadProfileByID(manager, &kProfileWmv8Lan256, &profile);
    if (result >= 0) result = profile->Vtbl->GetStreamCount(profile, &streamCount);
    if (result < 0) ResultDetail(detail, "hr=", result);
    else { AppendDecimal(AppendText(detail, "streams="), streamCount); }
    if (!Check(result >= 0 && streamCount == 2, "profile", detail)) goto done;

    result = createWriter(NULL, &writer);
    if (result >= 0) result = writer->Vtbl->SetProfile(writer, profile);
    if (result >= 0) result = writer->Vtbl->SetOutputFilename(writer, clipPath);
    if (!Check(result >= 0, "writer", ResultDetail(detail, "hr=", result))) goto done;

    /* Which input is which: their major types. */
    if (writer->Vtbl->GetInputCount(writer, &inputCount) >= 0) {
        for (input = 0; input < inputCount; input++) {
            WM_MEDIA_PROPS *props = NULL;
            TEST_GUID major;
            if (writer->Vtbl->GetInputProps(writer, input, &props) < 0 || props == NULL) continue;
            if (props->Vtbl->GetType(props, &major) >= 0) {
                if (SameGuid(&major, &kMediaTypeVideo)) videoInput = input;
                if (SameGuid(&major, &kMediaTypeAudio)) audioInput = input;
            }
            props->Vtbl->Release(props);
        }
    }
    detail[0] = 0;
    inputsOk = videoInput != (DWORD)-1 && audioInput != (DWORD)-1;
    if (!inputsOk) AppendDecimal(AppendText(detail, "no audio + video input pair, inputs="), inputCount);
    inputsOk = inputsOk && SetVideoInput(writer, videoInput, detail) &&
               SetAudioInput(writer, audioInput, &audioRate, detail);
    if (inputsOk) AppendDecimal(AppendText(detail, "audio-rate="), audioRate);
    if (!Check(inputsOk, "inputs", detail)) goto done;

    result = writer->Vtbl->BeginWriting(writer);
    if (result < 0) {
        Check(FALSE, "write", ResultDetail(detail, "BeginWriting hr=", result));
        goto done;
    }
    /* Pictures and sound interleaved in time order, as a capture would
       deliver them: each 100 ms of sound, then the pictures inside it. */
    for (chunk = 0, picture = 0; chunk < CLIP_AUDIO_CHUNK_COUNT && result >= 0; chunk++) {
        ULONG chunkFrames = audioRate / 10;                  /* 100 ms */
        QWORD chunkEnd = (QWORD)(chunk + 1) * CLIP_AUDIO_CHUNK_DURATION;
        INSS_BUFFER *sample = NULL;
        BYTE *data = NULL;
        result = writer->Vtbl->AllocateSample(writer, chunkFrames * 4, &sample);
        if (result >= 0) result = sample->Vtbl->GetBuffer(sample, &data);
        if (result >= 0) {
            FillToneChunk((SHORT *)data, chunkFrames, chunk * chunkFrames, audioRate);
            sample->Vtbl->SetLength(sample, chunkFrames * 4);
            result = writer->Vtbl->WriteSample(writer, audioInput, (QWORD)chunk * CLIP_AUDIO_CHUNK_DURATION, 0, sample);
            if (result >= 0) chunksWritten++;
        }
        if (sample != NULL) sample->Vtbl->Release(sample);
        while (result >= 0 && picture < CLIP_PICTURE_COUNT && (QWORD)picture * CLIP_PICTURE_DURATION < chunkEnd) {
            sample = NULL;
            result = writer->Vtbl->AllocateSample(writer, CLIP_PICTURE_BYTES, &sample);
            if (result >= 0) result = sample->Vtbl->GetBuffer(sample, &data);
            if (result >= 0) {
                FillPicture(data, picture);
                sample->Vtbl->SetLength(sample, CLIP_PICTURE_BYTES);
                result = writer->Vtbl->WriteSample(writer, videoInput, (QWORD)picture * CLIP_PICTURE_DURATION, 0,
                                                   sample);
                if (result >= 0) picturesWritten++;
            }
            if (sample != NULL) sample->Vtbl->Release(sample);
            picture++;
        }
    }
    {
        HRESULT endResult = writer->Vtbl->EndWriting(writer);
        if (result >= 0) result = endResult;
    }
    {
        char *end = detail;
        HANDLE file = CreateFileW(clipPath, GENERIC_READ_ACCESS, FILE_SHARE_READ_FLAG, NULL,
                                  OPEN_EXISTING_DISPOSITION, 0, NULL);
        DWORD fileBytes = 0;
        if (file != INVALID_HANDLE_VALUE) { fileBytes = GetFileSize(file, NULL); CloseHandle(file); }
        end = AppendDecimal(AppendText(end, "pictures="), picturesWritten);
        end = AppendDecimal(AppendText(end, " sound-chunks="), chunksWritten);
        end = AppendDecimal(AppendText(end, " file-bytes="), fileBytes);
        if (result < 0) ResultDetail(AppendText(end, " "), "hr=", result);
        ok = Check(result >= 0 && picturesWritten == CLIP_PICTURE_COUNT && chunksWritten == CLIP_AUDIO_CHUNK_COUNT &&
                   fileBytes > 0 && fileBytes != 0xFFFFFFFFUL, "write", detail);
    }

done:
    if (writer != NULL) writer->Vtbl->Release(writer);
    if (profile != NULL) profile->Vtbl->Release(profile);
    if (manager != NULL) manager->Vtbl->Release(manager);
    return ok;
}

/*---------------------------------------------------------------------------
  Reading it back.
---------------------------------------------------------------------------*/

/* The reader's output set to deliver RGB24 pictures (one of the formats the
   video decoder offers). */
static BOOL SetVideoOutputRgb24(WM_SYNC_READER *reader, DWORD output)
{
    DWORD formatCount = 0, format;
    if (reader->Vtbl->GetOutputFormatCount(reader, output, &formatCount) < 0) return FALSE;
    for (format = 0; format < formatCount; format++) {
        WM_MEDIA_PROPS *props = NULL;
        TEST_WM_MEDIA_TYPE *type;
        BOOL set = FALSE;
        if (reader->Vtbl->GetOutputFormat(reader, output, format, &props) < 0 || props == NULL) continue;
        type = ReadMediaType(props);
        if (type != NULL && SameGuid(&type->subtype, &kMediaSubtypeRgb24))
            set = reader->Vtbl->SetOutputProps(reader, output, props) >= 0;
        props->Vtbl->Release(props);
        if (set) return TRUE;
    }
    return FALSE;
}

/* The colour at the middle of a decoded RGB24 picture. */
static void MiddleColour(const BYTE *picture, DWORD pictureBytes, ULONG *r, ULONG *g, ULONG *b)
{
    ULONG rowBytes = (CLIP_WIDTH * 3 + 3) & ~3UL;
    ULONG offset = (CLIP_HEIGHT / 2) * rowBytes + (CLIP_WIDTH / 2) * 3;
    *r = *g = *b = 0;
    if (offset + 3 > pictureBytes) return;
    *b = picture[offset]; *g = picture[offset + 1]; *r = picture[offset + 2];
}

static void ColourDetail(char *detail, ULONG r, ULONG g, ULONG b)
{
    char *end = AppendDecimal(AppendText(detail, "r="), r);
    end = AppendDecimal(AppendText(end, " g="), g);
    AppendDecimal(AppendText(end, " b="), b);
}

static void ReadClip(PFN_WMCreateSyncReader createSyncReader, const WCHAR *clipPath)
{
    WM_SYNC_READER *reader = NULL;
    DWORD outputCount = 0, output, videoOutput = (DWORD)-1, audioOutput = (DWORD)-1;
    char detail[160];
    HRESULT result;
    BOOL videoSet = FALSE;
    ULONG pictures = 0, soundFrames = 0;
    ULONG earlyR = 0, earlyG = 0, earlyB = 0, lateR = 0, lateG = 0, lateB = 0;
    ULONG levelSum = 0;          /* sum of |sample| / LEVEL_SUM_SCALE: fits 32 bits for the clip */

    result = createSyncReader(NULL, 0, &reader);
    if (result >= 0) result = reader->Vtbl->Open(reader, clipPath);
    if (result >= 0) result = reader->Vtbl->GetOutputCount(reader, &outputCount);
    if (result >= 0) {
        for (output = 0; output < outputCount; output++) {
            WM_MEDIA_PROPS *props = NULL;
            TEST_GUID major;
            if (reader->Vtbl->GetOutputProps(reader, output, &props) < 0 || props == NULL) continue;
            if (props->Vtbl->GetType(props, &major) >= 0) {
                if (SameGuid(&major, &kMediaTypeVideo)) videoOutput = output;
                if (SameGuid(&major, &kMediaTypeAudio)) audioOutput = output;
            }
            props->Vtbl->Release(props);
        }
        if (videoOutput != (DWORD)-1) videoSet = SetVideoOutputRgb24(reader, videoOutput);
    }
    if (result < 0) ResultDetail(detail, "hr=", result);
    else {
        char *end = AppendDecimal(AppendText(detail, "outputs="), outputCount);
        AppendText(end, videoSet ? " video=RGB24" : " video-RGB24-refused");
    }
    if (!Check(result >= 0 && outputCount == 2 && videoSet && audioOutput != (DWORD)-1, "reader", detail)) {
        if (reader != NULL) reader->Vtbl->Release(reader);
        return;
    }

    /* Every sample of both streams, in the reader's order. */
    for (;;) {
        INSS_BUFFER *sample = NULL;
        QWORD sampleTime = 0, duration = 0;
        DWORD flags = 0, sampleOutput = 0, length = 0;
        WORD sampleStream = 0;
        BYTE *data = NULL;
        result = reader->Vtbl->GetNextSample(reader, 0, &sample, &sampleTime, &duration, &flags, &sampleOutput,
                                             &sampleStream);
        if (result < 0) break;
        if (sample->Vtbl->GetBufferAndLength(sample, &data, &length) >= 0 && data != NULL) {
            if (sampleOutput == videoOutput) {
                if (pictures == EARLY_PICTURE_INDEX) MiddleColour(data, length, &earlyR, &earlyG, &earlyB);
                if (pictures == LATE_PICTURE_INDEX)  MiddleColour(data, length, &lateR, &lateG, &lateB);
                pictures++;
            } else if (sampleOutput == audioOutput) {
                const SHORT *samples = (const SHORT *)data;
                ULONG count = length / sizeof(SHORT), index;
                for (index = 0; index < count; index++)
                    levelSum += (ULONG)(samples[index] < 0 ? -(LONG)samples[index] : samples[index]) / LEVEL_SUM_SCALE;
                soundFrames += length / (CLIP_AUDIO_CHANNELS * sizeof(SHORT));
            }
        }
        sample->Vtbl->Release(sample);
    }
    reader->Vtbl->Close(reader);
    reader->Vtbl->Release(reader);

    {
        char *end = AppendDecimal(AppendText(detail, "pictures="), pictures);
        if (result != NS_E_NO_MORE_SAMPLES) ResultDetail(AppendText(end, " stopped "), "hr=", result);
        Check(pictures >= MINIMUM_PICTURES_BACK && result == NS_E_NO_MORE_SAMPLES, "read-video", detail);
    }
    ColourDetail(detail, earlyR, earlyG, earlyB);
    Check(earlyR > earlyG + COLOUR_DOMINANCE_MARGIN && earlyR > earlyB + COLOUR_DOMINANCE_MARGIN, "picture-red", detail);
    ColourDetail(detail, lateR, lateG, lateB);
    Check(lateB > lateR + COLOUR_DOMINANCE_MARGIN && lateB > lateG + COLOUR_DOMINANCE_MARGIN, "picture-blue", detail);
    {
        /* The mean level of the samples read (both channels). */
        ULONG sampleCount = soundFrames * CLIP_AUDIO_CHANNELS;
        ULONG meanLevel = sampleCount ? (levelSum / sampleCount) * LEVEL_SUM_SCALE : 0;
        char *end = AppendDecimal(AppendText(detail, "sample-frames="), soundFrames);
        AppendDecimal(AppendText(end, " mean-level="), meanLevel);
        Check(soundFrames >= MINIMUM_SAMPLE_FRAMES_BACK && meanLevel >= MINIMUM_MEAN_LEVEL, "read-audio", detail);
    }
}

void start(void)
{
    static const WCHAR runtimeName[] = { 'w','m','v','c','o','r','e','.','d','l','l', 0 };
    static const WCHAR drmClientName[] = { 'd','r','m','c','l','i','e','n','.','d','l','l', 0 };
    static const WCHAR clipName[] = { 'W','M','F','T','E','S','T','.','W','M','V', 0 };
    static WCHAR clipPath[300], modulePath[300];
    char detail[SERIAL_LINE_CAPACITY];
    HMODULE runtime, drmClient;
    PFN_WMCreateProfileManager createProfileManager = NULL;
    PFN_WMCreateWriter createWriter = NULL;
    PFN_WMCreateSyncReader createSyncReader = NULL;
    DWORD length, index;

    runtime = LoadLibraryW(runtimeName);
    if (runtime != NULL) {
        createProfileManager = (PFN_WMCreateProfileManager)GetProcAddress(runtime, "WMCreateProfileManager");
        createWriter = (PFN_WMCreateWriter)GetProcAddress(runtime, "WMCreateWriter");
        createSyncReader = (PFN_WMCreateSyncReader)GetProcAddress(runtime, "WMCreateSyncReader");
        modulePath[0] = 0;
        GetModuleFileNameW(runtime, modulePath, sizeof(modulePath) / sizeof(WCHAR) - 1);
        AppendPath(detail, modulePath, 200);
    } else {
        AppendText(detail, "wmvcore.dll does not load");
    }
    if (!Check(runtime != NULL && createProfileManager != NULL && createWriter != NULL && createSyncReader != NULL,
               "runtime", detail)) {
        PrintResult();
        ExitProcess(g_failed);
    }

    /* The DRM client wmvcore.dll imports: Windows XP's (9.x) exports
       InitAppCerts; Windows 2000's drmclien.dll 1.1 does not. */
    drmClient = GetModuleHandleW(drmClientName);
    if (drmClient != NULL) {
        modulePath[0] = 0;
        GetModuleFileNameW(drmClient, modulePath, sizeof(modulePath) / sizeof(WCHAR) - 1);
        AppendPath(detail, modulePath, 200);
    } else {
        AppendText(detail, "drmclien.dll not loaded");
    }
    Check(drmClient != NULL && GetProcAddress(drmClient, "InitAppCerts") != NULL, "drm-client", detail);

    /* The clip goes into the TEMP folder. */
    length = GetTempPathW(sizeof(clipPath) / sizeof(WCHAR) - 16, clipPath);
    if (length == 0 || length >= sizeof(clipPath) / sizeof(WCHAR) - 16) length = 0;
    for (index = 0; clipName[index]; index++) clipPath[length + index] = clipName[index];
    clipPath[length + index] = 0;
    DeleteFileW(clipPath);

    CoInitialize(NULL);
    if (WriteClip(createProfileManager, createWriter, clipPath))
        ReadClip(createSyncReader, clipPath);
    CoUninitialize();
    DeleteFileW(clipPath);

    PrintResult();
    ExitProcess(g_failed);
}
