/*===========================================================================
  exwmiprv_sinksecurity_hostdriver.c -- who may get the events of a provider's sink, on the
  build host: exwmiprv_sinksecurity_hosttest.py builds this 32-bit, with the address and
  undefined behaviour sanitizers, and talks to it.

  modules/exwmiprv/exwmiprv_sinksecurity.c runs here with models of an event, of
  exwbem_wider.h's new events and of the service's sink. A security descriptor is a head
  (SECURITY_DESCRIPTOR_RELATIVE) and any bytes behind it; the model of
  IsValidSecurityDescriptor looks at its revision, the one of GetSecurityDescriptorLength at
  the place of the group's identity, which is the last thing in it.

  One command a line, its words divided by blanks. One line for an answer:
      SET bytes digits           SetSinkSecurity with the bytes of these hexadecimal digits
                                 ("-": none): its result
      GIVE event,...             these events (0: none there) in one call: its result, and for
                                 each one the service's sink has got "event:descriptor" ("-":
                                 without one). "nothing": the sink has not been called
      SET-MEANWHILE bytes digits    ... while the service's sink has the next events: "ok"
      WITHOUT-MEMORY number      request `number` for memory from now on fails: "ok"
      ALIVE                      how many new events and blocks of memory there are
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "exwbem_hostmodel.h"
#include "exwmiprv.h"
#include "exwmiclient.h"
#include "exwbem_wider.h"

#define EVENTS                  10
#define BYTES_AT_MOST           300

typedef struct {
    const WBEM_OBJECT_METHODS *Methods;
    LONG  References;
    DWORD Number, Bytes;
    BYTE  Descriptor[BYTES_AT_MOST];
} EVENT;

static EVENT         g_events[EVENTS];
static SINK_SECURITY g_security;
static long          g_locks, g_alive;
static char          g_told[EVENTS * 2 * BYTES_AT_MOST + 200];
static struct { BOOL IsWanted; LONG Bytes; BYTE Content[BYTES_AT_MOST]; } g_meanwhile;

/*---------------------------------------------------------------------------
  Windows.
---------------------------------------------------------------------------*/
void InitializeCriticalSection(PVOID section) { memset(section, 0, 24); }
void DeleteCriticalSection(PVOID section) { (void)section; if (g_locks != 0) abort(); }
void EnterCriticalSection(PVOID section) { (void)section; if (++g_locks > 1) abort(); }
void LeaveCriticalSection(PVOID section) { (void)section; if (--g_locks < 0) abort(); }

BOOL IsValidSecurityDescriptor(const void *descriptor) { return descriptor != NULL && *(const BYTE *)descriptor == 1; }
DWORD GetSecurityDescriptorLength(const void *descriptor) { return ((const DWORD *)descriptor)[2] + 12; }      /* the group's, with 12 bytes */

/*---------------------------------------------------------------------------
  Events.
---------------------------------------------------------------------------*/
static ULONG EventAddRef(WBEM_OBJECT *self) { return (ULONG)++((EVENT *)self)->References; }
static ULONG EventRelease(WBEM_OBJECT *self)
{
    EVENT *event = (EVENT *)self;
    if (event->References <= 0 || g_locks != 0) abort();
    if (--event->References != 0) return (ULONG)event->References;
    if (event >= g_events && event < g_events + EVENTS) abort();        /* the provider's own */
    g_alive--;
    GiveBlock(event);
    return 0;
}
static const WBEM_OBJECT_METHODS kEventMethods = { .AddRef = EventAddRef, .Release = EventRelease };

WBEM_OBJECT *ExwbemWiderEvent(WBEM_OBJECT *event)
{
    EVENT *made = (EVENT *)TakeBlock(sizeof(*made));
    if (made == NULL) return NULL;
    *made = *(EVENT *)event;
    made->References = 1;
    g_alive++;
    return (WBEM_OBJECT *)made;
}

HRESULT ExWmiPutBytes(WBEM_OBJECT *object, LPCWSTR property, const BYTE *bytes, DWORD count)
{
    EVENT *event = (EVENT *)object;
    void *array;
    if (property[0] != 'S' || lstrlenW(property) != 19 || count > BYTES_AT_MOST || (event >= g_events && event < g_events + EVENTS)) abort();
    array = TakeBlock(count);                                           /* the list a value has */
    if (array == NULL) return E_OUTOFMEMORY_;
    GiveBlock(array);
    memcpy(event->Descriptor, bytes, count);
    event->Bytes = count;
    return S_OK_;
}

/*---------------------------------------------------------------------------
  The service's sink.
---------------------------------------------------------------------------*/
static void SayBytes(const BYTE *bytes, DWORD count)
{
    char *at = g_told + strlen(g_told);
    if (count == 0) strcpy(at, "-");
    while (count-- != 0) at += sprintf(at, "%02x", *bytes++);
}

static HRESULT SinkIndicate(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **events)
{
    LONG index;
    (void)self;
    if (g_locks != 0) abort();
    g_told[0] = 0;
    if (g_meanwhile.IsWanted) {                                         /* another thread */
        g_meanwhile.IsWanted = FALSE;
        SetSinkDescriptor(&g_security, g_meanwhile.Bytes, g_meanwhile.Bytes != 0 ? g_meanwhile.Content : NULL);
    }
    if (count < 1 || events == NULL) return WBEM_E_INVALID_PARAMETER_;
    for (index = 0; index < count; index++) {
        const EVENT *event = (const EVENT *)events[index];
        if (event == NULL) { strcat(g_told, " 0:-"); continue; }
        sprintf(g_told + strlen(g_told), " %u:", (unsigned)event->Number);
        SayBytes(event->Descriptor, event->Bytes);
    }
    return S_OK_;
}
static const WBEM_OBJECT_SINK_METHODS kServicesSinkMethods = { .Indicate = SinkIndicate };
static WBEM_OBJECT_SINK g_servicesSink = { &kServicesSinkMethods };

/*---------------------------------------------------------------------------
  The commands.
---------------------------------------------------------------------------*/
static DWORD ReadBytes(const char *digits, BYTE *bytes)
{
    DWORD count = 0;
    unsigned byte;
    for (; digits[0] != 0 && digits[0] != '-' && sscanf(digits, "%2x", &byte) == 1; digits += 2) bytes[count++] = (BYTE)byte;
    return count;
}

int main(void)
{
    static char line[4 * BYTES_AT_MOST];
    int index;
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (index = 0; index < EVENTS; index++) {
        g_events[index].Methods = &kEventMethods;
        g_events[index].References = 1;
        g_events[index].Number = (DWORD)index;
    }
    BeginSinkSecurity(&g_security);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *words[3] = { "", "", "" }, *word;
        int count = 0;
        line[strcspn(line, "\n")] = 0;
        for (word = strtok(line, " "); word != NULL && count < 3; word = strtok(NULL, " ")) words[count++] = word;
        if (strcmp(words[0], "SET") == 0) {
            BYTE content[BYTES_AT_MOST];
            DWORD bytes = ReadBytes(words[2], content);
            BYTE *own = bytes != 0 ? (BYTE *)malloc(bytes) : NULL;      /* exactly as long, so that a step beyond it is seen */
            if (own != NULL) memcpy(own, content, bytes);
            printf("%08X\n", (unsigned)SetSinkDescriptor(&g_security, atoi(words[1]), own));
            free(own);
        } else if (strcmp(words[0], "SET-MEANWHILE") == 0) {
            g_meanwhile.IsWanted = TRUE;
            g_meanwhile.Bytes = atoi(words[1]);
            ReadBytes(words[2], g_meanwhile.Content);
            puts("ok");
        } else if (strcmp(words[0], "GIVE") == 0) {
            WBEM_OBJECT *events[EVENTS];
            LONG given = 0;
            HRESULT result;
            for (word = strtok(words[1], ","); word != NULL; word = strtok(NULL, ",")) events[given++] = atoi(word) != 0 ? (WBEM_OBJECT *)&g_events[atoi(word)] : NULL;
            strcpy(g_told, " nothing");
            result = IndicateSecurely(&g_security, &g_servicesSink, given, given != 0 ? events : NULL);
            printf("%08X%s\n", (unsigned)result, g_told);
            for (index = 0; index < EVENTS; index++) if (g_events[index].References != 1 || g_events[index].Bytes != 0) abort();        /* as they were */
        } else if (strcmp(words[0], "WITHOUT-MEMORY") == 0) { g_failAt = atoi(words[1]); puts("ok"); }
        else if (strcmp(words[0], "ALIVE") == 0) { g_failAt = 0; printf("%ld %ld\n", g_alive, g_blocks); }
        else puts("?");
    }
    EndSinkSecurity(&g_security);
    return g_blocks != 0;
}
