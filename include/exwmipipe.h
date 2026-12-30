/*===========================================================================
  exwmipipe.h -- the pipe between a program that sends WMI events without COM
                 (ncobjapi.dll, modules/exncobjapi) and the provider host
                 (ExWmiPrv.exe, modules/exwmiprv/exwmiprv_pipes.c).

  As between Windows XP's ncobjapi.dll and its provider ncprov.dll: the program has
  nothing of COM, and does not care whether WMI runs. The provider's registration in
  WMI ("Decoupled:NonCOM") is what the two have in common; its namespace and its name
  make the names of

      an event   "EVENT_READY..."             set as long as the host has the provider,
                                              which is as long as somebody listens
      a pipe     "\\.\pipe\PIPE_EVENT..."     which each program opens then

  Through the pipe go messages, each with a head that says how long it is:

      program                                 host
      HELLO                              ->
      CLASS, for each it has events of   ->
                                         <-   CLASS_STATE, for each: does somebody listen?
                                         <-   QUERY, for each there is; QUERY_ENDS
                                         <-   MARK
      HEARD, when it has taken in all
      that came before the mark          ->
      EVENT                              ->
                                         <-   MAY_LISTEN, before a query that is new
      ANSWER                             ->

  CLASS, CLASS_STATE, QUERY, QUERY_ENDS and MARK also come later, whenever there is
  something new. A class's state comes before the query it belongs to: a program may
  send its first event as soon as it is told of the query.
  Whoever closes the pipe ends the connection; what has been written is still read.
===========================================================================*/
#ifndef EXWMIPIPE_H
#define EXWMIPIPE_H

#include "exwmi.h"

/*---------------------------------------------------------------------------
  The names.
---------------------------------------------------------------------------*/
#define EVENT_READY_NAME                L"Global\\EVENT_READY"
#define EVENT_PIPE_NAME                 L"\\\\.\\pipe\\PIPE_EVENT"
#define EVENT_NAME_CHARACTERS           256             /* the most a pipe's name may have, with the NUL */

/* `beginning`, the namespace and the provider's name, as Windows XP makes it: in capitals and
   with "/" for every "\"; what is too long is cut off, on both sides alike. A namespace may
   begin with this computer's name ("\\.\"). */
static __inline void MakeEventName(WCHAR name[EVENT_NAME_CHARACTERS], LPCWSTR beginning, LPCWSTR namespaceName, LPCWSTR provider)
{
    static const WCHAR thisComputer[] = L"\\\\.\\";
    LPCWSTR parts[2];
    DWORD length = 0, index, part;
    for (; beginning[length] != 0; length++) name[length] = beginning[length];
    for (index = 0; index < 4 && namespaceName[index] == thisComputer[index]; index++) { }
    parts[0] = index == 4 ? namespaceName + 4 : namespaceName;
    parts[1] = provider;
    for (part = 0; part < 2; part++) {
        for (index = 0; parts[part][index] != 0 && length < EVENT_NAME_CHARACTERS - 1; index++) {
            WCHAR character = parts[part][index];
            if (character >= 'a' && character <= 'z') character = (WCHAR)(character - 'a' + 'A');
            name[length++] = character == '\\' ? '/' : character;
        }
    }
    name[length] = 0;
}

/* The event: everybody may wait for it, only the system and the administrators may set it. */
#define EVENT_READY_SECURITY            L"D:(A;;0x1f0003;;;SY)(A;;0x1f0003;;;BA)(A;;0x100000;;;WD)"

/*---------------------------------------------------------------------------
  The messages.
---------------------------------------------------------------------------*/
typedef struct { DWORD Bytes, Kind; } PIPE_HEAD;        /* Bytes: of the whole message, a multiple of 8 */

enum {
    /* from the program */
    PIPE_HELLO = 1,                                     /* PIPE_NUMBER: PIPE_VERSION                        */
    PIPE_CLASS,                                         /* a text; the classes have the numbers 0, 1, 2 ... */
    PIPE_EVENT,                                         /* PIPE_EVENT_MESSAGE                               */
    PIPE_HEARD,                                         /* PIPE_NUMBER: the mark's                          */
    PIPE_ANSWER,                                        /* PIPE_NUMBER: the question's; More: an HRESULT    */
    /* from the host */
    PIPE_CLASS_STATE = 0x101,                           /* PIPE_NUMBER: the class's; More: is it wanted?    */
    PIPE_QUERY,                                         /* PIPE_QUERY_MESSAGE                               */
    PIPE_QUERY_ENDS,                                    /* PIPE_NUMBER: the query's                         */
    PIPE_MARK,                                          /* PIPE_NUMBER: any                                 */
    PIPE_MAY_LISTEN                                     /* PIPE_QUESTION_MESSAGE                            */
};
#define PIPE_VERSION                    2u              /* 1 had no questions */
#define PIPE_MESSAGE_BYTES_AT_MOST      0x1000000u      /* 16 MB; nothing longer is sent, and nothing longer taken */
#define PIPE_ALIGNED(bytes)             (((bytes) + 7u) & ~7u)

typedef struct { PIPE_HEAD Head; DWORD Number, More; } PIPE_NUMBER;
typedef struct { PIPE_HEAD Head; DWORD Id, TextPlace; WCHAR Language[1]; } PIPE_QUERY_MESSAGE;      /* TextPlace: from the message's beginning */
/* May somebody ask this query? The SID, of a permanent subscription's maker, is at SidPlace;
   SidBytes 0: nobody says who he is. */
typedef struct { PIPE_HEAD Head; DWORD Number, TextPlace, SidPlace, SidBytes; WCHAR Language[1]; } PIPE_QUESTION_MESSAGE;

/*---------------------------------------------------------------------------
  An event: the values a program gives for the properties of a class.
---------------------------------------------------------------------------*/
/* CIMTYPE: the kinds of values. */
#define CIM_SINT16_                     2
#define CIM_SINT32_                     3
#define CIM_REAL32_                     4
#define CIM_REAL64_                     5
#define CIM_STRING_                     8
#define CIM_BOOLEAN_                    11
#define CIM_OBJECT_                     13
#define CIM_SINT8_                      16
#define CIM_UINT8_                      17
#define CIM_UINT16_                     18
#define CIM_UINT32_                     19
#define CIM_SINT64_                     20
#define CIM_UINT64_                     21
#define CIM_DATETIME_                   101
#define CIM_REFERENCE_                  102
#define CIM_CHAR16_                     103
#define CIM_WMI_OBJECT_                 104             /* the library's own: an IWbemClassObject ("%O") */
#define CIM_FLAG_ARRAY_                 0x2000

/* How many bytes a value of a kind has; 0 for texts and objects, whose size is their own.
   FALSE: there is no such kind. */
static __inline BOOL ElementBytesOf(LONG type, DWORD *bytes)
{
    LONG element = type & ~CIM_FLAG_ARRAY_;
    BOOL isArray = (type & CIM_FLAG_ARRAY_) != 0;
    *bytes = 0;
    switch (element) {
    case CIM_SINT8_: case CIM_UINT8_: *bytes = 1; return TRUE;
    /* Windows XP's library takes 4 bytes for each of these also out of a list, but its provider
       reads the list as one of 16-bit numbers: that is what they are */
    case CIM_SINT16_: case CIM_UINT16_: case CIM_CHAR16_: case CIM_BOOLEAN_: *bytes = 2; return TRUE;
    case CIM_SINT32_: case CIM_UINT32_: case CIM_REAL32_: *bytes = 4; return TRUE;
    case CIM_REAL64_: case CIM_SINT64_: case CIM_UINT64_: *bytes = 8; return TRUE;
    case CIM_OBJECT_: case CIM_WMI_OBJECT_: return !isArray;
    /* the numbers Windows XP's library refuses; whatever else there is counts as a text */
    case 6: case 7: case 9: case 10: case 12: case 14: case 15: return FALSE;
    default: return element >= 0 && element < CIM_WMI_OBJECT_;
    }
}

/* An event in one piece: this head, the class's name, and for each property its name and its
   value, in that order. Every place is counted from the block's beginning and is a multiple
   of 8. */
typedef struct {
    LONG  Type;
    DWORD Name;                                         /* its place                                       */
    DWORD Value;                                        /* its place; 0: the property has none             */
    DWORD Count;                                        /* elements; 1 when it is no list                  */
    DWORD Bytes;                                        /* numbers as they are; a text with its NUL, several
                                                           one behind the other; an object of the library:
                                                           EVENT_DATA; one of WMI: as COM carries it to
                                                           another process (CoMarshalInterface)            */
} DATA_PROPERTY;
typedef struct {
    DWORD         Bytes, ClassName, PropertyCount;
    DATA_PROPERTY Property[1];
} EVENT_DATA;
#define EVENT_DATA_BYTES(count)         PIPE_ALIGNED(__builtin_offsetof(EVENT_DATA, Property) + (count) * sizeof(DATA_PROPERTY))
static __inline LPCWSTR ClassOfData(const EVENT_DATA *data) { return (LPCWSTR)((const BYTE *)data + data->ClassName); }

typedef struct { PIPE_HEAD Head; DWORD ClassNumber, Reserved; EVENT_DATA Data; } PIPE_EVENT_MESSAGE;
#define PIPE_EVENT_BYTES                (__builtin_offsetof(PIPE_EVENT_MESSAGE, Data))

#endif /* EXWMIPIPE_H */
