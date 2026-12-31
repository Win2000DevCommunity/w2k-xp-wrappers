/*===========================================================================
  exspoofgui_refusal_hostdriver.c -- host driver for the reader of a program's
  message (modules/exspoofgui/exspoofgui_refusal.c), used by
  test/host/exspoofgui_refusal_hosttest.py.

  One command per line on stdin, one answer line on stdout:

    next PRESET HEX      -> the preset ExgWindowsToTryNext gives, or "-"
                            (presets by their tokens in include/exverpresets.h;
                            HEX the message in UTF-16LE)

  The message is copied into a buffer of exactly its size, so that a read
  beyond its end is caught by AddressSanitizer.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "exspoofgui_refusal.h"
#include "exverpresets.h"

static char g_line[1 << 20];

int main(void)
{
    while (fgets(g_line, sizeof(g_line), stdin) != NULL) {
        char *preset = strtok(g_line + 5, " \r\n"), *hex = strtok(NULL, " \r\n");
        size_t characters = hex == NULL ? 0 : strlen(hex) / 4, i;
        unsigned char *message;
        int told, next;

        if (strncmp(g_line, "next ", 5) != 0 || preset == NULL) { puts("?"); fflush(stdout); continue; }
        message = (unsigned char *)malloc((characters + 1) * 2);
        for (i = 0; i < characters * 2; i++) {
            unsigned value;
            sscanf(hex + i * 2, "%2x", &value);
            message[i] = (unsigned char)value;
        }
        message[characters * 2] = message[characters * 2 + 1] = 0;
        for (told = 0; told < EX_VER_PRESET_COUNT; told++) if (strcmp(kExVerPresets[told].token, preset) == 0) break;
        if (told == EX_VER_PRESET_COUNT) { puts("?"); fflush(stdout); free(message); continue; }
        next = ExgWindowsToTryNext((const WCHAR *)message, told);
        puts(next < 0 ? "-" : kExVerPresets[next].token);
        fflush(stdout);
        free(message);
    }
    return 0;
}
