/*===========================================================================
  xpkexportstest_report.h -- the report of XPKTEST.EXE's drivers
                    (xpkexportstest_driver.c, xpkexportstest2_driver.c,
                    xpkexportstest3_driver.c): text lines in the output buffer
                    of the request that runs the checks,
                      PASS|FAIL|INFO <check> <value in hexadecimal>
===========================================================================*/
#ifndef XPKEXPORTSTEST_REPORT_H
#define XPKEXPORTSTEST_REPORT_H

static char  *g_report;
static ULONG  g_reportLength, g_reportCapacity;

static void BeginReport(char *buffer, ULONG capacity)
{
    g_report = buffer;
    g_reportCapacity = capacity;
    g_reportLength = 0;
    if (capacity != 0) buffer[0] = 0;
}

static void Text(const char *text)
{
    while (*text != 0 && g_reportLength + 1 < g_reportCapacity) g_report[g_reportLength++] = *text++;
    if (g_reportCapacity != 0) g_report[g_reportLength] = 0;
}

static void Hex(ULONG value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int index;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (index = 9; index >= 2; index--) { text[index] = digits[value & 15]; value >>= 4; }
    Text(text);
}

static void Line(const char *verdict, const char *check, ULONG value)
{
    Text(verdict); Text(" "); Text(check); Text(" "); Hex(value); Text("\n");
}
static void Check(BOOLEAN passed, const char *check, ULONG value) { Line(passed ? "PASS" : "FAIL", check, value); }
static void Info(const char *check, ULONG value) { Line("INFO", check, value); }

#endif /* XPKEXPORTSTEST_REPORT_H */
