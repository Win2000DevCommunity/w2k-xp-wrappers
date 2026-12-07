import re, io, sys

path = "/home/claude/w2k-shim/include/exlang.h"
src = open(path, encoding="utf-8").read()

# Translations in table order (en, fr, de, es, it, pt, nl, ru, pl, tr, ja, ko, zh_cn, zh_tw, ar)
trans = [
    '&Arguments:',      # en
    '&Arguments\\u00a0:',  # fr (nbsp before colon, French typography)
    '&Argumente:',      # de
    '&Argumentos:',     # es
    '&Argomenti:',      # it
    '&Argumentos:',     # pt
    '&Argumenten:',     # nl
    '&Аргументы:',   # ru Аргументы
    '&Argumenty:',      # pl
    '&Argümanlar:',  # tr Argümanlar
    '引数(&A):',  # ja 引数
    '인수(&A):',  # ko 인수
    '参数(&A):',  # zh_cn 参数
    '引數(&A):',  # zh_tw 引數
    'الوسائط:',  # ar الوسائط
]
assert len(trans) == 15

# 1) Enum: add EX_STR_GUI_ARGS before EX_STR__COUNT
enum_old = ("    EX_STR_V_WFPTRUST,   /* verify label: WFP trust catalog installed            */\n"
            "\n    EX_STR__COUNT")
enum_new = ("    EX_STR_V_WFPTRUST,   /* verify label: WFP trust catalog installed            */\n"
            "\n    EX_STR_GUI_ARGS,     /* ExSpoofGui: label for the target's command-line args */\n"
            "\n    EX_STR__COUNT")
assert src.count(enum_old) == 1, "enum anchor not unique/found"
src = src.replace(enum_old, enum_new)

# 2) Each table: insert the translation line before the '};' that follows its WFPTRUST marker.
pat = re.compile(r"(/\* EX_STR_V_WFPTRUST \*/\n)(\};)")
counter = {"i": 0}
def repl(m):
    i = counter["i"]; counter["i"] += 1
    line = '    L"%s",   /* EX_STR_GUI_ARGS */\n' % trans[i]
    return m.group(1) + line + m.group(2)
src, n = pat.subn(repl, src)
assert n == 15, "expected 15 table ends, got %d" % n

open(path, "w", encoding="utf-8").write(src)
print("OK: enum + 15 tables updated")
