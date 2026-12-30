#!/usr/bin/env python3
"""
exwbem_query_hosttest.py -- queries with Windows XP's LIKE (modules/exwbem/exwbem_query.c and
exwbem_condition.c), on the build host.

Queries and objects of chance. For each query there are two ways to an answer, and both must
come to the same end for every object:
  * the condition as it was made, looked at with Windows XP's rules, which this file has once
    more in its own words (Evaluator);
  * the module's: the query it makes for Windows 2000's WMI service, read and looked at by
    this file as that service does it (no LIKE in it, or it fails), and then the module's own
    word about the object.
Whatever is an answer must also be one to the service's query, which must name every property
the module looks at. The service must not be asked about a property it does not know, one of
Windows XP's events and filters. Queries that are wrong are left to the service, and without
memory everything is given back.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwbem_query_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import random
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, build_driver, check, report, temporary_path    # noqa: E402

DRIVER_SOURCE = os.path.join(ROOT, "test", "host", "exwbem_query_hostdriver.c")
MODULE_FOLDER = os.path.join(ROOT, "modules", "exwbem")
SOURCES = [DRIVER_SOURCE, os.path.join(ROOT, "test", "host", "exwbem_hostmodel.c"), os.path.join(MODULE_FOLDER, "exwbem_query.c"),
           os.path.join(MODULE_FOLDER, "exwbem_condition.c")]

# The kinds of a value (VARIANT) and the types of WMI's properties (CIMTYPE).
VT_NULL, VT_I2, VT_I4, VT_R4, VT_R8, VT_BSTR, VT_BOOL, VT_UNKNOWN, VT_UI1, VT_TEXTS = 1, 2, 3, 4, 5, 8, 11, 13, 17, 0x2008
PROPERTIES = {
    "Text": (VT_BSTR, 8), "Word": (VT_BSTR, 8), "Small": (VT_I2, 2), "Byte": (VT_UI1, 17), "Middle": (VT_I4, 3), "Unsigned": (VT_I4, 18),
    "Number": (VT_I4, 19), "Big": (VT_BSTR, 20), "Bigger": (VT_BSTR, 21), "Narrow": (VT_R4, 4), "Wide": (VT_R8, 5), "Truth": (VT_BOOL, 11),
    "Letter": (VT_I2, 103), "Other": (VT_BSTR, 102), "In": (VT_UNKNOWN, 13), "Group": (VT_BSTR, 8),
    "TIME_CREATED": (VT_BSTR, 21), "SECURITY_DESCRIPTOR": (VT_NULL, 0x2011), "EventNamespace": (VT_BSTR, 8), "EventAccess": (VT_BSTR, 8), "Query": (VT_BSTR, 8),
}
# Those that only Windows XP's events and filters have; the query of a filter is another text
# for the service.
UNKNOWN_OF_EVENTS, UNKNOWN_OF_FILTERS = ("TIME_CREATED", "SECURITY_DESCRIPTOR"), ("EventNamespace", "EventAccess", "Query")
UNKNOWN_PROPERTIES = UNKNOWN_OF_EVENTS + UNKNOWN_OF_FILTERS
QUERY_OF_THE_EVENT_SYSTEM = 0x40000000
MISSING, NULL = "missing", None
NOT_SO, SO, UNKNOWN = 0, 1, 2
LETTERS = "abAB%_[]^-e1 \u00e4\u00c4"


# ---------------------------------------------------------------------------
# Windows XP's rules.
# ---------------------------------------------------------------------------
def is_like(text, pattern):
    """CLike::DoLike, by trying everything."""
    def upper(letter):
        return letter.upper() if len(letter.upper()) == 1 else letter

    def in_set(at, letter):
        negated = pattern[at + 1:at + 2] == "^"
        at += 2 if negated else 1
        found, last = False, None
        while at < len(pattern) and pattern[at] != "]" and not found:
            if pattern[at] == "-" and last is not None:
                at += 1
                if at < len(pattern) and pattern[at] != "]":
                    found = last <= upper(letter) <= upper(pattern[at])
                    last = upper(pattern[at])
                    at += 1
                continue
            last = upper(pattern[at])
            found = last == upper(letter)
            at += 1
        while at < len(pattern) and pattern[at] != "]":
            at += 1
        at += 1 if at < len(pattern) else 0
        return (found and at < len(pattern)) != negated, at

    known = {}

    def match(at, place):
        if (at, place) not in known:
            known[at, place] = tried(at, place)
        return known[at, place]

    def tried(at, place):
        if at == len(pattern):
            return place == len(text)
        if pattern[at] == "%":
            return match(at + 1, place) or (place < len(text) and match(at, place + 1))
        if place == len(text):
            return False
        if pattern[at] == "[":
            is_in, behind = in_set(at, text[place])
            return is_in and match(behind, place + 1)
        return (pattern[at] == "_" or upper(pattern[at]) == upper(text[place])) and match(at + 1, place + 1)

    return match(0, 0)


def number_in(text, kind):
    """A constant's text as the number the property is, or None."""
    if not re.fullmatch(r" *[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)? *", text):
        return None
    value = float(text)
    if kind in (VT_R4, VT_R8):
        return value
    value = round(value)
    low, high = {VT_I2: (-32768, 32767), VT_I4: (-2 ** 31, 2 ** 31 - 1), VT_UI1: (0, 255)}[kind]
    return value if low <= value <= high else None


def by_order(sign, left, right):
    return int({"=": left == right, "LIKE": left == right, "!=": left != right, "<>": left != right, ">": left > right, "<": left < right,
                ">=": left >= right, "<=": left <= right}[sign])


def constant_text(value):
    if isinstance(value, bool):
        return "-1" if value else "0"
    return ("%.15g" % value) if isinstance(value, float) else str(value)


def big_number(text, signed):
    if not re.fullmatch("-?[0-9]*" if signed else "[0-9]*", text):
        return None
    value = int(text) if text.strip("-") else 0
    return value if (-2 ** 63 <= value < 2 ** 63 if signed else value < 2 ** 64) else None


def compare(sign, value, kind_and_type, other):
    """One comparison: the property's value, its kind and type, the constant."""
    kind, cim = kind_and_type
    if value is NULL or other is NULL:
        both = value is NULL and other is NULL
        return int(both) if sign == "=" else int(not both) if sign in ("!=", "<>") else UNKNOWN
    if cim == 102:                                              # a reference
        if sign not in ("=", "!=", "<>") or not isinstance(other, str):
            return UNKNOWN
        return by_order(sign, value.lower().split(":")[-1], other.lower().split(":")[-1])
    if sign == "ISA":
        return int(other.lower() in value["classes"]) if kind == VT_UNKNOWN and isinstance(other, str) else UNKNOWN
    if cim in (19, 20, 21):
        left, right = big_number(str(value), cim != 21), big_number(constant_text(other), cim != 21)
        return UNKNOWN if left is None or right is None else by_order(sign, left, right)
    if cim == 103 and isinstance(other, str):
        return by_order(sign, value, ord(other)) if len(other) == 1 else UNKNOWN
    if kind in (VT_I2, VT_I4, VT_UI1, VT_R4, VT_R8):
        if isinstance(other, str) and number_in(other, kind) is not None:
            other = number_in(other, kind)
        if isinstance(other, str):
            text = ("%.7g" % value) if kind == VT_R4 else constant_text(value)
            return int(is_like(text, other)) if sign == "LIKE" else by_order(sign, text.lower(), other.lower())
        if isinstance(other, bool):                             # the number becomes a truth value
            return by_order(sign, value != 0, other) if sign in ("=", "!=", "<>", "LIKE") else UNKNOWN
        return by_order(sign, value, other)
    if kind == VT_BOOL:
        if isinstance(other, str):
            if other.lower() in ("true", "false"):
                other = other.lower() == "true"
            elif re.fullmatch(r" *[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)? *", other):
                other = float(other) != 0
            else:
                return UNKNOWN
        return by_order(sign, value, other != 0) if sign in ("=", "!=", "<>", "LIKE") else UNKNOWN
    if kind == VT_BSTR:
        if isinstance(other, bool):
            if value.lower() in ("true", "false"):
                value = value.lower() == "true"
            elif re.fullmatch(r" *[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)? *", value):
                value = float(value) != 0
            else:
                return UNKNOWN
            return by_order(sign, value, other) if sign in ("=", "!=", "<>", "LIKE") else UNKNOWN
        other = constant_text(other) if not isinstance(other, str) else other
        return int(is_like(value, other)) if sign == "LIKE" else by_order(sign, value.lower(), other.lower())
    return UNKNOWN


def property_of(thing, name):
    """The value of "In.Text" and its kind and type; MISSING when there is none."""
    kind = (VT_UNKNOWN, 13)
    if name.lower() == "__this":
        return thing, kind
    for word in name.split("."):
        if not isinstance(thing, dict):
            return MISSING, kind
        found = [key for key in thing["values"] if key.lower() == word.lower()]
        if not found:
            return MISSING, kind
        thing, kind = thing["values"][found[0]], PROPERTIES[found[0]]
    return thing, kind


def evaluate(tree, thing):
    """Three answers: so, not so, unknown. Without a condition it is always so."""
    if tree is None:
        return SO
    if tree[0] == "compare":
        _, name, sign, other, is_property = tree
        value, kind = property_of(thing, name)
        if value is MISSING:
            return NOT_SO
        if is_property:
            other, other_kind = property_of(thing, other)
            if other is MISSING:
                return NOT_SO
            if isinstance(other, dict):
                return UNKNOWN if value is not NULL else compare(sign, value, kind, other)
            if other_kind[1] == 19 and other is not NULL and other >= 2 ** 31:
                other -= 2 ** 32                                # Windows XP does not look at the other one's type
        return compare(sign, value, kind, other)
    if tree[0] == "not":
        inner = evaluate(tree[1], thing)
        return inner if inner == UNKNOWN else 1 - inner
    first, second = evaluate(tree[1], thing), evaluate(tree[2], thing)
    if tree[0] == "or" and SO in (first, second):
        return SO
    if UNKNOWN in (first, second):
        return UNKNOWN
    return int(tree[0] == "and" and first == SO and second == SO)


# ---------------------------------------------------------------------------
# Windows 2000's service: the grammar without LIKE.
# ---------------------------------------------------------------------------
TOKEN = re.compile(r"""\s*(?:(?P<text>"(?:[^"\\\r\n]|\\["\\])*"|'(?:[^'\\\r\n]|\\['\\])*')|(?P<number>[+-]?\s*(?:\d+\.?[\d.eE+-]*|\.\d[\deE+-]*))"""
                   r"""|(?P<word>[A-Za-z_\u0080-\ufffd][A-Za-z0-9_\u0080-\ufffd]*)|(?P<sign><=|>=|<>|!=|[=<>(),.*]))""")


class Reader:
    def __init__(self, text):
        self.tokens, at = [], 0
        text = text.rstrip()
        while at < len(text):
            found = TOKEN.match(text, at)
            if not found:
                raise ValueError("no sign at %d of %r" % (at, text))
            self.tokens.append((found.lastgroup, found.group(found.lastgroup)))
            at = found.end()
        self.tokens.append(("end", ""))
        self.at = 0

    def peek(self, *words):
        return self.tokens[self.at][0] in ("word", "sign") and self.tokens[self.at][1].upper() in words

    def take(self, *words):
        if not self.peek(*words):
            raise ValueError("%s expected, not %r" % ("/".join(words), self.tokens[self.at]))
        self.at += 1

    def name(self):
        words = []
        while True:
            group, word = self.tokens[self.at]
            if group != "word" or word.upper() in ("SELECT", "FROM", "WHERE", "LIKE", "OR", "AND", "NOT", "IS", "NULL", "WITHIN", "ISA", "TRUE", "FALSE"):
                raise ValueError("a name expected, not %r" % word)
            words.append(word)
            self.at += 1
            if not self.peek("."):
                return ".".join(words)
            self.at += 1

    def constant(self):
        group, word = self.tokens[self.at]
        self.at += 1
        if group == "text":
            return re.sub(r"\\(.)", r"\1", word[1:-1])
        if group == "number":
            word = word.replace(" ", "")
            if re.fullmatch(r"[+-]?\d+", word):
                return int(word) if -2 ** 31 <= int(word) < 2 ** 31 else word.lstrip("+")
            return float(word)
        if group == "word" and word.upper() in ("TRUE", "FALSE", "NULL"):
            return {"TRUE": True, "FALSE": False, "NULL": NULL}[word.upper()]
        self.at -= 1
        return MISSING

    def query(self):
        self.take("SELECT")
        names = []
        while True:
            if self.peek("*"):
                self.at += 1
                names.append("*")
            else:
                names.append(self.name())
            if not self.peek(","):
                break
            self.at += 1
        self.take("FROM")
        self.name()
        if self.peek("WITHIN"):
            self.at += 1
            self.constant()
        tree = None
        if self.peek("WHERE"):
            self.at += 1
            tree = self.one_of()
        if self.tokens[self.at][0] != "end":
            raise ValueError("more behind the end: %r" % (self.tokens[self.at],))
        return names, tree

    def one_of(self):
        tree = self.both_of()
        while self.peek("OR"):
            self.at += 1
            tree = ("or", tree, self.both_of())
        return tree

    def both_of(self):
        tree = self.simple()
        while self.peek("AND"):
            self.at += 1
            tree = ("and", tree, self.simple())
        return tree

    def simple(self):
        if self.peek("NOT"):
            self.at += 1
            return ("not", self.simple())
        if self.peek("("):
            self.at += 1
            tree = self.one_of()
            self.take(")")
            return tree
        value = self.constant()
        name = self.name() if value is MISSING else None
        if self.peek("IS"):
            self.at += 1
            sign = "="
            if self.peek("NOT"):
                self.at += 1
                sign = "!="
            self.take("NULL")
            return ("compare", name, sign, NULL, False)
        sign = self.tokens[self.at][1].upper()
        self.take("=", "!=", "<>", "<", ">", "<=", ">=", "ISA")
        if name is None:
            return ("compare", self.name(), {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(sign, sign), value, False)
        value = self.constant()
        return ("compare", name, sign, value, False) if value is not MISSING else ("compare", name, sign, self.name(), True)


# ---------------------------------------------------------------------------
# Chance.
# ---------------------------------------------------------------------------
class Chance:
    def __init__(self, seed, unknown=()):
        """`unknown`: properties of the objects that Windows 2000's service does not know."""
        self.of = random.Random(seed)
        self.unknown = unknown

    def text(self, longest=5):
        return "".join(self.of.choice(LETTERS) for _ in range(self.of.randrange(longest + 1)))

    def value(self, name, depth):
        kind, cim = PROPERTIES[name]
        if kind == VT_NULL or self.of.random() < 0.12:
            return NULL
        if kind == VT_UNKNOWN:
            return self.thing(depth + 1) if depth < 2 else NULL
        if cim in (20, 21):
            return str(self.of.choice([0, 1, 5, 10, 2 ** 63 - 1, 10 ** 10] + ([-1, -2 ** 63] if cim == 20 else [2 ** 64 - 1])))
        if cim == 102:
            return self.of.choice(["\\\\A\\root\\b:C.D=\"e\"", "C.D=\"e\"", "c.d=\"f\"", "\\\\X\\y:c.D=\"F\""])
        if kind == VT_BSTR:
            return self.of.choice(["", "a", "A", "ab", "true", "5", "a1", self.text(), self.text(), self.text(8)])
        if kind == VT_BOOL:
            return self.of.random() < 0.5
        if kind in (VT_R4, VT_R8):
            return self.of.choice([0.0, 1.0, 0.5, -1.25, 100.0])
        if cim == 103:
            return ord(self.of.choice("aAb%5"))
        return self.of.choice([0, 1, 5, 10, 15, 100] + ([-1, -5] if cim in (2, 3) else []) + ([4294967295] if cim == 19 else []))

    def thing(self, depth=0):
        names = [name for name in PROPERTIES if (name != "Group" or self.of.random() < 0.9) and (name not in UNKNOWN_PROPERTIES or name in self.unknown)]
        return {"classes": self.of.choice([["base"], ["derived", "base"], ["alien"]]), "values": {name: self.value(name, depth) for name in names}}

    def name(self):
        name = self.of.choice([name for name in PROPERTIES if name not in UNKNOWN_PROPERTIES] + ["Text", "Text", "Word", "Nothing"])
        if self.unknown and self.of.random() < 0.3:
            name = self.of.choice(self.unknown)
        elif self.of.random() < 0.15:
            name = "In." * self.of.randrange(1, 3) + name
        return "".join(self.of.choice([letter, letter.upper(), letter.lower()]) for letter in name) if self.of.random() < 0.3 else name

    def constant(self):
        return self.of.choice([lambda: self.text(), lambda: self.text(), lambda: "%" + self.text(3) + "%", lambda: self.text(2) + "%", lambda: "_" * self.of.randrange(4),
                               lambda: str(self.of.choice([0, 1, 5, 10, -1, 100])), lambda: self.of.choice([0, 1, 5, 10, -5, 100, 2 ** 31 - 1]),
                               lambda: self.of.choice(["4294967295", "10000000000"]), lambda: self.of.choice([0.5, 1.0, -1.25, 100.0]),
                               lambda: self.of.random() < 0.5, lambda: self.of.choice(["Base", "derived", "alien", "none"]), lambda: "C.D=\"e\""])()

    def compare(self, may_like):
        name, chance = self.name(), self.of.random()
        if may_like and chance < 0.5:
            sign = "LIKE"
        elif chance < 0.6:
            return ("compare", name, self.of.choice(["=", "!="]), NULL, False)
        elif chance < 0.66:
            return ("compare", self.of.choice(["In", "In.In", "__this", name]), "ISA", self.of.choice(["Base", "DERIVED", "alien"]), False)
        else:
            sign = self.of.choice(["=", "!=", "<>", "<", ">", "<=", ">="])
        if self.of.random() < 0.1:
            return ("compare", name, sign, self.of.choice(["Text", "Word", "Small", "Number", "Truth", "In.Text", "Nothing"]), True)
        return ("compare", name, sign, self.constant(), False)

    def tree(self, depth, may_like=True):
        chance = self.of.random()
        if depth == 0 or chance < 0.25:
            return self.compare(may_like)
        if chance < 0.4:
            return ("not", self.tree(depth - 1, may_like))
        return (self.of.choice(["and", "and", "or"]), self.tree(depth - 1, may_like), self.tree(depth - 1, may_like and self.of.random() < 0.8))

    def blank(self):
        return self.of.choice([" ", " ", " ", "  ", "\t", "\r\n"])

    def word(self, word):
        return self.of.choice([word, word, word.lower(), word.capitalize()])

    def constant_text(self, value):
        if value is NULL:
            return self.word("NULL")
        if isinstance(value, bool):
            return self.word("TRUE" if value else "FALSE")
        if isinstance(value, str):
            mark = self.of.choice("'\"")
            return mark + value.replace("\\", "\\\\").replace(mark, "\\" + mark) + mark
        return repr(value) if isinstance(value, float) else str(value)

    def write(self, tree, level=0):
        """The condition as text: brackets where they are needed, and sometimes where not."""
        if tree[0] == "compare":
            _, name, sign, other, is_property = tree
            space = self.blank() if sign.isalpha() else self.of.choice(["", self.blank()])
            if other is NULL and not is_property and self.of.random() < 0.5:
                text = name + self.blank() + self.word("IS") + self.blank() + ("" if sign == "=" else self.word("NOT") + self.blank()) + self.word("NULL")
            elif not is_property and sign != "ISA" and other is not NULL and self.of.random() < 0.1:
                turned = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(sign, sign)
                text = self.constant_text(other) + space + self.word(turned) + space + name
            else:
                text = name + space + self.word(sign) + space + (other if is_property else self.constant_text(other))
            own = 3
        elif tree[0] == "not":
            text, own = self.word("NOT") + self.blank() + self.write(tree[1], 3), 3
        else:
            own = 2 if tree[0] == "and" else 1
            text = self.write(tree[1], own) + self.blank() + self.word(tree[0].upper()) + self.blank() + self.write(tree[2], own + 1)
        return "(" + text + ")" if own < level or self.of.random() < 0.1 else text


def has_like(tree):
    return tree[2] == "LIKE" if tree[0] == "compare" else any(has_like(part) for part in tree[1:])


def names_in(tree):
    """The properties a condition looks at, in small letters."""
    if tree is None:
        return set()
    if tree[0] != "compare":
        return set().union(*(names_in(part) for part in tree[1:]))
    return {tree[1].lower()} | ({tree[3].lower()} if tree[4] else set())


# ---------------------------------------------------------------------------
# The driver.
# ---------------------------------------------------------------------------
def to_hex(text):
    data = text.encode("utf-16-be", "surrogatepass").hex()
    return data or "-"


def thing_blocks(thing):
    """The blocks of memory an object has in the driver: one for each text."""
    return sum(1 for name, value in thing["values"].items() if value is not NULL and PROPERTIES[name][0] == VT_BSTR)


class Driver:
    def __init__(self, path):
        self.process = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.objects = 0
        self.defined = []

    def ask(self, *words):
        self.process.stdin.write("\t".join(str(word) for word in words) + "\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().rstrip("\n")

    def define(self, thing):
        """The object and those in it; its number."""
        self.defined.append(thing)
        words = []
        for name, value in thing["values"].items():
            kind, cim = PROPERTIES[name]
            if value is NULL:
                data, kind = "0", VT_NULL
            elif kind == VT_UNKNOWN:
                data = self.define(value)
            elif kind == VT_BSTR:
                data = to_hex(value)
            else:
                data = int(value) if isinstance(value, bool) else value
            words.append("%s=%d:%d:%s" % (name, kind, cim, data))
        number = self.objects
        self.objects += 1
        check(self.ask("OBJECT", number, to_hex("/".join(thing["classes"]) + "/"), *words) == "ok", "an object is made")
        return number


WRONG_QUERIES = [
    "SELECT * FROM A WHERE Text LIKE", "SELECT * FROM A WHERE LIKE 'x'", "SELECT * FROM A WHERE Text NOT LIKE 'x'", "SELECT * FROM A WHERE Text LIKE 'x' AND",
    "SELECT * FROM A WHERE (Text LIKE 'x'", "SELECT * FROM A WHERE Text LIKE 'x')", "SELECT * FROM A WHERE Text LIKE 'x", "SELECT * FROM A WHERE Text LIKE 'x\\y'",
    "SELECT * FROM A WHERE Text LIKE \"x\ny\"", "SELECT FROM A WHERE Text LIKE 'x'", "SELECT *, FROM A WHERE Text LIKE 'x'", "SELECT * A WHERE Text LIKE 'x'",
    "SELECT * FROM A WITHIN WHERE Text LIKE 'x'", "SELECT * FROM A WHERE Text LIKE 'x' GROUP WITHIN 10", "SELECT * FROM A WHERE Text. LIKE 'x'",
    "SELECT * FROM A WHERE Text LIKE 'x' OR OR Text LIKE 'y'", "SELECT * FROM A WHERE Text LIKE 'x' Text LIKE 'y'", "SELECT * FROM A WHERE NOT LIKE 'x'",
    "SELECT * FROM A WHERE 'x' ISA In AND Text LIKE 'x'", "SELECT * FROM A WHERE 'x' LIKE 'x'", "SELECT * FROM A WHERE Text LIKE #", "SELECT * FROM LIKE",
    "UPDATE A SET Text LIKE 'x'", "LIKE", "", "SELECT * FROM A WHERE Text = 'like'", "ASSOCIATORS OF {A.B='like'} WHERE ResultClass LIKE 'x'",
    "SELECT * FROM A WHERE " + "(" * 300 + "Text LIKE 'x'" + ")" * 300, "SELECT * FROM A WHERE " + "NOT " * 300 + "Text LIKE 'x'", "SELECT * FROM A WHERE Text LIKE 1.5.5",
]


def test_queries(driver, chance, rounds, class_name):
    """Queries of chance, their answers among objects of chance."""
    unknown = {name.lower() for name in chance.unknown}
    things = [chance.thing() for _ in range(60)]
    numbers = [driver.define(thing) for thing in things]
    asked, answers, looked_at_here = 0, 0, 0
    for number in range(rounds):
        tree = chance.tree(chance.of.randrange(5))
        names = ["*"] if chance.of.random() < 0.6 else [chance.of.choice(["Text", "Number", "In.Text", "__CLASS", "word"] + list(chance.unknown))
                                                        for _ in range(chance.of.randrange(1, 4))]
        needs_unknown = bool(unknown & (names_in(tree) | {name.lower() for name in names}))
        within = " WITHIN %s" % chance.of.choice(["5", "0.5"]) if chance.of.random() < 0.2 else ""
        query = "%s %s %s %s%s %s %s" % (chance.word("SELECT"), ("%s,%s" % (chance.blank(), chance.blank())).join(names), chance.word("FROM"), chance.word(class_name), within,
                                        chance.word("WHERE"), chance.write(tree))
        reply = driver.ask("QUERY", 0, to_hex(query)).split("\t")
        if not has_like(tree) and not needs_unknown:
            check(reply == ["wrong"], "the service gets %r as it is" % query)
            continue
        looked_at_here += 1
        check(len(reply) == 3, "the query is taken: %r" % query)
        if len(reply) != 3:
            continue
        for_the_service = bytes.fromhex(reply[0]).decode("utf-16-be")
        try:
            given, weaker = Reader(for_the_service).query()
        except ValueError as error:
            check(False, "the service takes %r for %r: %s" % (for_the_service, query, error))
            continue
        check(not unknown & names_in(weaker), "the service is not asked about what it does not know: %r" % for_the_service)
        check((reply[2] == "1") == needs_unknown, "all properties are asked for when one of them matters: %r" % query)
        if needs_unknown:
            check(given == ["*"], "the service is asked for all properties: %r" % for_the_service)
        else:
            check(given[:len(names)] == names and (reply[1] == "1") == (len(given) > len(names)), "the properties the program has asked for: %r" % for_the_service)
        for thing, own_number in zip(things, numbers):
            asked += 1
            wanted = evaluate(tree, thing) == SO
            answers += wanted
            from_the_service = evaluate(weaker, thing) == SO
            is_answer = from_the_service and driver.ask("ASK", own_number) == "1"
            check(from_the_service or not wanted, "%r is weaker than %r" % (for_the_service, query))
            check(is_answer == wanted, "%r: %s and not %s for %r" % (query, is_answer, wanted, thing))
            if is_answer != wanted:
                break
        if number % 40 == 0:
            tries, is_good = driver.ask("WITHOUT-MEMORY", to_hex(query)).split("\t")
            check(is_good == "1" and int(tries) > 3, "without memory everything is given back: %r" % query)
    check(looked_at_here > rounds / 3, "enough queries to look at: %d of %d" % (looked_at_here, rounds))
    check(answers > asked / 50, "enough answers among the objects: %d of %d" % (answers, asked))
    return things, numbers


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=6000)
    parser.add_argument("--seed", type=int, default=20261229)
    arguments = parser.parse_args()

    path = temporary_path("exwbem_query_hostdriver")
    build_driver(path, SOURCES, include_dirs=(MODULE_FOLDER, os.path.dirname(DRIVER_SOURCE)), target_32bit=True, libraries=("-lm",),
                 extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-attributes"))
    driver = Driver(path)

    for text in WRONG_QUERIES:
        check(driver.ask("QUERY", 0, to_hex(text)) == "wrong", "the service is to say that it is wrong: %r" % text[:60])

    things, numbers = test_queries(driver, Chance(arguments.seed), arguments.rounds, "A")

    # A long query: nothing may be as deep, or as often there, as it has parts.
    for word, pattern, wanted in (("OR", "%", True), ("OR", "x", False), ("AND", "%", True), ("AND", "x", False)):
        text = "SELECT Number FROM A WHERE " + (" %s " % word).join(["Text LIKE '%s'" % pattern] * 5000)
        for_the_service = bytes.fromhex(driver.ask("QUERY", 0, to_hex(text)).split("\t")[0]).decode("utf-16-be")
        check(for_the_service.startswith("SELECT Number , Text FROM") and for_the_service.count("((") == 1, "5000 comparisons with %s" % word)
        found = [driver.ask("ASK", number) == "1" for number in numbers]
        check(found == [thing["values"]["Text"] is not NULL and wanted for thing in things], "... their answers")

    # Filters of permanent subscriptions have properties the service does not know.
    test_queries(driver, Chance(arguments.seed + 1, UNKNOWN_OF_FILTERS), arguments.rounds // 3, "__EventFilter")
    for text, wanted in (("SELECT EventNamespace FROM __EventFilter", "SELECT * FROM __EventFilter"),
                         ("select Name, Query from __eventfilter", "SELECT * from __eventfilter"),
                         ("SELECT Name FROM __EventFilter WHERE EventNamespace = 'a'", "SELECT * FROM __EventFilter "),
                         ("SELECT Name FROM __EventFilter", None), ("SELECT * FROM __EventFilter", None), ("SELECT EventNamespace FROM A", None),
                         ("SELECT TIME_CREATED FROM __EventFilter", None)):
        said = driver.ask("QUERY", 0, to_hex(text)).split("\t")[0]
        check(said == ("wrong" if wanted is None else to_hex(wanted)), "%r becomes %r (%s)" % (text, wanted, said))
    for text, wanted in (("SELECT TIME_CREATED FROM A", "SELECT * FROM A"), ("SELECT * FROM A WHERE TIME_CREATED > 5 GROUP WITHIN 3", "SELECT * FROM A GROUP WITHIN 3"),
                         ("SELECT B FROM A WHERE C = 1 AND SECURITY_DESCRIPTOR IS NULL", "SELECT * FROM A WHERE (C = 1 ) "),
                         ("SELECT EventNamespace FROM __EventFilter WHERE Query = 'a'", None), ("SELECT * FROM A WHERE B = 'TIME_CREATED'", None)):
        said = driver.ask("QUERY", QUERY_OF_THE_EVENT_SYSTEM, to_hex(text)).split("\t")[0]
        check(said == ("wrong" if wanted is None else to_hex(wanted)), "for events %r becomes %r (%s)" % (text, wanted, said))
    for text, names in (("SELECT * FROM A", "A"), ("select b from __c within 5 where d ISA 'E' or not (f.g isa \"h i\" and k = 'ISA x')", "__c E h_i"),
                        ("SELECT * FROM A WHERE B = 'x' GROUP WITHIN 5 BY C HAVING NumberOfEvents > 3", "A"), ("SELECT * FROM", ""), ("", ""), ("FROM", ""),
                        ("SELECT * FROM A WHERE B ISA C", "A"), ("SELECT * FROM A WHERE B ISA 'C' ; D ISA 'E'", "A C"), ("[Maker=\"S-1\"] SELECT * FROM A", ""),
                        ("SELECT * FROM 'A'", ""), ("SELECT * FROM A WHERE B ISA 'C", "A"), ("SELECT * FROM A WHERE ISA 'C' AND ISA 'D'", "A C D")):
        names = names.replace("_i", " i").replace("h i", "h\0i").split(" ") if names else []
        names = [name.replace("\0", " ") for name in names]
        for stop in ["none"] + names:
            right = names if stop == "none" else names[:names.index(stop) + 1]
            said = driver.ask("CLASSES", to_hex(stop), to_hex(text)).split(" ")
            check(said == [to_hex(name) for name in right] + ["all" if stop == "none" else "stopped"], "the classes of %r up to %r: %r" % (text, stop, said))
    driver.ask("QUERY", 0, to_hex("SELECT"))                    # the last one is let go
    check(int(driver.ask("BLOCKS")) == sum(thing_blocks(thing) for thing in driver.defined), "every block of memory has been given back")
    driver.process.stdin.close()
    check(driver.process.wait() == 0, "the driver ran to its end (sanitizers silent)")
    return report()


if __name__ == "__main__":
    sys.exit(main())
