#!/usr/bin/env python3
"""
exwbem_eventsystem_hosttest.py -- what ExWbem.dll adds to WMI's event system
(modules/exwbem/exwbem_eventsystem.c), on the build host.

The module gets in between two modules of Windows 2000's; exwbem_eventsystem_hostdriver.c has a
model of them that calls its own parts as they do, through their imports and tables. Queries and
objects of chance come from exwbem_query_hosttest.py, and what is an answer says that file's own
word of Windows XP's rules:
  * a filter gives a query the parser understands, the same as text and taken apart, and of the
    events that meet it those go on that meet the query with LIKE;
  * a query without LIKE stays as it is, and so do its events;
  * events that are counted (GROUP) keep what stands behind the condition;
  * a query Windows XP refuses is refused;
  * an event has its time before anything looks at it, when the filter wants all properties, and
    only then; a time in the query is nothing the parser gets to see;
  * an event that says who may get it goes to nobody else: a program's filter is asked for with
    the user's identity, a permanent one with the system's, each only when it matters and only
    once; when that cannot be found out, such an event goes nowhere;
  * a filter that says whose events it takes gets nobody else's, but always those nobody has
    sent; its query is what stands behind that; one that says nothing sensible gets none;
  * a filter for another namespace is looked at with its own query when it is written, and
    switched on with one no event meets; it listens there until it goes;
  * unless there are exactly the two tables, or when they cannot be written, nothing is changed;
  * without memory everything is given back.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwbem_eventsystem_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HOSTED_EXCORE_SOURCES, ROOT, build_driver, check, report, temporary_path    # noqa: E402
import exwbem_query_hosttest as queries                                                           # noqa: E402

HOST_FOLDER = os.path.join(ROOT, "test", "host")
MODULE_FOLDER = os.path.join(ROOT, "modules", "exwbem")
SOURCES = [os.path.join(HOST_FOLDER, name) for name in ("exwbem_eventsystem_hostdriver.c", "exwbem_hostmodel.c")] + \
          [os.path.join(MODULE_FOLDER, name) for name in ("exwbem_eventsystem.c", "exwbem_query.c", "exwbem_condition.c")] + HOSTED_EXCORE_SOURCES


def from_hex(digits):
    return "" if digits == "-" else bytes.fromhex(digits).decode("utf-16-be")


def test_tables(program):
    for kind, wanted, what in (("usual", "6\t3", "two tables: three methods of each, and three imports"), ("one", "0\t0", "a table is missing: nothing"),
                               ("three", "0\t0", "one table too many: nothing"), ("locked", "0\t0", "tables that cannot be written: nothing")):
        driver = queries.Driver(program)
        said = driver.ask("LOAD", kind)
        check(said == wanted, "%s (%s)" % (what, said))
        driver.ask("FILTER", 1, 0, queries.to_hex("SELECT * FROM A WHERE B LIKE 'c'"))
        check((driver.ask("READY", 1) == "refused") == (kind != "usual"), "%s: a query with LIKE" % kind)
        driver.ask("END", 1)
        end(driver, 0)


def end(driver, blocks):
    check(int(driver.ask("BLOCKS")) == blocks, "every block of memory has been given back")
    driver.process.stdin.close()
    check(driver.process.wait() == 0, "the driver ran to its end (sanitizers silent)")


WRONG_QUERIES = [text for text in queries.WRONG_QUERIES if "LIKE" in text and " GROUP " not in text and "ASSOCIATORS" not in text and "'like'" not in text]


NO_EVENTS = 'SELECT * FROM __NamespaceCreationEvent WHERE TargetNamespace.Name = ""'


def test_other_namespaces(driver, chance, rounds):
    """Filters for the events of another namespace, among ordinary ones."""
    things = [chance.thing() for _ in range(6)]
    numbers = [driver.define(thing) for thing in things]
    for index in range(rounds):
        tree, number = chance.tree(chance.of.randrange(3)), 100 + index % 20
        query = "SELECT %s FROM A WHERE %s" % (chance.of.choice(["*", "Text"]), chance.write(tree))
        namespace = chance.of.choice(["root\\cimv2", "\\\\.\\root\\a b", "root/x", "\u00e4", ""])
        text = '[EventNamespace="%s"] %s' % (namespace, query)
        driver.ask("END" if index >= 20 else "BLOCKS", number)
        check(index < 20 or driver.ask("FAR", number) == "no", "a filter that has gone listens nowhere")
        driver.ask("FILTER", number, chance.of.randrange(2), queries.to_hex(text))
        if not namespace:                                       # that is no query, for anybody
            check(driver.ask("CHECK", number) in (queries.to_hex(text), "refused"), "%r is left to the parser" % text)
            driver.ask("END", number)
            driver.ask("FILTER", number, 0, queries.to_hex(query))
            continue
        looked_at = driver.ask("CHECK", number)                 # somebody writes it
        plain = queries.to_hex(query)
        driver.ask("FILTER", 199, 0, plain)
        check(looked_at == driver.ask("CHECK", 199), "%r is looked at like its query alone" % text)
        driver.ask("END", 199)
        check(driver.ask("FAR", number) == "no", "%r does not listen before it is switched on" % text)
        for _ in range(chance.of.randrange(1, 3)):
            said = [from_hex(part) for part in driver.ask("READY", number).split("\t")]
            check(said == [NO_EVENTS, NO_EVENTS], "%r is switched on with a query no event meets: %r" % (text, said))
        check(from_hex(driver.ask("FAR", number)) == text, "%r listens in the other namespace" % text)
        given = ",".join(map(str, numbers))
        check(driver.ask("GIVE", number, given) == given, "%r: every event from there goes on as it is" % text)
        if index % 25 == 0:
            check(driver.ask("WITHOUT-MEMORY", number, given).isdigit(), "%r without memory" % text)
    for number in range(100, 100 + min(rounds, 20)):
        driver.ask("END", number)


def test_protected_events(program, chance, rounds):
    """Events that not everybody may get."""
    driver = queries.Driver(program)
    driver.ask("LOAD", "usual")
    numbers = [driver.define(chance.thing()) for _ in range(12)]
    users, asked, alive = {}, 0, set()                          # of the filters; the system is user 0
    allowed = {number: None for number in numbers}
    for index in range(rounds):
        number = chance.of.randrange(20)
        if number not in alive:
            is_permanent, user = chance.of.randrange(2), chance.of.choice([0, 1, 2, 3, 30, 31])
            driver.ask("FILTER", number, is_permanent, queries.to_hex(chance.of.choice(["SELECT * FROM A", "SELECT Text FROM A", "SELECT * FROM A WHERE Text LIKE '%'"])))
            driver.ask("CALLER", number, user)
            driver.ask("READY", number)
            users[number] = [0 if is_permanent else user, False]
            alive.add(number)
        thing = chance.of.choice(numbers)
        mask = chance.of.choice([-1, 0, 1, 2, 4, 6, 1 << 30, 0x7FFFFFFF])
        driver.ask("PROTECT", thing, mask)
        allowed[thing] = None if mask < 0 else mask
        given = chance.of.sample(numbers, chance.of.randrange(1, 6))
        user = users[number][0]
        right = [own for own in given if allowed[own] is None or (user != 31 and allowed[own] >> user & 1)]
        told = driver.ask("TELL", number, ",".join(map(str, given)))
        goes_on = [] if told == "none" else [int("".join(filter(str.isdigit, word))) for word in told.split(",")]
        # A query with LIKE has its own say; it never adds an event.
        check(set(goes_on) <= set(right), "user %d gets %s of %s, and no more" % (user, right, given))
        if any(allowed[own] is not None for own in given) and not users[number][1] and user != 31:
            users[number][1] = True
            asked += 1
        said = [int(word) for word in driver.ask("IDENTITIES").split("\t")]
        check(said == [asked, sum(1 for own in alive if users[own][1])], "each identity is asked for once: %s, not %d" % (said, asked))
        if chance.of.random() < 0.2:
            driver.ask("END", number)
            alive.remove(number)
    for number in alive:
        driver.ask("END", number)
    check(driver.ask("IDENTITIES") == "%d\t0" % asked, "every identity has been given back")
    end(driver, sum(queries.thing_blocks(thing) for thing in driver.defined))

    # Without LIKE everything that is allowed goes on; and a class whose method is another one.
    for kind in ("usual", "other"):
        driver = queries.Driver(program)
        driver.ask("LOAD", kind)
        numbers = [driver.define(chance.thing()) for _ in range(4)]
        for own, mask in zip(numbers, (-1, 2, 4, 0)):
            driver.ask("PROTECT", own, mask)
        for permanent, user, right in ((0, 1, "0,1"), (0, 2, "0,2"), (0, 0, "0"), (1, 1, "0"), (0, 31, "0")):
            driver.ask("FILTER", 5, permanent, queries.to_hex("SELECT Text FROM A"))
            driver.ask("CALLER", 5, user)
            driver.ask("READY", 5)
            right = ",".join(str(numbers[int(place)]) for place in right.split(","))
            told = driver.ask("TELL", 5, ",".join(map(str, numbers)))
            check(told == (right if kind == "usual" else str(numbers[0])), "%s: user %d gets %s, not %s" % (kind, user, right, told))
            check(driver.ask("TELL", 5, str(numbers[3])) == "none", "%s: one for nobody" % kind)
            driver.ask("END", 5)
        end(driver, sum(queries.thing_blocks(thing) for thing in driver.defined))


def test_senders(driver, chance, rounds):
    """Filters that say whose events they take, among others: for this namespace and for another one."""
    numbers = [driver.define(chance.thing()) for _ in range(6)]
    given = ",".join(map(str, numbers))
    for index in range(rounds):
        tree, number = chance.tree(chance.of.randrange(3)), 150 + index % 10
        query = "SELECT %s FROM A WHERE %s" % (chance.of.choice(["*", "Text"]), chance.write(tree))
        access = chance.of.choice(["", "a", "bd", "abcdefgh", "?", "a?"])
        is_far = chance.of.random() < 0.3
        text = '[EventAccess="%s"] %s%s' % (access, '[EventNamespace="root\\x"] ' if is_far else "", query)
        if index >= 10:
            driver.ask("END", number)
        driver.ask("FILTER", number, chance.of.randrange(2), queries.to_hex(text))
        driver.ask("FILTER", 199, 0, queries.to_hex(query))
        check(driver.ask("CHECK", number) == driver.ask("CHECK", 199), "%r is looked at like its query alone" % text)
        said, plain = driver.ask("READY", number), driver.ask("READY", 199)
        is_nobodys = "?" in access
        check(said == ("\t".join([queries.to_hex(NO_EVENTS)] * 2) if is_far or is_nobodys else plain), "%r is switched on like its query alone, or with none" % text)
        check(from_hex(driver.ask("FAR", number).replace("no", "-")) == (text if is_far and not is_nobodys else ""), "%r listens in the other namespace, with whose events it takes" % text)
        if not is_far and not is_nobodys:
            for _ in range(3):
                sender = chance.of.randrange(9)
                driver.ask("SENDER", sender)
                takes = sender == 0 or access == "" or chr(ord("a") + sender - 1) in access
                right = driver.ask("TELL", 199, given) if takes else "none"
                told = driver.ask("TELL", number, given)
                check(told == right, "%r: from user %d come %s, not %s" % (text, sender, right, told))
            driver.ask("SENDER", 0)
            if index % 20 == 0:
                check(driver.ask("WITHOUT-MEMORY", number, given).isdigit(), "%r without memory" % text)
        driver.ask("END", 199)
    for number in range(150, 150 + min(rounds, 10)):
        driver.ask("END", number)


def test_filters(driver, chance, rounds):
    things = [chance.thing() for _ in range(40)]
    numbers = [driver.define(thing) for thing in things]
    test_other_namespaces(driver, chance, rounds // 5)
    test_senders(driver, chance, rounds // 5)
    unknown = {name.lower() for name in chance.unknown}
    for text in WRONG_QUERIES:
        driver.ask("FILTER", 0, 0, queries.to_hex(text))
        check(driver.ask("READY", 0) == "refused", "%r is refused" % text[:60])
        check(driver.ask("TREE", queries.to_hex(text)) == "refused", "%r is refused, as a text" % text[:60])
        driver.ask("END", 0)
    alive, looked_at, passed_on = set(), 0, 0
    for index in range(rounds):
        tree, number = chance.tree(chance.of.randrange(5)), index % 50
        names = chance.of.choice(["*", "*", "Text", "Number, In", "Text, TIME_CREATED"])
        needs_unknown = bool(unknown & (queries.names_in(tree) | set(names.lower().split(", "))))
        condition = "SELECT %s FROM A WITHIN 5 WHERE %s" % (names, chance.write(tree))
        group = " GROUP WITHIN 10 BY In.Text HAVING NumberOfEvents > 3" if chance.of.random() < 0.25 else ""
        text, digits = condition + group, queries.to_hex(condition + group)
        if number in alive:                                     # some filters stay for a while, beside the others
            driver.ask("END", number)
        driver.ask("FILTER", number, chance.of.randrange(2), digits)
        alive.add(number)
        said = driver.ask("READY", number).split("\t")
        check(len(said) == 2, "%r is not refused" % text)
        if len(said) != 2:
            continue
        covering = from_hex(said[0])
        check(from_hex(said[1]) == covering, "%r: the text and what has been taken apart are the same" % text)
        check((covering == text) == (not queries.has_like(tree) and not needs_unknown), "%r becomes %r" % (text, covering))
        check(covering.endswith(group), "%r keeps what stands behind the condition: %r" % (text, covering))
        check(from_hex(driver.ask("TEXT", number).split("\t")[0]) == covering, "%r: without the parser" % text)
        check(from_hex(driver.ask("TREE", digits)) == covering, "%r: a condition from the text" % text)
        given, weaker = queries.Reader(covering[:len(covering) - len(group)]).query()
        check(not unknown & queries.names_in(weaker), "%r: the parser gets no word it does not know: %r" % (text, covering))
        check(", ".join(given) == ("*" if needs_unknown else names), "%r: no property more" % text)
        met = [own for own, thing in zip(numbers, things) if queries.evaluate(weaker, thing) == queries.SO]
        wanted = [own for own, thing in zip(numbers, things) if queries.evaluate(tree, thing) == queries.SO]
        check(set(wanted) <= set(met), "%r is weaker than %r" % (covering, text))
        if met:
            chance.of.shuffle(met)
            told = driver.ask("TELL", number, ",".join(map(str, met)))
            marks = ("t" if given == ["*"] else "") + ("s" if needs_unknown and names != "*" else "")
            right = ",".join(str(own) + marks for own in met if own in wanted) or "none"
            check(told == right, "%r: %s go on, not %s" % (text, right, told))
            looked_at += len(met)
            passed_on += len(wanted)
            if index % 40 == 0:
                check(driver.ask("WITHOUT-MEMORY", number, ",".join(map(str, met))).isdigit(), "%r without memory" % text)
        if chance.of.random() < 0.6:
            driver.ask("END", number)
            alive.remove(number)
    for number in alive:
        driver.ask("END", number)
    check(rounds < passed_on < looked_at, "enough events to look at: %d of %d go on" % (passed_on, looked_at))
    end(driver, sum(queries.thing_blocks(thing) for thing in driver.defined))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=1500)
    parser.add_argument("--seed", type=int, default=2000)
    arguments = parser.parse_args()
    program = temporary_path("exwbem_eventsystem_hostdriver")
    build_driver(program, SOURCES, include_dirs=(MODULE_FOLDER, HOST_FOLDER), target_32bit=True, libraries=("-lm",),
                 extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-attributes", "-DEXCORE_HOSTED"))
    test_tables(program)
    driver = queries.Driver(program)
    driver.ask("LOAD", "usual")
    test_filters(driver, queries.Chance(arguments.seed, queries.UNKNOWN_OF_EVENTS), arguments.rounds)
    test_protected_events(program, queries.Chance(arguments.seed + 1, queries.UNKNOWN_OF_EVENTS), arguments.rounds)
    return report()


if __name__ == "__main__":
    sys.exit(main())
