#!/usr/bin/env python3
"""
exwbem_eventsystem_hosttest.py -- what ExWbem.dll adds to WMI's event system
(modules/exwbem/exwbem_eventsystem.c, exwbem_filternotes.c and exwbem_keptevents.c), on the
build host.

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
    the user's identity, a permanent one with its maker's, each only when it matters and only
    once; when that cannot be found out, such an event goes nowhere;
  * when all providers have said that somebody may have every event he gets them, but not for a
    subscription in another namespace; when one has said what nobody understands he gets none;
  * a program that comes later and refuses somebody who listens ends that, once; with an error
    that is none of WMI's only when it says so again;
  * an event that comes while a provider has still to be asked about its filter is a copy that
    waits for the last answer, and goes on then, in its turn, to those who may have it; it goes
    nowhere when the filter is switched off, or when a provider has taken back what it has said.
    Where the code does not show how the questions are counted all stays as it was;
  * it is told when a filter is on and when it is off, each time once, by its name and with the
    query and the namespace it was asked with, and nothing of one that has failed;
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
          [os.path.join(MODULE_FOLDER, name) for name in ("exwbem_eventsystem.c", "exwbem_filternotes.c", "exwbem_keptevents.c", "exwbem_query.c", "exwbem_condition.c")] + HOSTED_EXCORE_SOURCES


def from_hex(digits):
    return "" if digits == "-" else bytes.fromhex(digits).decode("utf-16-be")


def test_tables(program):
    for kind, wanted, what in (("usual", "14\t5\t2", "two tables: seven methods of each, and seven imports"), ("one", "0\t0\t0", "a table is missing: nothing"),
                               ("three", "0\t0\t0", "one table too many: nothing"), ("locked", "0\t0\t0", "tables that cannot be written: nothing"),
                               ("uncounted", "14\t5\t0", "no questions are counted"), ("twice", "14\t5\t0", "they are counted in two places"),
                               ("apart", "14\t5\t0", "the two places count different numbers")):
        driver = queries.Driver(program)
        said = driver.ask("LOAD", kind)
        check(said == wanted, "%s (%s)" % (what, said))
        driver.ask("FILTER", 1, 0, queries.to_hex("SELECT * FROM A WHERE B LIKE 'c'"))
        check((driver.ask("READY", 1) == "refused") == (wanted[0] == "0"), "%s: a query with LIKE" % kind)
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
            users[number] = [user, False]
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
        for permanent, user, right in ((0, 1, "0,1"), (0, 2, "0,2"), (0, 0, "0"), (1, 1, "0,1"), (1, 0, "0"), (1, 31, "0"), (0, 31, "0")):
            driver.ask("FILTER", 5, permanent, queries.to_hex("SELECT Text FROM A"))
            driver.ask("CALLER", 5, user)
            driver.ask("READY", 5)
            right = ",".join(str(numbers[int(place)]) for place in right.split(","))
            told = driver.ask("TELL", 5, ",".join(map(str, numbers)))
            check(told == (right if kind == "usual" or permanent else str(numbers[0])), "%s: user %d gets %s, not %s" % (kind, user, right, told))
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


S_OK, SUBJECT_TO_SDS, NOBODY_KNOWS = "0", "43003", "2"
ACCESS_DENIED, IN_TROUBLE = "80041003", "80004005"             # an error of WMI's, and none


def told_of(kind, number, is_permanent, namespace, query):
    """What is told of a filter, as the driver prints it."""
    name = "%03d" % number if is_permanent else "$%03d" % number
    return "MSFT_WmiFilter%s Name=%s QueryLanguage=%s Namespace=%s Query=%s" % ((kind,) + tuple(map(queries.to_hex, (name, "WQL", namespace, query))))


class Watched:
    """A filter of test_who_listens, and what is to be expected of it."""
    def __init__(self, chance, number, sink):
        choose = chance.of.choice
        self.number, self.sink = number, sink                   # 0: a permanent one, or one of the service's own
        self.is_permanent = sink == 0 and choose([True, True, False])
        self.user = choose([1, 2, 3]) if sink or self.is_permanent else 0
        self.condition = chance.tree(1) if chance.of.random() < 0.3 else None
        self.query = choose(["SELECT * FROM A", "SELECT Text FROM A"]) if self.condition is None else "SELECT * FROM A WHERE " + chance.write(self.condition)
        self.place = choose(["root\\cimv2", "\\\\.\\root\\a b"])
        self.maker = choose([None, 1, 2, 3]) if not sink and not self.is_permanent else None
        self.is_for_subscription = not sink and not self.is_permanent
        self.takes_nobodys = self.is_permanent and choose([False] * 5 + [True])
        self.far = choose(["", "", "root\\far"]) if self.is_permanent else ""
        self.text = '[EventAccess="?"] ' if self.takes_nobodys else ""
        if self.is_for_subscription:
            self.text += '[Maker="%s"] ' % ("" if self.maker is None else "S-%d" % self.maker)
        if self.far:
            self.text += '[EventNamespace="%s"] ' % self.far
        self.text += self.query
        self.answers, self.is_on, self.is_listening, self.is_in_doubt, self.is_ended = set(), False, False, False, False

    def maker_of(self):
        return self.maker if self.is_for_subscription else self.user if self.is_permanent else None

    def covering(self):
        """What a provider is told of it."""
        return NO_EVENTS if self.far or self.takes_nobodys else self.query

    def event(self, kind):
        return told_of(kind, self.number, self.is_permanent, self.far or self.place, self.query)

    def gets(self, given, allowed, things):
        """Which of the objects go on."""
        who = self.maker if self.is_for_subscription else self.user
        if self.condition is not None:
            given = [own for own in given if queries.evaluate(self.condition, things[own]) == queries.SO]
        if self.answers - {S_OK, SUBJECT_TO_SDS}:
            return []
        has_all = self.answers == {S_OK} and not self.is_for_subscription
        return [own for own in given if allowed[own] is None or has_all or allowed[own] >> (who or 0) & 1]


def events_of(driver):
    said = driver.ask("EVENTS")
    return [] if said == "none" else said.split("\t")


def test_who_listens(program, chance, rounds):
    """Filters come and go, are switched on and off or fail, and providers say who may listen."""
    driver = queries.Driver(program)
    driver.ask("LOAD", "usual")
    things = {driver.define(thing): thing for thing in (chance.thing() for _ in range(8))}
    numbers, allowed = list(things), {}
    for own, mask in zip(numbers, (-1, -1, 1, 2, 4, 6, 14, 0)):
        driver.ask("PROTECT", own, mask)
        allowed[own] = None if mask < 0 else mask
    choose, filters, ended = chance.of.choice, {}, 0

    def begin(number):
        sink = choose([0] + [free for free in range(1, 10) if all(other.sink != free for other in filters.values())])
        one = Watched(chance, number, sink)
        how = choose(["ok"] * 6 + ["unready", "unpolled"])
        answer = choose([None, S_OK, S_OK, SUBJECT_TO_SDS, ACCESS_DENIED, NOBODY_KNOWS])
        driver.ask("ENTER", queries.to_hex(one.place), one.sink)
        driver.ask("FILTER", number, int(one.is_permanent), queries.to_hex(one.text))
        driver.ask("CALLER", number, one.user)
        check(driver.ask("ON", number, how) == how, "%r: %s" % (one.text, how))
        listens = how == "ok"
        if listens and answer is not None:
            asked = driver.ask("SAYS", number, answer, "first").split("\t")
            check(asked[0] == ("no" if one.is_permanent and one.user else "yes"), "%r: a provider is asked about it: %s" % (one.text, asked))
            check(asked[1] == ("4" if one.maker or one.is_permanent else "0"), "%r: ... with a SID: %s" % (one.text, asked))
            if answer != ACCESS_DENIED:
                one.answers.add(answer)
                for other in filters.values():
                    if one.maker_of() is not None and other.maker_of() == one.maker_of() and other.covering() == one.covering():
                        other.answers.add(answer)
        listens = listens and answer != ACCESS_DENIED
        if not listens and how == "ok":
            driver.ask("OFF", number)                           # the event system takes a refused one back
        driver.ask("LEAVE", int(listens))
        said = [event for event in events_of(driver) if not event.startswith("?")]
        if how != "ok" or one.takes_nobodys:
            right = []
        elif listens:
            right = [one.event("Activated")]
        else:
            right = [one.event("Activated")] + ([] if one.far else [one.event("Deactivated")])
        check(said == right, "%r, %s, %s: is told %r, not %r" % (one.text, how, answer, said, right))
        if not listens:
            driver.ask("END", number)
            return
        one.is_on, one.is_listening = True, one.sink != 0
        filters[number] = one

    for _ in range(rounds):
        number = chance.of.randrange(12)
        if number not in filters:
            begin(number)
            continue
        one, what = filters[number], chance.of.randrange(8)
        if what == 0:                                           # off, or on
            driver.ask("OFF" if one.is_on else "ON", number, "ok")
            one.is_on = not one.is_on
            said, right = events_of(driver), [("?" if one.is_on else "") + one.event("Activated" if one.is_on else "Deactivated")]
            if one.takes_nobodys or (one.far and not one.is_on):
                right = []
            check(said == right, "%r is %s: %r" % (one.text, "on" if one.is_on else "off", said))
            check(driver.ask("FAR", number) == (queries.to_hex(one.text) if one.far and one.is_on and not one.takes_nobodys else "no"),
                  "%r listens in the other namespace as long as it is on" % one.text)
        elif what == 1 and one.is_on:                           # on once more: nothing new
            driver.ask("ON", number, "ok")
            check(events_of(driver) == [], "%r is on already" % one.text)
        elif what == 2:                                         # a program that has come later
            answer = choose([S_OK, SUBJECT_TO_SDS, ACCESS_DENIED, IN_TROUBLE])
            driver.ask("SAYS", number, answer, "later")
            if answer in (S_OK, SUBJECT_TO_SDS):
                for other in filters.values():                  # of a maker those with the same question, too
                    if other is one or (one.maker_of() is not None and other.maker_of() == one.maker_of() and other.covering() == one.covering()):
                        other.answers.add(answer)
            ends = one.is_listening and not one.is_ended and (answer == ACCESS_DENIED or (answer == IN_TROUBLE and one.is_in_doubt))
            if one.is_listening and not one.is_ended and answer == IN_TROUBLE:
                one.is_in_doubt = True
            one.is_ended = one.is_ended or ends
            ended += ends
            said = events_of(driver)
            check(said == (["ended:%d" % one.sink] if ends else []), "%r: a later program says %s: %r" % (one.text, answer, said))
        elif what == 3:
            said = driver.ask("QUERY-OF", one.sink) if one.sink else "no"
            check(said == ("\t".join(map(queries.to_hex, (one.place, one.query))) if one.sink else "no"), "%r: what its sink listens to: %r" % (one.text, said))
        elif what == 4:
            driver.ask("END", number)
            events_of(driver)
            del filters[number]
        elif not one.far and not one.takes_nobodys:             # events that have met what the event system knows of its query
            given = chance.of.sample(numbers, chance.of.randrange(1, 6))
            if one.condition is not None:
                known = queries.Reader(from_hex(driver.ask("TEXT", number).split("\t")[0])).query()[1]
                given = [own for own in given if queries.evaluate(known, things[own]) == queries.SO] or [numbers[0]]
            told = driver.ask("TELL", number, ",".join(map(str, given)))
            goes_on = [] if told == "none" else [int("".join(filter(str.isdigit, word))) for word in told.split(",")]
            right = one.gets(given, allowed, things) if one.condition is None or queries.has_like(one.condition) or given != [numbers[0]] else goes_on
            check(goes_on == right, "%r, %r: user %s gets %s of %s, not %s" % (one.text, one.answers, one.user or one.maker, goes_on, given, right))
    check(ended >= rounds // 200, "enough listeners whose listening has been ended: %d" % ended)
    for number in filters:
        driver.ask("END", number)
    events_of(driver)

    for text, user, is_ours in (('[Maker="S-3"] SELECT * FROM A', 0, True), ('[Maker=""] SELECT * FROM A', 0, True), ("SELECT * FROM A", 0, False),
                                ('[EventAccess="a"] [Maker="S-3"] SELECT * FROM A', 0, True), ('[Maker="S-3"] SELECT * FROM A', 5, False)):
        check(driver.ask("FOR-SUBSCRIPTION", user, queries.to_hex(text)) == ("yes" if is_ours else "no"), "%r from user %d" % (text, user))
    driver.ask("FILTER", 5, 0, queries.to_hex('[Maker="S-3"] SELECT * FROM A'))
    driver.ask("CALLER", 5, 2)
    check(driver.ask("ON", 5, "ok") == "refused", "nobody else can listen as somebody he is not")
    driver.ask("END", 5)
    events_of(driver)
    for comes, kind in ((1, "Created"), (0, "Deleted")):
        check(driver.ask("THREAD", comes) == "ok" and driver.ask("EVENTS") == "MSFT_WmiThreadPoolThread%s ThreadId=4711" % kind, "a thread: %s" % kind)
    end(driver, sum(queries.thing_blocks(thing) for thing in driver.defined))


class Asked:
    """A filter of test_kept_events: what is open, and what waits."""
    def __init__(self, text, user):
        self.text, self.user, self.open, self.kept, self.is_taken_back, self.answers = text, user, 0, [], False, set()
        self.marks = "t" if "*" in text else ""


def test_kept_events(program, chance, rounds):
    """Events while providers are asked about the filters, several at a time."""
    driver = queries.Driver(program)
    driver.ask("LOAD", "usual")
    numbers, allowed = [driver.define(chance.thing()) for _ in range(30)], {}
    for own in numbers:
        mask = chance.of.choice([-1, -1, -1, 2, 4, 6])
        driver.ask("PROTECT", own, mask)
        allowed[own] = None if mask < 0 else mask
    filters, waited, lost = {}, 0, 0

    def some():
        return [chance.of.choice(numbers) for _ in range(chance.of.randrange(1, 6))]

    def expected(one, given, mark):
        """What the driver says of these when they go on."""
        if one.is_taken_back or one.answers - {S_OK, SUBJECT_TO_SDS}:
            return []
        return ["%d%s%s" % (own, one.marks, mark) for own in given if allowed[own] is None or one.answers == {S_OK} or allowed[own] >> one.user & 1]

    for _ in range(rounds):
        number, what = chance.of.randrange(6), chance.of.randrange(12)
        one = filters.get(number)
        if one is None:
            one = filters[number] = Asked(chance.of.choice(["SELECT * FROM A", "SELECT Text FROM A"]), chance.of.choice([1, 2]))
            driver.ask("FILTER", number, 0, queries.to_hex(one.text))
            driver.ask("CALLER", number, one.user)
            driver.ask("READY", number)
        elif what < 3 and one.open < 4:
            driver.ask("ASK", number)
            one.open += 1
        elif what < 6 and one.open:
            late, asks_again = some() if what == 5 and one.open == 1 and one.kept else [], what == 4 and one.open == 1 and one.kept
            if late or asks_again:
                driver.ask("WHILE", number, "events" if late else "question", ",".join(map(str, late)) or "-")
            if chance.of.random() < 0.3:                        # first it says what he may have
                answer = chance.of.choice([S_OK, S_OK, SUBJECT_TO_SDS, NOBODY_KNOWS])
                driver.ask("SAYS", number, answer, "first")
                one.answers.add(answer)
            said = driver.ask("ANSWER", number)
            one.open -= 1
            right = []
            if one.open == 0:
                right = expected(one, one.kept, "c")
                if right and late:                              # behind those that have waited, and a copy, too
                    right = expected(one, one.kept + late, "c")
                elif right and asks_again:                      # the rest waits for that one
                    passed = next(index for index, own in enumerate(one.kept) if expected(one, [own], "c")) + 1
                    right, one.kept, one.open = right[:1], [None] * passed + one.kept[passed:], 1
                    del one.kept[:passed]
                else:
                    driver.ask("WHILE", 199, "question", "-")   # nobody has come by
                if one.open == 0:
                    one.kept = []
                waited += len(right)
            check(said == (",".join(right) or "none"), "%r, %s: after an answer %s go on, not %s" % (one.text, one.answers, said, right))
        elif what == 6 and chance.of.random() < 0.3:            # off: what waits is nobody's
            driver.ask("OFF", number)
            lost += len(one.kept)
            one.kept = []
        elif what == 7 and chance.of.random() < 0.1:
            driver.ask("TAKE-BACK", number)
            one.is_taken_back = True
            blocks = driver.ask("BLOCKS")
            check(one.open or (driver.ask("TELL", number, numbers[0]) == "none" and driver.ask("BLOCKS") == blocks), "%r: taken back: nothing waits" % one.text)
        elif what == 8 and chance.of.random() < 0.3:
            driver.ask("END", number)
            del filters[number]
        else:
            given = some()
            said = driver.ask("TELL", number, ",".join(map(str, given)))
            if not one.answers <= {S_OK, SUBJECT_TO_SDS}:
                right = []
            elif one.open:
                right, one.kept = [], one.kept + given
            else:
                right = expected(one, given, "")
            check(said == (",".join(right) or "none"), "%r, %d open, %s: %s go on, not %s" % (one.text, one.open, one.answers, said, right))
    for number in filters:
        driver.ask("END", number)
    check(waited > rounds // 10 and lost > rounds // 50, "enough events have waited (%d), and some for nothing (%d)" % (waited, lost))

    # Whose events it takes is asked when they come, not when they go on.
    driver.ask("FILTER", 7, 0, queries.to_hex('[EventAccess="b"] SELECT Text FROM A'))
    driver.ask("READY", 7)
    driver.ask("ASK", 7)
    free = [own for own in numbers if allowed[own] is None]
    for sender, own in zip((1, 2, 3, 0), free):
        driver.ask("SENDER", sender)
        driver.ask("TELL", 7, own)
    check(driver.ask("ANSWER", 7) == "%dc,%dc" % (free[1], free[3]), "only those of whom it takes them have waited")
    driver.ask("END", 7)

    # Ever more: there is an end to what is kept, and a filter without memory keeps what it can.
    driver.ask("FILTER", 7, 0, queries.to_hex("SELECT Text FROM A"))
    driver.ask("READY", 7)
    driver.ask("ASK", 7)
    for _ in range(50):
        driver.ask("TELL", 7, ",".join(map(str, (free * 50)[:50])))
    check(driver.ask("ANSWER", 7).count(",") == 2047, "2048 events have waited, of 2500")
    check(driver.ask("KEPT-WITHOUT-MEMORY", 7, ",".join(map(str, free))).isdigit(), "events that wait, without memory")
    driver.ask("END", 7)
    driver.ask("FILTER", 7, 0, queries.to_hex("SELECT * FROM A"))
    driver.ask("READY", 7)
    check(driver.ask("KEPT-WITHOUT-MEMORY", 7, ",".join(map(str, free))).isdigit(), "... with their time")
    driver.ask("END", 7)
    end(driver, sum(queries.thing_blocks(thing) for thing in driver.defined))

    # Where the questions are not to be seen Windows 2000 does what it does: it drops the events.
    driver = queries.Driver(program)
    driver.ask("LOAD", "twice")
    own = driver.define(chance.thing())
    driver.ask("FILTER", 1, 0, queries.to_hex("SELECT Text FROM A"))
    driver.ask("READY", 1)
    for asks, right in ((1, "none"), (0, str(own))):
        driver.ask("ASK" if asks else "ANSWER", 1)
        check(driver.ask("TELL", 1, own) == right, "without the module's part: %s" % right)
    driver.ask("END", 1)
    end(driver, sum(queries.thing_blocks(thing) for thing in driver.defined))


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
    test_who_listens(program, queries.Chance(arguments.seed + 2, queries.UNKNOWN_OF_EVENTS), arguments.rounds * 2)
    test_kept_events(program, queries.Chance(arguments.seed + 3, queries.UNKNOWN_OF_EVENTS), arguments.rounds * 4)
    return report()


if __name__ == "__main__":
    sys.exit(main())
