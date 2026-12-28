#!/usr/bin/env python3
"""
mof_statements.py -- read a MOF file (the text form of WMI classes) statement by
statement, for the tools that take parts of one.

A MOF file is a row of statements, each ended by ";" outside every bracket and
string, and of "#pragma" lines:

    #pragma namespace("\\\\\\\\.\\\\Root\\\\CIMV2")
    Instance of __Win32Provider as $P { Name = "CIMWin32"; ... };
    [dynamic, provider("CIMWin32")] class Win32_Process : CIM_Process { ... };

`parse` gives them in order as Statement objects, each with its text as it stands
in the file, so that what is kept is kept letter by letter.
"""
import re


class MofError(Exception):
    """The text is not the MOF this module can read."""


class Statement:
    """One statement. kind: "pragma", "class", "instance" or "other"; name: the
    class defined, the class an instance is of, or the pragma's name."""

    def __init__(self, text):
        self.text = text
        self.kind, self.name = self._classify()

    def _classify(self):
        if self.text.startswith("#"):
            match = re.match(r"#\s*pragma\s+(\w+)", self.text, re.IGNORECASE)
            return "pragma", match.group(1).lower() if match else ""
        body = self.text[qualifier_length(self.text):]
        match = re.match(r"\s*class\s+(\w+)", body, re.IGNORECASE)
        if match:
            return "class", match.group(1)
        match = re.match(r"\s*instance\s+of\s+(\w+)", body, re.IGNORECASE)
        if match:
            return "instance", match.group(1)
        return "other", ""


def decode(data):
    """The text of a MOF file: UTF-16 with its byte order mark, or ANSI."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16")
    return data.decode("cp1252")


def encode(text):
    """UTF-16 with a byte order mark, lines ended as Windows ends them."""
    return b"\xff\xfe" + re.sub(r"\r?\n", "\r\n", text).encode("utf-16-le")


def skip_string(text, start):
    """The index behind the string that begins at `start`."""
    index = start + 1
    while index < len(text):
        if text[index] == "\\":
            index += 2
        elif text[index] == '"':
            return index + 1
        else:
            index += 1
    raise MofError("a string has no end")


def skip_comment(text, start):
    """The index behind the comment that begins at `start`, or `start`."""
    if text.startswith("//", start):
        end = text.find("\n", start)
        return len(text) if end < 0 else end
    if text.startswith("/*", start):
        end = text.find("*/", start)
        if end < 0:
            raise MofError("a comment has no end")
        return end + 2
    return start


def qualifier_length(text):
    """How long the qualifiers in front of a class or an instance are ("[...]")."""
    index = len(text) - len(text.lstrip())
    if not text.startswith("[", index):
        return 0
    depth = 0
    while index < len(text):
        character = text[index]
        if character == '"':
            index = skip_string(text, index)
            continue
        behind = skip_comment(text, index)
        if behind != index:
            index = behind
            continue
        if character in "[{(":
            depth += 1
        elif character in "]})":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    raise MofError("qualifiers have no end")


def parse(text):
    """The statements of a MOF text, in order; comments between them are left out."""
    statements = []
    index, start, depth = 0, None, 0
    while index < len(text):
        character = text[index]
        behind = skip_comment(text, index)
        if behind != index:
            index = behind
            continue
        if start is None:
            if character.isspace():
                index += 1
                continue
            if character == "#":
                end = text.find("\n", index)
                end = len(text) if end < 0 else end
                statements.append(Statement(text[index:end].strip()))
                index = end
                continue
            start = index
        if character == '"':
            index = skip_string(text, index)
            continue
        if character in "[{(":
            depth += 1
        elif character in "]})":
            depth -= 1
        elif character == ";" and depth == 0:
            statements.append(Statement(text[start:index + 1]))
            start = None
        index += 1
    if start is not None:
        raise MofError("the last statement has no end")
    return statements


def without_property(text, name):
    """An instance's text without the assignment of a property."""
    return re.sub(r'(?im)^[ \t]*%s\s*=\s*("[^"]*"|\w+)\s*;[ \t]*\r?\n' % re.escape(name), "",
                  re.sub(r'(?i)(?<=[{;])[ \t]*%s\s*=\s*("[^"]*"|\w+)\s*;(?=[^\r\n])' % re.escape(name), "", text))
