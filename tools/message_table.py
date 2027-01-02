#!/usr/bin/env python3
"""
message_table.py -- a module's messages, in all their languages, as a resource.

    message_table.py MESSAGES.txt OUTPUT.res

Windows' FormatMessage and its Event Viewer take a message's text from the
message table (resource type 11) of the DLL it belongs to, in the language of
whoever reads it. Microsoft's message compiler makes such tables; this is the
same for a text file (UTF-8):

    # a comment
    [0x0407 German]                 a language: its identifier, then its name
    0xC0000361 Der Zugriff auf %1 ...   a message: its identifier, then its text

Every language must have every message, with the same inserts (%1, %2, ...):
otherwise nothing is written. The .res file is what a resource compiler writes,
and lld-link takes it as it is.
"""
import re
import struct
import sys

RT_MESSAGETABLE = 11
TABLE_NAME = 1                  # the one that FormatMessage looks for
MESSAGE_RESOURCE_UNICODE = 1
MEMORY_MOVEABLE_PURE = 0x30     # what resource compilers write


def read_messages(path):
    """{language identifier: (name, {message identifier: text})}, in the file's order."""
    languages, current = {}, None
    with open(path, encoding='utf-8') as source:
        for number, line in enumerate(source, 1):
            line = line.rstrip('\n')
            if not line.strip() or line.startswith('#'):
                continue
            heading = re.fullmatch(r'\[(0x[0-9A-Fa-f]{4}) (.+)\]', line)
            message = re.fullmatch(r'(0x[0-9A-Fa-f]{8}) (\S.*)', line)
            if heading:
                identifier = int(heading.group(1), 16)
                if identifier in languages:
                    raise SystemExit(f'{path}:{number}: the language is there already')
                current = languages[identifier] = (heading.group(2), {})
            elif message and current is not None:
                identifier = int(message.group(1), 16)
                if identifier in current[1]:
                    raise SystemExit(f'{path}:{number}: {current[0]} has the message already')
                current[1][identifier] = message.group(2)
            else:
                raise SystemExit(f'{path}:{number}: neither a language nor a message')
    return languages


def check_messages(path, languages):
    first_name, first = next(iter(languages.values()))
    inserts = {identifier: sorted(re.findall(r'%\d+', text)) for identifier, text in first.items()}
    for name, messages in languages.values():
        if set(messages) != set(first):
            raise SystemExit(f'{path}: {name} does not have the messages of {first_name}')
        for identifier, text in messages.items():
            if sorted(re.findall(r'%\d+', text)) != inserts[identifier]:
                raise SystemExit(f'{path}: {name}, 0x{identifier:08X}: other inserts than in {first_name}')


def message_table(messages):
    """MESSAGE_RESOURCE_DATA: blocks of consecutive identifiers, then their entries."""
    identifiers = sorted(messages)
    blocks = []
    for identifier in identifiers:
        if blocks and identifier == blocks[-1][1] + 1:
            blocks[-1][1] = identifier
        else:
            blocks.append([identifier, identifier])
    offset = 4 + 12 * len(blocks)
    headers, entries = b'', b''
    for low, high in blocks:
        headers += struct.pack('<III', low, high, offset + len(entries))
        for identifier in range(low, high + 1):
            text = (messages[identifier] + '\r\n\0').encode('utf-16-le')
            text += b'\0' * (-(4 + len(text)) % 4)
            entries += struct.pack('<HH', 4 + len(text), MESSAGE_RESOURCE_UNICODE) + text
    return struct.pack('<I', len(blocks)) + headers + entries


def resource(language, data):
    names = struct.pack('<HHHH', 0xFFFF, RT_MESSAGETABLE, 0xFFFF, TABLE_NAME)
    header_bytes = 8 + len(names) + 16
    return (struct.pack('<II', len(data), header_bytes) + names +
            struct.pack('<IHHII', 0, MEMORY_MOVEABLE_PURE, language, 0, 0) + data + b'\0' * (-len(data) % 4))


def main(arguments):
    if len(arguments) != 2:
        raise SystemExit(__doc__)
    languages = read_messages(arguments[0])
    if not languages:
        raise SystemExit(f'{arguments[0]}: no language')
    check_messages(arguments[0], languages)
    # Every .res file begins with an empty resource: so it is told from a 16-bit one.
    result = struct.pack('<IIHHHHIHHII', 0, 32, 0xFFFF, 0, 0xFFFF, 0, 0, 0, 0, 0, 0)
    for language, (_, messages) in languages.items():
        result += resource(language, message_table(messages))
    with open(arguments[1], 'wb') as output:
        output.write(result)
    print(f'{arguments[1]}: {len(next(iter(languages.values()))[1])} messages in {len(languages)} languages')


if __name__ == '__main__':
    main(sys.argv[1:])
