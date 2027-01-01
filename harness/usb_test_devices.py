#!/usr/bin/env python3
"""
usb_test_devices.py -- USB devices for the test machine that are programs: each says
of itself, with Microsoft's descriptors, what Windows shall take it for
(modules/exntos/exntos_usbmsdescriptors.c; the program in the guest is
test/usbmsdescriptorstest.c, MSDESC.EXE, which knows the same devices).

QEMU has a device that hands everything a guest does with a USB device to another
program over a socket (usb-redir, the protocol of the usbredir project). This
program is at the other end. For every device it opens a socket in DIRECTORY named
after the device's product number:

    usb_test_devices.py DIRECTORY [--high-speed] [--log FILE]
    qemu ... -device pci-ohci,id=ohci,num-ports=15 \\
         -chardev socket,id=ms1,path=DIRECTORY/0001.sock,reconnect=1 \\
         -device usb-redir,chardev=ms1,bus=ohci.0

"usb_test_devices.py --qemu-arguments DIRECTORY BUS" prints these arguments for all
of them. The log has a line for each question for string 0xEE and for each reset.

The devices have the vendor number 1209 and the product numbers its owner (pid.codes)
leaves to everybody for tests.
"""
import argparse
import os
import select
import socket
import struct
import sys
import time

# ---------------------------------------------------------------- the protocol
HELLO, CONNECT, DISCONNECT, RESET, INTERFACE_INFO, ENDPOINT_INFO = 0, 1, 2, 3, 4, 5
SET_CONFIGURATION, GET_CONFIGURATION, CONFIGURATION_STATUS = 6, 7, 8
SET_ALTERNATE, GET_ALTERNATE, ALTERNATE_STATUS = 9, 10, 11
CANCEL_PACKET, CONTROL_PACKET, BULK_PACKET, INTERRUPT_PACKET = 21, 100, 101, 103
STATUS_SUCCESS, STATUS_STALL = 0, 4
CAPABILITY_CONNECT_DEVICE_VERSION, CAPABILITY_ENDPOINT_PACKET_SIZE = 1 << 1, 1 << 4
FULL_SPEED, HIGH_SPEED = 1, 2
NO_ENDPOINT = 0xFF

# ---------------------------------------------------------------- USB
GET_STATUS, GET_DESCRIPTOR = 0, 6
DEVICE_DESCRIPTOR, CONFIGURATION_DESCRIPTOR, STRING_DESCRIPTOR = 1, 2, 3
FROM_DEVICE, VENDOR_FROM_DEVICE, VENDOR_FROM_INTERFACE = 0x80, 0xC0, 0xC1
MICROSOFT_STRING = 0xEE
VENDOR = 0x1209

# ---------------------------------------------------------------- Microsoft's descriptors
VENDOR_CODE = 0x5A
FUNCTIONS_INDEX, PROPERTIES_INDEX = 4, 5
REG_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ = 1, 3, 4, 7


def wide(text):
    return text.encode("utf-16-le")


def functions_descriptor(functions):
    """The extended configuration descriptor: (first interface, interfaces, name, second name)."""
    body = b"".join(struct.pack("<BB8s8s6x", first, count, name, second) for first, count, name, second in functions)
    return struct.pack("<IHHB7x", 16 + len(body), 0x0100, FUNCTIONS_INDEX, len(functions)) + body


def properties_descriptor(properties):
    """The extended properties descriptor: (type, name, data)."""
    body = b""
    for kind, name, data in properties:
        name_bytes = wide(name) + b"\0\0"
        body += struct.pack("<IIH", 14 + len(name_bytes) + len(data), kind, len(name_bytes)) + name_bytes
        body += struct.pack("<I", len(data)) + data
    return struct.pack("<IHHH", 10 + len(body), 0x0100, PROPERTIES_INDEX, len(properties)) + body


PROPERTIES = properties_descriptor([
    (REG_SZ, "Label", wide("A device of ExWrapper's") + b"\0\0"),
    (REG_MULTI_SZ, "Icons", wide("first.ico") + b"\0\0" + wide("second.ico") + b"\0\0\0\0"),
    (REG_BINARY, "Odd", b"\x01\x02\x03"),                       # what follows is at an odd address
    (REG_DWORD, "Number", struct.pack("<I", 0x12345678)),
])


class Device:
    """One device: what it is, and the connection with QEMU."""

    def __init__(self, product, name, interfaces=1, microsoft_string="right", functions=None, properties=None):
        self.product, self.name = product, name
        self.interfaces = interfaces                            # each of class FF, without endpoints
        self.microsoft_string = microsoft_string                # right, refused, confusing, never
        self.functions, self.properties = functions, properties
        self.is_confused = False
        self.connection, self.received = None, b""
        self.questions = self.resets = 0

    # --- its descriptors
    def device_descriptor(self):
        return struct.pack("<BBHBBBBHHHBBBB", 18, DEVICE_DESCRIPTOR, 0x0200, 0, 0, 0, 64, VENDOR, self.product, 0x0100, 1, 2, 0, 1)

    def configuration_descriptor(self):
        body = b"".join(struct.pack("<9B", 9, 4, number, 0, 0, 0xFF, 0x10 + number, 0x20 + number, 0)
                        for number in range(self.interfaces))
        return struct.pack("<BBHBBBBB", 9, CONFIGURATION_DESCRIPTOR, 9 + len(body), self.interfaces, 1, 0, 0x80, 50) + body

    def string_descriptor(self, index):
        if index == 0:
            return struct.pack("<BBH", 4, STRING_DESCRIPTOR, 0x0409)
        text = {1: "ExWrapper", 2: self.name}.get(index)
        if text is None:
            return None
        return bytes((2 + 2 * len(text), STRING_DESCRIPTOR)) + wide(text)

    def answer(self, request_type, request, value, index):
        """The bytes of an answer; None: refused; NotImplemented: no answer at all."""
        if self.is_confused:
            return NotImplemented
        if request_type == FROM_DEVICE and request == GET_DESCRIPTOR:
            kind, number = value >> 8, value & 0xFF
            if kind == DEVICE_DESCRIPTOR:
                return self.device_descriptor()
            if kind == CONFIGURATION_DESCRIPTOR:
                return self.configuration_descriptor()
            if kind == STRING_DESCRIPTOR and number == MICROSOFT_STRING:
                self.questions += 1
                note(self, "asked for string 0xEE: " + self.microsoft_string)
                if self.microsoft_string == "right":
                    return b"\x12\x03" + wide("MSFT100") + bytes((VENDOR_CODE, 0))
                self.is_confused = self.microsoft_string == "confusing"
                return NotImplemented if self.microsoft_string == "never" else None
            return self.string_descriptor(number) if kind == STRING_DESCRIPTOR else None
        if request == GET_STATUS and request_type & 0xE0 == FROM_DEVICE:
            return b"\0\0"
        if request == VENDOR_CODE and request_type == VENDOR_FROM_DEVICE and index == FUNCTIONS_INDEX:
            return self.functions
        if request == VENDOR_CODE and request_type == VENDOR_FROM_INTERFACE and index == PROPERTIES_INDEX:
            return (self.properties or {}).get(value >> 8)
        return None

    # --- its connection
    def send(self, kind, body, packet_id=0):
        if self.connection is not None:
            self.connection.sendall(struct.pack("<III", kind, len(body), packet_id) + body)

    def attach(self, connection):
        self.connection, self.received, self.is_confused = connection, b"", False
        self.send(HELLO, b"ExWrapper's test devices".ljust(64, b"\0") +
                  struct.pack("<I", CAPABILITY_CONNECT_DEVICE_VERSION | CAPABILITY_ENDPOINT_PACKET_SIZE))
        numbers = bytes(range(self.interfaces)).ljust(32, b"\0")
        self.send(INTERFACE_INFO, struct.pack("<I", self.interfaces) + numbers + (b"\xff" * self.interfaces).ljust(32, b"\0") +
                  bytes(0x10 + n for n in range(self.interfaces)).ljust(32, b"\0") +
                  bytes(0x20 + n for n in range(self.interfaces)).ljust(32, b"\0"))
        kinds, sizes = bytearray([NO_ENDPOINT] * 32), [0] * 32
        kinds[0] = kinds[16] = 0                                # only the default pipe
        sizes[0] = sizes[16] = 64
        self.send(ENDPOINT_INFO, bytes(kinds) + bytes(32) + bytes(32) + struct.pack("<32H", *sizes))
        self.send(CONNECT, struct.pack("<BBBBHHH", speed, 0, 0, 0, VENDOR, self.product, 0x0100))
        note(self, "plugged in")

    def take(self, chunk):
        self.received += chunk
        while len(self.received) >= 12:
            kind, length, packet_id = struct.unpack_from("<III", self.received)
            if len(self.received) < 12 + length:
                return
            body, self.received = self.received[12:12 + length], self.received[12 + length:]
            self.packet(kind, packet_id, body)

    def packet(self, kind, packet_id, body):
        if kind == RESET:
            self.resets += 1
            note(self, "reset" + (", and no longer confused" if self.is_confused else ""))
            self.is_confused = False
        elif kind == SET_CONFIGURATION:
            note(self, "configuration %d" % body[0])
            self.send(CONFIGURATION_STATUS, bytes((STATUS_SUCCESS, body[0])), packet_id)
        elif kind == GET_CONFIGURATION:
            self.send(CONFIGURATION_STATUS, bytes((STATUS_SUCCESS, 1)), packet_id)
        elif kind == SET_ALTERNATE:
            self.send(ALTERNATE_STATUS, bytes((STATUS_SUCCESS, body[0], body[1])), packet_id)
        elif kind == GET_ALTERNATE:
            self.send(ALTERNATE_STATUS, bytes((STATUS_SUCCESS, body[0], 0)), packet_id)
        elif kind == CONTROL_PACKET:
            self.control(packet_id, body)

    def control(self, packet_id, body):
        endpoint, request, request_type, _, value, index, length = struct.unpack_from("<BBBBHHH", body)
        answer = self.answer(request_type, request, value, index)
        if answer is NotImplemented:
            return                                              # the guest gives up and cancels
        status = STATUS_SUCCESS if answer is not None else STATUS_STALL
        answer = (answer or b"")[:length]
        self.send(CONTROL_PACKET, struct.pack("<BBBBHHH", endpoint, request, request_type, status, value, index, len(answer)) + answer,
                  packet_id)


DEVICES = [
    Device(0x0001, "named", functions=functions_descriptor([(0, 1, b"EXWNAMED", b"SECOND_2")]), properties={0: PROPERTIES}),
    Device(0x0002, "refused", microsoft_string="refused"),
    Device(0x0003, "confused", microsoft_string="confusing"),
    Device(0x0004, "two functions", interfaces=2, properties={0: PROPERTIES, 1: PROPERTIES},
           functions=functions_descriptor([(0, 1, b"EXWFIRST", b""), (1, 1, b"", b"")])),
    Device(0x0005, "one function", interfaces=2, functions=functions_descriptor([(0, 2, b"EXWWHOLE", b"")])),
    Device(0x0006, "a wrong name", functions=functions_descriptor([(0, 1, b"ExwWrong", b"")]),
           properties={0: PROPERTIES[:-1]}),
    Device(0x0007, "silent", microsoft_string="never"),
]


def note(device, text):
    log.write("[%9.3f] %04x %-14s %s\n" % (time.time() - started, device.product, device.name, text))


def socket_path(directory, device):
    return os.path.join(directory, "%04x.sock" % device.product)


def qemu_arguments(directory, bus):
    words = []
    for device in DEVICES:
        name = "msdesc%04x" % device.product
        words += ["-chardev", "socket,id=%s,path=%s,reconnect=1" % (name, socket_path(directory, device)),
                  "-device", "usb-redir,id=dev%s,chardev=%s,bus=%s" % (name, name, bus)]
    return " ".join(words)


def serve(directory):
    listeners = {}
    for device in DEVICES:
        path = socket_path(directory, device)
        if os.path.exists(path):
            os.unlink(path)
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(path)
        listener.listen(1)
        listeners[listener] = device
    while True:
        connections = {device.connection: device for device in DEVICES if device.connection is not None}
        ready, _, _ = select.select(list(listeners) + list(connections), [], [])
        for source in ready:
            if source in listeners:
                device = listeners[source]
                if device.connection is not None:
                    device.connection.close()
                device.attach(source.accept()[0])
                continue
            device = connections[source]
            if device.connection is not source:
                continue
            try:
                chunk = source.recv(65536)
            except OSError:
                chunk = b""
            if chunk:
                device.take(chunk)
            else:
                source.close()
                device.connection = None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="USB devices with Microsoft's descriptors, for QEMU's usb-redir")
    parser.add_argument("--qemu-arguments", action="store_true", help="print QEMU's arguments for the devices and end")
    parser.add_argument("--high-speed", action="store_true", help="devices for a USB 2.0 controller")
    parser.add_argument("--log", help="where the log goes (default: standard error)")
    parser.add_argument("directory", help="where the sockets are made")
    parser.add_argument("bus", nargs="?", default="ohci.0", help="with --qemu-arguments: the controller's bus")
    options = parser.parse_args()
    if options.qemu_arguments:
        print(qemu_arguments(options.directory, options.bus))
        sys.exit(0)
    speed = HIGH_SPEED if options.high_speed else FULL_SPEED
    started = time.time()
    log = open(options.log, "w", buffering=1) if options.log else sys.stderr
    os.makedirs(options.directory, exist_ok=True)
    serve(options.directory)
