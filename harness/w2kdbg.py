#!/usr/bin/env python3
"""
w2kdbg.py - live Windows 2000 kernel debugger over QEMU's GDB stub.

Talks the GDB remote serial protocol to the unix socket exposed by
launch-debug.sh (-gdb unix:.../gdb.sock). Lets us halt the running guest,
read/write kernel registers and virtual memory, plant hardware/software
breakpoints on kernel code (e.g. NDIS functions or int3 sites in wlset.sys),
single-step, and read back the CPU state -- i.e. see exactly what the W2K
kernel is doing, live.

CLI (quick pokes):
  python3 w2kdbg.py regs
  python3 w2kdbg.py rd <hexaddr> <len>
  python3 w2kdbg.py bp <hexaddr>         # set hw bp, continue, wait, dump regs
  python3 w2kdbg.py cont
As a library: from w2kdbg import Dbg; d=Dbg(); d.interrupt(); ...
"""
import socket, sys, time

SOCK = '/home/claude/vm/gdb.sock'

# i386 GDB register index -> name (first 16 in QEMU's g-packet)
REGS = ['eax','ecx','edx','ebx','esp','ebp','esi','edi',
        'eip','eflags','cs','ss','ds','es','fs','gs']
RIDX = {n:i for i,n in enumerate(REGS)}

class Dbg:
    def __init__(self, path=SOCK, connect=True, timeout=20):
        self.s=None; self.buf=b''; self.noack=False; self.path=path; self.timeout=timeout
        if connect: self.connect()

    def connect(self):
        # "tcp:HOST:PORT" reaches QEMU's TCP stub (-s / -gdb tcp::1234); any
        # other path is the unix socket of launch-debug.sh (-gdb unix:...).
        if self.path.startswith('tcp:'):
            _, host, port = self.path.split(':')
            self.s=socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.s.settimeout(self.timeout); self.s.connect((host or '127.0.0.1', int(port)))
        else:
            self.s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.s.settimeout(self.timeout); self.s.connect(self.path)
        self.buf=b''; self.stopped=True
        # QEMU halts the guest as soon as a gdb client attaches; sync state.
        self._cmd('qSupported')
        self._cmd('?')          # current stop reason (guest is already halted)

    # ---- low-level packet I/O ----
    def _putc(self, b): self.s.sendall(b)

    def _readn(self):
        while True:
            try: d=self.s.recv(4096)
            except socket.timeout: raise
            if not d: raise EOFError('gdb stub closed')
            self.buf+=d
            return

    def _recv_packet(self):
        # returns the body between $ and # (bytes), handling acks
        while True:
            while b'$' not in self.buf or b'#' not in self.buf.split(b'$',1)[1]:
                # consume stray '+'/'-' acks before '$'
                if self.buf[:1] in (b'+',b'-') and b'$' not in self.buf:
                    self.buf=self.buf[1:];
                    if not self.buf: self._readn()
                    continue
                self._readn()
            pre,rest=self.buf.split(b'$',1)
            body,after=rest.split(b'#',1)
            if len(after)<2:
                self._readn(); continue
            csum=after[:2]; self.buf=after[2:]
            if not self.noack: self._putc(b'+')
            return self._unescape(body)

    @staticmethod
    def _unescape(b):
        out=bytearray(); i=0
        while i<len(b):
            if b[i:i+1]==b'}': out.append(b[i+1]^0x20); i+=2
            else: out.append(b[i]); i+=1
        return bytes(out)

    def _send(self, body):
        if isinstance(body,str): body=body.encode()
        cs=sum(body)&0xff
        pkt=b'$'+body+b'#'+('%02x'%cs).encode()
        self._putc(pkt)
        if not self.noack:
            # read the '+' ack
            t0=time.time()
            while True:
                if self.buf[:1]==b'+': self.buf=self.buf[1:]; break
                if self.buf[:1]==b'-': self.buf=self.buf[1:]; self._putc(pkt); continue
                self._readn()
                if time.time()-t0>self.timeout: break

    def _cmd(self, body):
        self._send(body)
        return self._recv_packet()

    # ---- control ----
    def interrupt(self):
        """Halt the running guest (Ctrl-C). Returns the stop packet body."""
        self._putc(b'\x03')
        return self._recv_packet()

    def cont(self, wait=True):
        self._send('c')
        return self._recv_packet() if wait else None

    def step(self):
        self._send('s')
        return self._recv_packet()

    def wait_stop(self):
        return self._recv_packet()

    # ---- registers ----
    def read_regs(self):
        r=self._cmd('g')
        h=r.decode()
        out={}
        for i,name in enumerate(REGS):
            w=h[i*8:(i+1)*8]
            if len(w)<8: break
            out[name]=int.from_bytes(bytes.fromhex(w),'little')
        return out

    def reg(self, name):
        return self.read_regs()[name]

    def set_reg(self, name, val):
        i=RIDX[name]
        v=val.to_bytes(4,'little').hex()
        return self._cmd('P%x=%s'%(i,v))==b'OK'

    # ---- memory (virtual, current CPU context) ----
    def read_mem(self, addr, length):
        out=bytearray(); off=0
        while off<length:
            chunk=min(256, length-off)
            r=self._cmd('m%x,%x'%(addr+off,chunk))
            if r[:1]==b'E':
                raise MemError('read @%08x+%x -> %s'%(addr,off,r.decode()))
            out+=bytes.fromhex(r.decode()); off+=chunk
        return bytes(out)

    def write_mem(self, addr, data):
        off=0
        while off<len(data):
            chunk=data[off:off+256]
            r=self._cmd('M%x,%x:%s'%(addr+off,len(chunk),chunk.hex()))
            if r!=b'OK': raise MemError('write @%08x -> %s'%(addr+off,r.decode()))
            off+=256

    def u32(self, addr): return int.from_bytes(self.read_mem(addr,4),'little')
    def u16(self, addr): return int.from_bytes(self.read_mem(addr,2),'little')
    def u8(self,  addr): return self.read_mem(addr,1)[0]

    def cstr(self, addr, maxlen=256):
        b=self.read_mem(addr,maxlen); n=b.find(b'\0')
        return b[:n if n>=0 else maxlen]

    def wstr(self, addr, maxlen=256):
        b=self.read_mem(addr,maxlen*2)
        out=[]
        for i in range(0,len(b),2):
            c=b[i]|(b[i+1]<<8)
            if c==0: break
            out.append(chr(c))
        return ''.join(out)

    # ---- breakpoints ----
    def set_hwbp(self, addr):  return self._cmd('Z1,%x,1'%addr)==b'OK'
    def del_hwbp(self, addr):  return self._cmd('z1,%x,1'%addr)==b'OK'
    def set_swbp(self, addr):  return self._cmd('Z0,%x,1'%addr)==b'OK'
    def del_swbp(self, addr):  return self._cmd('z0,%x,1'%addr)==b'OK'

    def set_timeout(self, secs):
        self.timeout=secs
        try: self.s.settimeout(secs)
        except Exception: pass

    def detach(self):
        """Resume the guest and detach (guest keeps running after we close)."""
        try: self._send('D'); self._recv_packet()
        except Exception: pass

    def close(self, resume=True):
        if resume: self.detach()
        try: self.s.close()
        except Exception: pass

class MemError(Exception): pass

def _fmt_stop(body):
    b=body.decode(errors='replace')
    return b

def main():
    a=sys.argv[1:]
    if not a:
        print(__doc__); return
    d=Dbg()
    cmd=a[0]
    if cmd=='regs':
        r=d.read_regs()           # guest already halted on connect
        for n in REGS: print('%-6s %08x'%(n,r[n]))
    elif cmd=='int':
        r=d.read_regs(); print('eip=%08x esp=%08x eflags=%08x'%(r['eip'],r['esp'],r['eflags']))
    elif cmd=='rd':
        addr=int(a[1],16); ln=int(a[2]) if len(a)>2 else 64
        data=d.read_mem(addr,ln)
        for i in range(0,len(data),16):
            row=data[i:i+16]
            hx=' '.join('%02x'%x for x in row)
            asc=''.join(chr(x) if 32<=x<127 else '.' for x in row)
            print('%08x  %-47s  %s'%(addr+i,hx,asc))
    elif cmd=='bp':
        addr=int(a[1],16)
        d.interrupt(); d.set_hwbp(addr); d.cont(wait=False)
        print('hw bp @%08x set, waiting...'%addr)
        body=d.wait_stop(); print('STOP:',_fmt_stop(body))
        r=d.read_regs()
        for n in REGS: print('%-6s %08x'%(n,r[n]))
    elif cmd=='cont':
        d.cont(wait=False); print('continued')
    else:
        print('unknown cmd',cmd)
    d.close()

if __name__=='__main__':
    main()
