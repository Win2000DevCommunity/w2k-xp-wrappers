#!/usr/bin/env python3
# cab_tool.py -- minimal Microsoft Cabinet (MSCF) reader/extractor for MSZIP
# folders, used to unpack the Windows Installer 4.5 binaries from the KB942288
# self-extractor (no cabextract/7z available in this environment).
import sys, struct, zlib

def parse_cab(data, base, verbose=True):
    assert data[base:base+4] == b"MSCF", "not a cab at 0x%x" % base
    (sig, res1, cbCab, res2, coffFiles, res3,
     vMin, vMaj, cFolders, cFiles, flags, setID, iCab) = struct.unpack_from("<4sIIIIIBBHHHHH", data, base)
    off = base + 36
    cbCFData = 0; cbCFFolder = 0
    if flags & 0x0004:                      # RESERVE_PRESENT
        cbCFHeader, cbCFFolder, cbCFData = struct.unpack_from("<HBB", data, off)
        off += 4 + cbCFHeader
    if flags & 0x0001:                      # PREV_CABINET
        off = data.index(b"\0", off)+1; off = data.index(b"\0", off)+1
    if flags & 0x0002:                      # NEXT_CABINET
        off = data.index(b"\0", off)+1; off = data.index(b"\0", off)+1
    folders = []
    for i in range(cFolders):
        coffStart, cData, typeComp = struct.unpack_from("<IHH", data, off)
        off += 8 + cbCFFolder
        folders.append([coffStart, cData, typeComp & 0x000F])
    # files
    files = []
    fo = base + coffFiles
    for i in range(cFiles):
        cbF, uoff, iFolder, date, time_, attribs = struct.unpack_from("<IIHHHH", data, fo)
        fo += 16
        end = data.index(b"\0", fo)
        name = data[fo:end].decode("latin1"); fo = end+1
        files.append((name, cbF, uoff, iFolder))
    if verbose:
        print("cab@0x%x: folders=%d files=%d flags=0x%x cbCFData_reserve=%d" % (base, cFolders, cFiles, flags, cbCFData))
        for i,f in enumerate(folders): print("  folder%d compress=%d (%s) nData=%d" % (i,f[2],{0:'none',1:'MSZIP',2:'QUANTUM',3:'LZX'}.get(f[2],'?'),f[1]))
        for n,sz,uo,fi in files: print("  FILE %-40s %8d bytes  folder=%d" % (n,sz,fi))
    return folders, files, cbCFData

def decompress_folder(data, base, folder, cbCFData):
    coffStart, cData, typeComp = folder
    out = bytearray(); dictwin = b""
    off = base + coffStart   # NOTE: coffCabStart is absolute within the cabinet file
    # In a cabinet the folder's coffCabStart is relative to the start of THIS cabinet
    off = coffStart if coffStart > base else base + coffStart
    p = base + coffStart
    # CFDATA blocks are stored at absolute offset (coffCabStart is from cabinet start = base)
    p = base + coffStart
    for b in range(cData):
        csum, cb, cu = struct.unpack_from("<IHH", data, p); p += 8 + cbCFData
        blk = data[p:p+cb]; p += cb
        if typeComp == 0:
            out += blk; continue
        if typeComp == 1:                   # MSZIP: 'CK' + raw deflate, dict = prev 32K
            assert blk[:2] == b"CK", "bad MSZIP block"
            d = zlib.decompressobj(-15, zdict=dictwin) if dictwin else zlib.decompressobj(-15)
            res = d.decompress(blk[2:]) + d.flush()
            out += res; dictwin = bytes(out[-32768:])
        else:
            raise RuntimeError("unsupported compression %d (need LZX/QUANTUM)" % typeComp)
    return bytes(out)

def extract(data, base, want=None, outdir="/tmp/claude-0/msi45"):
    import os
    os.makedirs(outdir, exist_ok=True)
    folders, files, cbCFData = parse_cab(data, base, verbose=False)
    # decompress each folder once
    folderdata = {}
    for i,fo in enumerate(folders):
        try: folderdata[i] = decompress_folder(data, base, fo, cbCFData)
        except Exception as e: print("  folder %d decompress FAIL: %s" % (i,e))
    got=[]
    for name, sz, uoff, ifo in files:
        if want and not any(w.lower() in name.lower() for w in want): continue
        if ifo not in folderdata: continue
        blob = folderdata[ifo][uoff:uoff+sz]
        bn = name.split("\\")[-1]
        open(os.path.join(outdir,bn),"wb").write(blob)
        got.append((bn,len(blob)))
    return got

if __name__ == "__main__":
    path = sys.argv[1]; data = open(path,"rb").read()
    for base in (21793, 23942, 45568):
        print("="*60)
        try: parse_cab(data, base)
        except Exception as e: print("parse fail @0x%x: %s"%(base,e))
