import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
def walk(parts):
    cur=fl.rootclus
    for p in parts: cur=fl.find(fl.readdir(cur),p)[3]
    return fl.readdir(cur)
# SOFTWARE hive
cfg=walk(['WINNT','system32','config'])
sw=fl.find(cfg,'SOFTWARE')
raw=fl.readfile(sw); open('/tmp/claude-0/SOFTWARE.hiv','wb').write(raw)
print("SOFTWARE hive extracted:",len(raw))
# plugin manifest
od=walk(['Program Files','Common Files','Microsoft Shared','OfficeSoftwareProtectionPlatform'])
for e in od:
    if 'XRM' in e[1].upper() or 'manifest' in (e[0] or '').lower():
        m=fl.readfile(e); open('/tmp/claude-0/plugin-manifest.xrm-ms','wb').write(m)
        print("manifest extracted:",e[0] or e[1], len(m))
