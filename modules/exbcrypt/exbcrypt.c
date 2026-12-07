/*===========================================================================
  exbcrypt.c -- ExBcrypt, a Windows 2000 implementation of the CNG (Cryptography
                Next Generation) primitive hashing API, shipped as Bcrypt.dll.

  Windows 2000 has no CNG at all -- bcrypt.dll first shipped with Windows Vista --
  and, unlike Windows XP SP3 / Server 2003, its CryptoAPI providers do not offer
  the SHA-2 family either (SHA-256/384/512 arrived with the "Microsoft Enhanced
  RSA and AES Cryptographic Provider"). So on W2K there is no SHA-256 anywhere.

  Office 2010's Software Protection Platform needs it: the licensing engine
  (osppcext.dll / osppobjs.dll) resolves a set of BCrypt* hashing routines by name
  out of "Bcrypt.dll" and uses them for the token store's SHA-256 integrity hashes
  and for the product-key signature check when a "proof of purchase" is installed.

  (Historical note for maintainers: this module was first written on the theory
  that its absence caused install error 25004. The confirmed root cause of 25004
  turned out to be a different missing piece -- the CryptoAPI provider type
  PROV_RSA_AES that osppsvc.exe's XML license engine requires, now supplied by
  ExAdvapi, see modules/exadvapi/exadvapi_aesprov.c. These CNG routines are still
  required on the same licensing path.)

  This module supplies a real Bcrypt.dll for Windows 2000: the primitive hashing
  surface those binaries call, with the digests implemented from first principles
  (there is no system SHA-256 to delegate to). Nothing is stubbed -- every digest
  is a genuine, test-vector-verified implementation: SHA-256, SHA-384, SHA-512,
  SHA-1, MD5, HMAC over any of them, and BCryptGenRandom.

  The engine loads us by the plain name "Bcrypt.dll"; because that is not a W2K
  KnownDLL, a copy in system32 is found by the normal search order (like the
  uxtheme.dll drop-in), so no export-forwarding is involved.
===========================================================================*/
#include "excore.h"

typedef unsigned long long EXB_U64;

#define EXB_STATUS_SUCCESS            ((NTSTATUS)0x00000000)
#define EXB_STATUS_NOT_FOUND          ((NTSTATUS)0xC0000225)
#define EXB_STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000D)
#define EXB_STATUS_BUFFER_TOO_SMALL   ((NTSTATUS)0xC0000023)
#define EXB_STATUS_NO_MEMORY          ((NTSTATUS)0xC0000017)
#define EXB_STATUS_NOT_SUPPORTED      ((NTSTATUS)0xC00000BB)

__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID mem);
__declspec(dllimport) DWORD  WINAPI GetTickCount(void);
__declspec(dllimport) DWORD  WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD  WINAPI GetCurrentThreadId(void);
__declspec(dllimport) BOOL   WINAPI QueryPerformanceCounter(void *lpPerformanceCount);
/* For self-installing the CryptImportPublicKeyInfoEx2 redirect from DllMain
   into whatever process loads us (osppsvc or the setup custom-action host). */
typedef int (WINAPI *EXB_FARPROC)();
__declspec(dllimport) HANDLE      WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) EXB_FARPROC WINAPI GetProcAddress(HANDLE module, const char *name);
__declspec(dllimport) BOOL        WINAPI VirtualProtect(void *addr, SIZE_T size, DWORD newProt, DWORD *oldProt);
/* advapi32 CryptoAPI -- a genuine entropy source for BCryptGenRandom (W2K's RSA
   Base provider has CryptGenRandom); a SHA-256 DRBG seeded from system state is
   the fallback if the provider cannot be acquired. */
__declspec(dllimport) BOOL WINAPI CryptAcquireContextW(void **p, const WCHAR *c, const WCHAR *v, DWORD t, DWORD f);
__declspec(dllimport) BOOL WINAPI CryptGenRandom(void *h, DWORD len, BYTE *buf);
__declspec(dllimport) BOOL WINAPI CryptReleaseContext(void *h, DWORD f);

/*===========================================================================
  Optional diagnostic trace (compile with -DEXB_TRACE). Appends to C:\EXBLOG.TXT.
  Inert and zero-footprint in the shipping build; used only to observe the RSA
  verify path on the VM when diagnosing a stubborn product-key failure.
===========================================================================*/
#ifdef EXB_TRACE
__declspec(dllimport) HANDLE WINAPI CreateFileW(const WCHAR*,DWORD,DWORD,PVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) DWORD  WINAPI SetFilePointer(HANDLE,LONG,LONG*,DWORD);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE,const void*,DWORD,DWORD*,PVOID);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) DWORD  WINAPI GetWindowsDirectoryW(WCHAR*,DWORD);
/* Emit one "EXB[pid] msg=0xVALUE" line to two sinks. The product-key validation
   runs inside osppsvc (NetworkService), whose token/handle cannot write under the
   Windows directory, so COM1 -> the host serial.log is the sink we actually rely
   on (osppsvc can open the serial device even when it cannot write files there,
   as the ExRpcrt4 trace already demonstrates). The file sink is kept as a
   best-effort secondary for processes that do have write access. The pid prefix
   separates the osppsvc instance from the setup custom-action host, since both
   load this module. Path is derived from GetWindowsDirectoryW rather than a
   literal C:\ so it works on any locale/drive (W2K may be WINNT or Windows, and
   need not live on C:). */
static void ExbTrace(const char*msg,ULONG val){
    static const WCHAR leaf[]={'\\','E','X','B','L','O','G','.','T','X','T',0};
    static const WCHAR com[]={'C','O','M','1',0};
    static const char hex[]="0123456789abcdef";
    WCHAR path[300]; DWORD n,i2; HANDLE f; DWORD wr; char line[128]; int i=0,j,m; ULONG pid;
    /* Format the line once, then write it to both sinks independently. */
    line[i++]='E'; line[i++]='X'; line[i++]='B'; line[i++]='[';
    pid=(ULONG)GetCurrentProcessId();
    for(j=28;j>=0;j-=4) line[i++]=hex[(pid>>j)&0xf];
    line[i++]=']'; line[i++]=' ';
    for(m=0; msg[m] && m<80; m++) line[i++]=msg[m];
    line[i++]='='; line[i++]='0'; line[i++]='x';
    for(j=28;j>=0;j-=4) line[i++]=hex[(val>>j)&0xf];
    line[i++]='\r'; line[i++]='\n';
    /* Sink 1 (primary): COM1 -> host serial.log; immune to filesystem ACLs. */
    f=CreateFileW(com,0x40000000/*GENERIC_WRITE*/,0,0,3/*OPEN_EXISTING*/,0,0);
    if(f!=(HANDLE)-1){ WriteFile(f,line,(DWORD)i,&wr,0); CloseHandle(f); }
    /* Sink 2 (best effort): <WindowsDir>\EXBLOG.TXT, locale/drive-independent. */
    n=GetWindowsDirectoryW(path,260);
    if(n!=0 && n<=260){
        for(i2=0; leaf[i2]; i2++) path[n+i2]=leaf[i2]; path[n+i2]=0;
        f=CreateFileW(path,0x40000000,1/*FILE_SHARE_READ*/,0,4/*OPEN_ALWAYS*/,0x80,0);
        if(f!=(HANDLE)-1){ SetFilePointer(f,0,0,2/*FILE_END*/); WriteFile(f,line,(DWORD)i,&wr,0); CloseHandle(f); }
    }
}
#define EXB_TRACE_V(m,v) ExbTrace((m),(ULONG)(v))
/* High-frequency hash traces (every BCryptFinishHash / open) are gated behind a
   second flag so the default -DEXB_TRACE build keeps only the low-frequency RSA
   key-import / signature-verify discriminators -- the cache-integrity SHA-256
   hashing would otherwise flood COM1 and slow the run. */
#  ifdef EXB_TRACE_HASH
#  define EXB_TRACE_HV(m,v) ExbTrace((m),(ULONG)(v))
#  else
#  define EXB_TRACE_HV(m,v) ((void)0)
#  endif
#else
#define EXB_TRACE_V(m,v) ((void)0)
#define EXB_TRACE_HV(m,v) ((void)0)
#endif

static void ExbCopy(void *d, const void *s, ULONG n){ BYTE *a=(BYTE*)d; const BYTE *b=(const BYTE*)s; while(n--) *a++=*b++; }
static void ExbZero(void *d, ULONG n){ BYTE *a=(BYTE*)d; while(n--) *a++=0; }
static ULONG   ror32(ULONG x,int n){ return (x>>n)|(x<<(32-n)); }
static ULONG   rol32(ULONG x,int n){ return (x<<n)|(x>>(32-n)); }
static EXB_U64 ror64(EXB_U64 x,int n){ return (x>>n)|(x<<(64-n)); }

/*--- SHA-256 (FIPS 180-4) ---------------------------------------------------*/
typedef struct { ULONG h[8]; EXB_U64 len; BYTE buf[64]; ULONG idx; } SHA256_CTX;
static const ULONG K256[64]={
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
static void sha256_init(SHA256_CTX *c){ static const ULONG iv[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}; ExbCopy(c->h,iv,sizeof iv); c->len=0; c->idx=0; }
static void sha256_block(SHA256_CTX *c, const BYTE *p){
    ULONG w[64],a,b,d,e,f,g,h,aa,t1,t2,s0,s1,ch,maj; int i;
    for(i=0;i<16;i++) w[i]=((ULONG)p[i*4]<<24)|((ULONG)p[i*4+1]<<16)|((ULONG)p[i*4+2]<<8)|p[i*4+3];
    for(i=16;i<64;i++){ s0=ror32(w[i-15],7)^ror32(w[i-15],18)^(w[i-15]>>3); s1=ror32(w[i-2],17)^ror32(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
    a=c->h[0];b=c->h[1];d=c->h[2];e=c->h[3];f=c->h[4];g=c->h[5];h=c->h[6];aa=c->h[7];
    for(i=0;i<64;i++){ s1=ror32(f,6)^ror32(f,11)^ror32(f,25); ch=(f&g)^((~f)&h); t1=aa+s1+ch+K256[i]+w[i];
        s0=ror32(a,2)^ror32(a,13)^ror32(a,22); maj=(a&b)^(a&d)^(b&d); t2=s0+maj; aa=h;h=g;g=f;f=e+t1;e=d;d=b;b=a;a=t1+t2; }
    c->h[0]+=a;c->h[1]+=b;c->h[2]+=d;c->h[3]+=e;c->h[4]+=f;c->h[5]+=g;c->h[6]+=h;c->h[7]+=aa;
}
static void sha256_update(SHA256_CTX *c,const BYTE *p,ULONG n){ c->len+=(EXB_U64)n*8; while(n){ ULONG k=64-c->idx; if(k>n)k=n; ExbCopy(c->buf+c->idx,p,k); c->idx+=k;p+=k;n-=k; if(c->idx==64){sha256_block(c,c->buf);c->idx=0;} } }
static void sha256_final(SHA256_CTX *c,BYTE *out){ EXB_U64 L=c->len; BYTE pad=0x80,z=0; int i; sha256_update(c,&pad,1); while(c->idx!=56) sha256_update(c,&z,1); { BYTE lb[8]; for(i=0;i<8;i++) lb[i]=(BYTE)(L>>(56-i*8)); sha256_update(c,lb,8);} for(i=0;i<8;i++){ out[i*4]=(BYTE)(c->h[i]>>24);out[i*4+1]=(BYTE)(c->h[i]>>16);out[i*4+2]=(BYTE)(c->h[i]>>8);out[i*4+3]=(BYTE)c->h[i]; } }

/*--- SHA-512 / SHA-384 (FIPS 180-4) -----------------------------------------*/
typedef struct { EXB_U64 h[8]; EXB_U64 len; BYTE buf[128]; ULONG idx; ULONG out; } SHA512_CTX;
static const EXB_U64 K512[80]={
 0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
 0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
 0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
 0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
 0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
 0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
 0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
 0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
 0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
 0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL };
static void sha512_init(SHA512_CTX *c,int is384){
    static const EXB_U64 iv512[8]={0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
    static const EXB_U64 iv384[8]={0xcbbb9d5dc1059ed8ULL,0x629a292a367cd507ULL,0x9159015a3070dd17ULL,0x152fecd8f70e5939ULL,0x67332667ffc00b31ULL,0x8eb44a8768581511ULL,0xdb0c2e0d64f98fa7ULL,0x47b5481dbefa4fa4ULL};
    ExbCopy(c->h,is384?iv384:iv512,sizeof c->h); c->len=0; c->idx=0; c->out=is384?48:64;
}
static void sha512_block(SHA512_CTX *c,const BYTE *p){
    EXB_U64 w[80],a,b,d,e,f,g,h,aa,t1,t2,s0,s1,ch,maj; int i;
    for(i=0;i<16;i++){ EXB_U64 v=0; int j; for(j=0;j<8;j++) v=(v<<8)|p[i*8+j]; w[i]=v; }
    for(i=16;i<80;i++){ s0=ror64(w[i-15],1)^ror64(w[i-15],8)^(w[i-15]>>7); s1=ror64(w[i-2],19)^ror64(w[i-2],61)^(w[i-2]>>6); w[i]=w[i-16]+s0+w[i-7]+s1; }
    a=c->h[0];b=c->h[1];d=c->h[2];e=c->h[3];f=c->h[4];g=c->h[5];h=c->h[6];aa=c->h[7];
    for(i=0;i<80;i++){ s1=ror64(f,14)^ror64(f,18)^ror64(f,41); ch=(f&g)^((~f)&h); t1=aa+s1+ch+K512[i]+w[i];
        s0=ror64(a,28)^ror64(a,34)^ror64(a,39); maj=(a&b)^(a&d)^(b&d); t2=s0+maj; aa=h;h=g;g=f;f=e+t1;e=d;d=b;b=a;a=t1+t2; }
    c->h[0]+=a;c->h[1]+=b;c->h[2]+=d;c->h[3]+=e;c->h[4]+=f;c->h[5]+=g;c->h[6]+=h;c->h[7]+=aa;
}
static void sha512_update(SHA512_CTX *c,const BYTE *p,ULONG n){ c->len+=(EXB_U64)n*8; while(n){ ULONG k=128-c->idx; if(k>n)k=n; ExbCopy(c->buf+c->idx,p,k); c->idx+=k;p+=k;n-=k; if(c->idx==128){sha512_block(c,c->buf);c->idx=0;} } }
static void sha512_final(SHA512_CTX *c,BYTE *out){ EXB_U64 L=c->len; BYTE pad=0x80,z=0; int i; sha512_update(c,&pad,1); while(c->idx!=112) sha512_update(c,&z,1); { BYTE lb[16]; for(i=0;i<16;i++) lb[i]=0; for(i=0;i<8;i++) lb[8+i]=(BYTE)(L>>(56-i*8)); sha512_update(c,lb,16);} for(i=0;i<8;i++){ int j; for(j=0;j<8;j++){ if((ULONG)(i*8+j)<c->out) out[i*8+j]=(BYTE)(c->h[i]>>(56-j*8)); } } }

/*--- SHA-1 (FIPS 180-4) -----------------------------------------------------*/
typedef struct { ULONG h[5]; EXB_U64 len; BYTE buf[64]; ULONG idx; } SHA1_CTX;
static void sha1_init(SHA1_CTX *c){ c->h[0]=0x67452301;c->h[1]=0xEFCDAB89;c->h[2]=0x98BADCFE;c->h[3]=0x10325476;c->h[4]=0xC3D2E1F0;c->len=0;c->idx=0; }
static void sha1_block(SHA1_CTX *c,const BYTE *p){
    ULONG w[80],a,b,d,e,f,k,t; int i;
    for(i=0;i<16;i++) w[i]=((ULONG)p[i*4]<<24)|((ULONG)p[i*4+1]<<16)|((ULONG)p[i*4+2]<<8)|p[i*4+3];
    for(i=16;i<80;i++) w[i]=rol32(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
    a=c->h[0];b=c->h[1];d=c->h[2];e=c->h[3];f=c->h[4];
    for(i=0;i<80;i++){ if(i<20){k=0x5A827999;t=(b&d)|((~b)&e);} else if(i<40){k=0x6ED9EBA1;t=b^d^e;} else if(i<60){k=0x8F1BBCDC;t=(b&d)|(b&e)|(d&e);} else {k=0xCA62C1D6;t=b^d^e;}
        t=rol32(a,5)+t+f+k+w[i]; f=e;e=d;d=rol32(b,30);b=a;a=t; }
    c->h[0]+=a;c->h[1]+=b;c->h[2]+=d;c->h[3]+=e;c->h[4]+=f;
}
static void sha1_update(SHA1_CTX *c,const BYTE *p,ULONG n){ c->len+=(EXB_U64)n*8; while(n){ ULONG k=64-c->idx; if(k>n)k=n; ExbCopy(c->buf+c->idx,p,k); c->idx+=k;p+=k;n-=k; if(c->idx==64){sha1_block(c,c->buf);c->idx=0;} } }
static void sha1_final(SHA1_CTX *c,BYTE *out){ EXB_U64 L=c->len; BYTE pad=0x80,z=0; int i; sha1_update(c,&pad,1); while(c->idx!=56) sha1_update(c,&z,1); { BYTE lb[8]; for(i=0;i<8;i++) lb[i]=(BYTE)(L>>(56-i*8)); sha1_update(c,lb,8);} for(i=0;i<5;i++){ out[i*4]=(BYTE)(c->h[i]>>24);out[i*4+1]=(BYTE)(c->h[i]>>16);out[i*4+2]=(BYTE)(c->h[i]>>8);out[i*4+3]=(BYTE)c->h[i]; } }

/*--- MD5 (RFC 1321) ---------------------------------------------------------*/
typedef struct { ULONG h[4]; EXB_U64 len; BYTE buf[64]; ULONG idx; } MD5_CTX;
static const ULONG MD5K[64]={
 0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
 0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
 0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
 0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391 };
static const int MD5S[64]={7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21};
static void md5_init(MD5_CTX *c){ c->h[0]=0x67452301;c->h[1]=0xefcdab89;c->h[2]=0x98badcfe;c->h[3]=0x10325476;c->len=0;c->idx=0; }
static void md5_block(MD5_CTX *c,const BYTE *p){
    ULONG M[16],A,B,C,D,F,tmp; int i,g;
    for(i=0;i<16;i++) M[i]=(ULONG)p[i*4]|((ULONG)p[i*4+1]<<8)|((ULONG)p[i*4+2]<<16)|((ULONG)p[i*4+3]<<24);
    A=c->h[0];B=c->h[1];C=c->h[2];D=c->h[3];
    for(i=0;i<64;i++){
        if(i<16){ F=(B&C)|((~B)&D); g=i; }
        else if(i<32){ F=(D&B)|((~D)&C); g=(5*i+1)&15; }
        else if(i<48){ F=B^C^D; g=(3*i+5)&15; }
        else { F=C^(B|(~D)); g=(7*i)&15; }
        F = F + A + MD5K[i] + M[g]; A=D; D=C; C=B; B = B + rol32(F,MD5S[i]);
    }
    c->h[0]+=A;c->h[1]+=B;c->h[2]+=C;c->h[3]+=D; (void)tmp;
}
static void md5_update(MD5_CTX *c,const BYTE *p,ULONG n){ c->len+=(EXB_U64)n*8; while(n){ ULONG k=64-c->idx; if(k>n)k=n; ExbCopy(c->buf+c->idx,p,k); c->idx+=k;p+=k;n-=k; if(c->idx==64){md5_block(c,c->buf);c->idx=0;} } }
static void md5_final(MD5_CTX *c,BYTE *out){ EXB_U64 L=c->len; BYTE pad=0x80,z=0; int i; md5_update(c,&pad,1); while(c->idx!=56) md5_update(c,&z,1); { BYTE lb[8]; for(i=0;i<8;i++) lb[i]=(BYTE)(L>>(i*8)); md5_update(c,lb,8);} for(i=0;i<4;i++){ out[i*4]=(BYTE)c->h[i];out[i*4+1]=(BYTE)(c->h[i]>>8);out[i*4+2]=(BYTE)(c->h[i]>>16);out[i*4+3]=(BYTE)(c->h[i]>>24); } }

/*===========================================================================
  Algorithm registry + a generic hash state that drives any of the above, so the
  BCrypt object/handle layer and the HMAC construction are written once.
===========================================================================*/
enum { ALG_SHA256=1, ALG_SHA384, ALG_SHA512, ALG_SHA1, ALG_MD5 };
typedef struct { const WCHAR *name; int alg; ULONG digest; ULONG block; } EXB_ALGDEF;
/* Wide literals without L"" (the freestanding build keeps WCHAR as plain shorts). */
static const WCHAR N_SHA256[]={'S','H','A','2','5','6',0};
static const WCHAR N_SHA384[]={'S','H','A','3','8','4',0};
static const WCHAR N_SHA512[]={'S','H','A','5','1','2',0};
static const WCHAR N_SHA1[]  ={'S','H','A','1',0};
static const WCHAR N_MD5[]   ={'M','D','5',0};
static const EXB_ALGDEF g_algs[]={
    { N_SHA256, ALG_SHA256, 32, 64 }, { N_SHA384, ALG_SHA384, 48, 128 },
    { N_SHA512, ALG_SHA512, 64, 128 }, { N_SHA1, ALG_SHA1, 20, 64 },
    { N_MD5, ALG_MD5, 16, 64 }, { 0,0,0,0 } };

typedef struct { int alg; union { SHA256_CTX s256; SHA512_CTX s512; SHA1_CTX s1; MD5_CTX md5; } u; } EXB_RAW;
static void raw_init(EXB_RAW *r,int alg){ r->alg=alg; switch(alg){
    case ALG_SHA256: sha256_init(&r->u.s256); break; case ALG_SHA384: sha512_init(&r->u.s512,1); break;
    case ALG_SHA512: sha512_init(&r->u.s512,0); break; case ALG_SHA1: sha1_init(&r->u.s1); break;
    case ALG_MD5: md5_init(&r->u.md5); break; } }
static void raw_update(EXB_RAW *r,const BYTE *p,ULONG n){ switch(r->alg){
    case ALG_SHA256: sha256_update(&r->u.s256,p,n); break; case ALG_SHA384: case ALG_SHA512: sha512_update(&r->u.s512,p,n); break;
    case ALG_SHA1: sha1_update(&r->u.s1,p,n); break; case ALG_MD5: md5_update(&r->u.md5,p,n); break; } }
static void raw_final(EXB_RAW *r,BYTE *out){ switch(r->alg){
    case ALG_SHA256: sha256_final(&r->u.s256,out); break; case ALG_SHA384: case ALG_SHA512: sha512_final(&r->u.s512,out); break;
    case ALG_SHA1: sha1_final(&r->u.s1,out); break; case ALG_MD5: md5_final(&r->u.md5,out); break; } }

/*===========================================================================
  CNG handle objects. BCRYPT_ALG_HANDLE -> EXB_ALG; BCRYPT_HASH_HANDLE -> EXB_HASH.
  A tag guards against a caller passing an unrelated handle.
===========================================================================*/
#define EXB_TAG_ALG  0x42416c67u   /* 'BAlg' */
#define EXB_TAG_HASH 0x42486173u   /* 'BHas' */
typedef struct { ULONG tag; const EXB_ALGDEF *def; } EXB_ALG;
typedef struct {
    ULONG tag; const EXB_ALGDEF *def; EXB_RAW raw;
    int   hmac;                 /* non-zero => HMAC: raw is the inner hash   */
    BYTE  opad[128];            /* outer pad, block-sized (HMAC only)        */
    int   ownObject;            /* freed on destroy if we allocated it       */
} EXB_HASH;

static const EXB_ALGDEF *find_alg(const WCHAR *name){
    int i; if(!name) return 0;
    for(i=0; g_algs[i].name; i++){ const WCHAR *a=g_algs[i].name,*b=name; while(*a&&*b&&*a==*b){a++;b++;} if(*a==0&&*b==0) return &g_algs[i]; }
    return 0;
}

/*===========================================================================
  The CNG primitive hashing surface the SPP engine imports. Signatures follow
  bcrypt.h; handles are PVOID.
===========================================================================*/
NTSTATUS WINAPI BCryptOpenAlgorithmProvider(void **phAlgorithm, const WCHAR *pszAlgId, const WCHAR *pszImpl, ULONG dwFlags){
    const EXB_ALGDEF *def; EXB_ALG *a; (void)pszImpl; (void)dwFlags;
    if(!phAlgorithm) return EXB_STATUS_INVALID_PARAMETER;
    def=find_alg(pszAlgId); if(!def) return EXB_STATUS_NOT_FOUND;
    a=(EXB_ALG*)HeapAlloc(GetProcessHeap(),0,sizeof(EXB_ALG)); if(!a) return EXB_STATUS_NO_MEMORY;
    a->tag=EXB_TAG_ALG; a->def=def; *phAlgorithm=a;
    EXB_TRACE_HV("BOpenAlgProvider digestlen",def->digest);
    return EXB_STATUS_SUCCESS;
}
NTSTATUS WINAPI BCryptCloseAlgorithmProvider(void *hAlgorithm, ULONG dwFlags){
    EXB_ALG *a=(EXB_ALG*)hAlgorithm; (void)dwFlags;
    if(!a||a->tag!=EXB_TAG_ALG) return EXB_STATUS_INVALID_PARAMETER; a->tag=0; HeapFree(GetProcessHeap(),0,a); return EXB_STATUS_SUCCESS;
}
/* Property names CNG callers query. */
static int weq(const WCHAR *a,const WCHAR *b){ while(*a&&*b&&*a==*b){a++;b++;} return *a==0&&*b==0; }
NTSTATUS WINAPI BCryptGetProperty(void *hObject, const WCHAR *pszProperty, BYTE *pbOutput, ULONG cbOutput, ULONG *pcbResult, ULONG dwFlags){
    static const WCHAR P_OBJLEN[]={'O','b','j','e','c','t','L','e','n','g','t','h',0};
    static const WCHAR P_HASHLEN[]={'H','a','s','h','D','i','g','e','s','t','L','e','n','g','t','h',0};
    static const WCHAR P_BLOCKLEN[]={'B','l','o','c','k','L','e','n','g','t','h',0};
    const EXB_ALGDEF *def=0; ULONG val; (void)dwFlags;
    if(!pszProperty||!pcbResult) return EXB_STATUS_INVALID_PARAMETER;
    if(hObject){ ULONG tag=*(ULONG*)hObject; if(tag==EXB_TAG_ALG) def=((EXB_ALG*)hObject)->def; else if(tag==EXB_TAG_HASH) def=((EXB_HASH*)hObject)->def; }
    if(!def) return EXB_STATUS_INVALID_PARAMETER;
    if(weq(pszProperty,P_OBJLEN)) val=sizeof(EXB_HASH);
    else if(weq(pszProperty,P_HASHLEN)) val=def->digest;
    else if(weq(pszProperty,P_BLOCKLEN)) val=def->block;
    else return EXB_STATUS_NOT_SUPPORTED;
    *pcbResult=sizeof(ULONG);
    if(!pbOutput) return EXB_STATUS_SUCCESS;
    if(cbOutput<sizeof(ULONG)) return EXB_STATUS_BUFFER_TOO_SMALL;
    *(ULONG*)pbOutput=val; return EXB_STATUS_SUCCESS;
}
NTSTATUS WINAPI BCryptCreateHash(void *hAlgorithm, void **phHash, BYTE *pbHashObject, ULONG cbHashObject, BYTE *pbSecret, ULONG cbSecret, ULONG dwFlags){
    EXB_ALG *a=(EXB_ALG*)hAlgorithm; EXB_HASH *hh; int own=0; (void)dwFlags;
    if(!a||a->tag!=EXB_TAG_ALG||!phHash) return EXB_STATUS_INVALID_PARAMETER;
    if(pbHashObject && cbHashObject>=sizeof(EXB_HASH)) hh=(EXB_HASH*)pbHashObject;
    else { hh=(EXB_HASH*)HeapAlloc(GetProcessHeap(),0,sizeof(EXB_HASH)); if(!hh) return EXB_STATUS_NO_MEMORY; own=1; }
    hh->tag=EXB_TAG_HASH; hh->def=a->def; hh->ownObject=own; hh->hmac=0;
    if(pbSecret && cbSecret){                              /* HMAC(key, msg) */
        BYTE k0[128]; ULONG bl=a->def->block,i; EXB_RAW tmp; ExbZero(k0,bl);
        if(cbSecret>bl){ raw_init(&tmp,a->def->alg); raw_update(&tmp,pbSecret,cbSecret); raw_final(&tmp,k0); }
        else ExbCopy(k0,pbSecret,cbSecret);
        hh->hmac=1; for(i=0;i<bl;i++) hh->opad[i]=(BYTE)(k0[i]^0x5c);
        raw_init(&hh->raw,a->def->alg); { BYTE ip[128]; for(i=0;i<bl;i++) ip[i]=(BYTE)(k0[i]^0x36); raw_update(&hh->raw,ip,bl); }
    } else raw_init(&hh->raw,a->def->alg);
    *phHash=hh; return EXB_STATUS_SUCCESS;
}
NTSTATUS WINAPI BCryptHashData(void *hHash, BYTE *pbInput, ULONG cbInput, ULONG dwFlags){
    EXB_HASH *hh=(EXB_HASH*)hHash; (void)dwFlags;
    if(!hh||hh->tag!=EXB_TAG_HASH) return EXB_STATUS_INVALID_PARAMETER;
    if(cbInput) raw_update(&hh->raw,pbInput,cbInput); return EXB_STATUS_SUCCESS;
}
NTSTATUS WINAPI BCryptFinishHash(void *hHash, BYTE *pbOutput, ULONG cbOutput, ULONG dwFlags){
    EXB_HASH *hh=(EXB_HASH*)hHash; (void)dwFlags;
    if(!hh||hh->tag!=EXB_TAG_HASH||!pbOutput) return EXB_STATUS_INVALID_PARAMETER;
    EXB_TRACE_HV("BFinishHash digestlen",hh->def->digest);
    if(cbOutput<hh->def->digest) return EXB_STATUS_BUFFER_TOO_SMALL;
    if(hh->hmac){ BYTE inner[64]; EXB_RAW o; raw_final(&hh->raw,inner); raw_init(&o,hh->def->alg); raw_update(&o,hh->opad,hh->def->block); raw_update(&o,inner,hh->def->digest); raw_final(&o,pbOutput); }
    else raw_final(&hh->raw,pbOutput);
    return EXB_STATUS_SUCCESS;
}
NTSTATUS WINAPI BCryptDestroyHash(void *hHash){
    EXB_HASH *hh=(EXB_HASH*)hHash; if(!hh||hh->tag!=EXB_TAG_HASH) return EXB_STATUS_INVALID_PARAMETER;
    hh->tag=0; if(hh->ownObject) HeapFree(GetProcessHeap(),0,hh); return EXB_STATUS_SUCCESS;
}
NTSTATUS WINAPI BCryptDuplicateHash(void *hHash, void **phNewHash, BYTE *pbHashObject, ULONG cbHashObject, ULONG dwFlags){
    EXB_HASH *src=(EXB_HASH*)hHash, *dst; int own=0; (void)dwFlags;
    if(!src||src->tag!=EXB_TAG_HASH||!phNewHash) return EXB_STATUS_INVALID_PARAMETER;
    if(pbHashObject && cbHashObject>=sizeof(EXB_HASH)) dst=(EXB_HASH*)pbHashObject;
    else { dst=(EXB_HASH*)HeapAlloc(GetProcessHeap(),0,sizeof(EXB_HASH)); if(!dst) return EXB_STATUS_NO_MEMORY; own=1; }
    ExbCopy(dst,src,sizeof(EXB_HASH)); dst->ownObject=own; *phNewHash=dst; return EXB_STATUS_SUCCESS;
}
/* One-shot hash (CNG BCryptHash, Win8+ but harmless to provide). */
NTSTATUS WINAPI BCryptHash(void *hAlgorithm, BYTE *pbSecret, ULONG cbSecret, BYTE *pbInput, ULONG cbInput, BYTE *pbOutput, ULONG cbOutput){
    void *h; NTSTATUS s=BCryptCreateHash(hAlgorithm,&h,0,0,pbSecret,cbSecret,0); if(s) return s;
    s=BCryptHashData(h,pbInput,cbInput,0); if(!s) s=BCryptFinishHash(h,pbOutput,cbOutput,0); BCryptDestroyHash(h); return s;
}
/*===========================================================================
  RSA public-key signature verification.

  The Office 2010 SPP engine (OSPPOBJS/OSPPCEXT) validates the product key by
  verifying an RSA PKCS#1 v1.5 signature over a SHA hash. On Vista+ it does this
  entirely through CNG: it imports the RSA public key with crypt32!
  CryptImportPublicKeyInfoEx2 (which yields a BCRYPT_KEY_HANDLE) and then calls
  bcrypt!BCryptVerifySignature. Windows 2000 has neither, so we supply both:
    - ExRsaImportPublicKeyInfoEx2 is the Ex2 drop-in (routed in from the osppsvc
      GetProcAddress hook in ExRpcrt4); it parses the public key and returns an
      EXB_RSAKEY handle.
    - BCryptVerifySignature consumes that handle and does a real verification.

  Big integers are 32-bit limbs stored little-endian (limb[0] = least
  significant). Modular reduction is schoolbook binary long division: trivially
  correct, and since a verify is only ~17 modular multiplications with a small
  public exponent, speed does not matter.
===========================================================================*/
#define EXB_STATUS_INVALID_SIGNATURE ((NTSTATUS)0xC000A000)
#define EXB_RSA_LN 130              /* modulus limbs: supports up to 4160-bit keys */
#define EXB_RSA_PN (2*EXB_RSA_LN+2) /* product / scratch width                     */
#define EXB_TAG_RSAKEY 0x42526b79u  /* 'BRky'                                      */

typedef struct {
    ULONG tag;                 /* EXB_TAG_RSAKEY                    */
    int   klimbs;              /* number of 32-bit limbs in modulus */
    int   modbytes;            /* modulus length in bytes (EM size) */
    ULONG n[EXB_RSA_LN];       /* modulus, little-endian limbs      */
    BYTE  e[8];                /* public exponent, big-endian       */
    int   elen;                /* exponent length in bytes          */
} EXB_RSAKEY;

static int bn_cmp(const ULONG *a, const ULONG *b, int n){      /* -1 / 0 / 1 */
    int i; for(i=n-1;i>=0;i--){ if(a[i]<b[i]) return -1; if(a[i]>b[i]) return 1; } return 0;
}
static void bn_mul(ULONG *r, const ULONG *a, const ULONG *b, int n){ /* r[2n] = a[n]*b[n] */
    int i,j; for(i=0;i<2*n;i++) r[i]=0;
    for(i=0;i<n;i++){ EXB_U64 carry=0; int k;
        for(j=0;j<n;j++){ EXB_U64 cur=(EXB_U64)a[i]*b[j]+r[i+j]+carry; r[i+j]=(ULONG)cur; carry=cur>>32; }
        k=i+n; while(carry){ EXB_U64 cur=(EXB_U64)r[k]+carry; r[k]=(ULONG)cur; carry=cur>>32; k++; }
    }
}
static void bn_mod(ULONG *r, const ULONG *t, int tn, const ULONG *m, int n){ /* r[n] = t[tn] mod m[n] */
    ULONG rr[EXB_RSA_LN+1]; int i,bit,totbits=tn*32;
    for(i=0;i<=n;i++) rr[i]=0;
    for(bit=totbits-1; bit>=0; bit--){
        ULONG carry=0;                                         /* rr <<= 1 over n+1 limbs   */
        for(i=0;i<=n;i++){ ULONG nc=rr[i]>>31; rr[i]=(rr[i]<<1)|carry; carry=nc; }
        rr[0] |= (t[bit>>5]>>(bit&31))&1;                      /* shift in bit 'bit' of t    */
        if(rr[n]!=0 || bn_cmp(rr,m,n)>=0){                     /* if rr >= m then rr -= m    */
            EXB_U64 borrow=0; int j;
            for(j=0;j<n;j++){ EXB_U64 bb=(EXB_U64)m[j]+borrow, ai=rr[j]; rr[j]=(ULONG)(ai-bb); borrow=(ai<bb)?1:0; }
            rr[n]-=(ULONG)borrow;
        }
    }
    for(i=0;i<n;i++) r[i]=rr[i];
}
static void bn_modmul(ULONG *r, const ULONG *a, const ULONG *b, const ULONG *m, int n){
    ULONG t[EXB_RSA_PN]; bn_mul(t,a,b,n); bn_mod(r,t,2*n,m,n);
}
static void bn_modexp(ULONG *res, const ULONG *base, const BYTE *e, int elen, const ULONG *m, int n){
    ULONG b[EXB_RSA_LN], t[EXB_RSA_LN]; int i,byte,bit;
    for(i=0;i<n;i++){ res[i]=0; b[i]=base[i]; } res[0]=1;        /* res = 1                    */
    for(byte=0; byte<elen; byte++)                              /* left-to-right square&mul   */
        for(bit=7; bit>=0; bit--){
            bn_modmul(t,res,res,m,n); for(i=0;i<n;i++) res[i]=t[i];
            if((e[byte]>>bit)&1){ bn_modmul(t,res,b,m,n); for(i=0;i<n;i++) res[i]=t[i]; }
        }
}
static int bn_load_be(ULONG *a, int maxlimbs, const BYTE *be, int belen){ /* -> #limbs, 0 on overflow */
    int p,li=0,sh=0,limbs; ULONG i;
    for(i=0;i<(ULONG)maxlimbs;i++) a[i]=0;
    while(belen>0 && be[0]==0){ be++; belen--; }                /* strip leading zero bytes   */
    limbs=(belen+3)/4; if(limbs>maxlimbs) return 0;
    for(p=belen-1; p>=0; p--){ a[li]|=((ULONG)be[p])<<sh; sh+=8; if(sh==32){sh=0;li++;} }
    return limbs?limbs:1;
}
static void bn_to_be(BYTE *be, int belen, const ULONG *a){      /* big-endian, fixed width    */
    int j; for(j=0;j<belen;j++) be[belen-1-j]=(BYTE)(a[j>>2]>>((j&3)*8));
}
/* ASN.1 DER definite length; advances *pp past the length octets. */
static ULONG asn1_len(const BYTE **pp){
    const BYTE *p=*pp; ULONG len;
    if(*p<0x80){ len=*p++; } else { int nb=*p++ & 0x7f; len=0; while(nb-->0){ len=(len<<8)|*p++; } }
    *pp=p; return len;
}
/* PKCS#1 v1.5 DigestInfo DER prefixes (algorithm header preceding the raw hash). */
static const BYTE DI_SHA1[]  ={0x30,0x21,0x30,0x09,0x06,0x05,0x2b,0x0e,0x03,0x02,0x1a,0x05,0x00,0x04,0x14};
static const BYTE DI_SHA256[]={0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20};
static const BYTE DI_SHA384[]={0x30,0x41,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02,0x05,0x00,0x04,0x30};
static const BYTE DI_SHA512[]={0x30,0x51,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03,0x05,0x00,0x04,0x40};
static const BYTE DI_MD5[]   ={0x30,0x20,0x30,0x0c,0x06,0x08,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x02,0x05,0x05,0x00,0x04,0x10};
/* Pick the DigestInfo prefix from the PKCS1 padding info's algorithm id, or,
   if that is absent/unknown, infer it from the hash length. */
static const BYTE *ex_digestinfo(void *pPaddingInfo, ULONG cbHash, int *preflen){
    const WCHAR *alg = pPaddingInfo ? *(const WCHAR**)pPaddingInfo : 0;
    if(alg){
        if(weq(alg,N_SHA256)){ *preflen=sizeof DI_SHA256; return DI_SHA256; }
        if(weq(alg,N_SHA1))  { *preflen=sizeof DI_SHA1;   return DI_SHA1;   }
        if(weq(alg,N_SHA384)){ *preflen=sizeof DI_SHA384; return DI_SHA384; }
        if(weq(alg,N_SHA512)){ *preflen=sizeof DI_SHA512; return DI_SHA512; }
        if(weq(alg,N_MD5))   { *preflen=sizeof DI_MD5;    return DI_MD5;    }
    }
    switch(cbHash){                                            /* fall back on digest size   */
        case 20: *preflen=sizeof DI_SHA1;   return DI_SHA1;
        case 32: *preflen=sizeof DI_SHA256; return DI_SHA256;
        case 48: *preflen=sizeof DI_SHA384; return DI_SHA384;
        case 64: *preflen=sizeof DI_SHA512; return DI_SHA512;
        case 16: *preflen=sizeof DI_MD5;    return DI_MD5;
    }
    *preflen=0; return 0;                                      /* raw hash, no DigestInfo    */
}

/* wincrypt.h CERT_PUBLIC_KEY_INFO, mirrored so field access is correct on the
   32-bit target (and portable enough to unit-test on the host). */
typedef struct { DWORD cbData; BYTE *pbData; }                    EXB_CRYPT_BLOB;
typedef struct { LPSTR pszObjId; EXB_CRYPT_BLOB Parameters; }     EXB_CRYPT_ALGID;
typedef struct { DWORD cbData; BYTE *pbData; DWORD cUnusedBits; } EXB_CRYPT_BIT_BLOB;
typedef struct { EXB_CRYPT_ALGID Algorithm; EXB_CRYPT_BIT_BLOB PublicKey; } EXB_CERT_PUBLIC_KEY_INFO;

/* crypt32!CryptImportPublicKeyInfoEx2 drop-in. Parses the RSA public key in
   pInfo->PublicKey (DER RSAPublicKey: SEQUENCE { INTEGER modulus, INTEGER exp })
   into an EXB_RSAKEY and returns it as the BCRYPT_KEY_HANDLE. */
NTSTATUS WINAPI ExRsaImportPublicKeyInfoEx2(DWORD dwCertEncodingType, void *pInfo, DWORD dwFlags, void *pvAuxInfo, void **phKey){
    const EXB_CERT_PUBLIC_KEY_INFO *info=(const EXB_CERT_PUBLIC_KEY_INFO*)pInfo;
    const BYTE *p,*end,*modptr,*expptr; ULONG pkLen,modlen,explen; EXB_RSAKEY *k; int kl;
    (void)dwCertEncodingType;(void)dwFlags;(void)pvAuxInfo;
    EXB_TRACE_V("Ex2 ENTRY pInfo",(ULONG)(ULONG_PTR)pInfo);
    if(!pInfo||!phKey){ EXB_TRACE_V("Ex2 badparam",0); return EXB_STATUS_INVALID_PARAMETER; }
    pkLen = info->PublicKey.cbData; p = info->PublicKey.pbData;
    if(!p||pkLen<8){ EXB_TRACE_V("Ex2 pk too small pkLen",pkLen); return EXB_STATUS_INVALID_PARAMETER; }
    end=p+pkLen;
    if(*p++!=0x30) return EXB_STATUS_INVALID_PARAMETER; asn1_len(&p);     /* RSAPublicKey SEQUENCE */
    if(p>=end||*p++!=0x02) return EXB_STATUS_INVALID_PARAMETER;           /* INTEGER modulus       */
    modlen=asn1_len(&p); modptr=p; p+=modlen;
    if(p>=end||*p++!=0x02) return EXB_STATUS_INVALID_PARAMETER;           /* INTEGER exponent      */
    explen=asn1_len(&p); expptr=p; p+=explen;
    if(p>end) return EXB_STATUS_INVALID_PARAMETER;
    while(modlen>0 && *modptr==0){ modptr++; modlen--; }                  /* strip DER sign byte   */
    while(explen>0 && *expptr==0){ expptr++; explen--; }
    if(modlen==0 || explen==0 || explen>8) return EXB_STATUS_INVALID_PARAMETER;
    k=(EXB_RSAKEY*)HeapAlloc(GetProcessHeap(),0,sizeof(EXB_RSAKEY)); if(!k) return EXB_STATUS_NO_MEMORY;
    kl=bn_load_be(k->n,EXB_RSA_LN,modptr,modlen);
    if(!kl){ HeapFree(GetProcessHeap(),0,k); return EXB_STATUS_NOT_SUPPORTED; }
    k->klimbs=kl; k->modbytes=(int)modlen; k->elen=(int)explen;
    ExbCopy(k->e,expptr,explen); k->tag=EXB_TAG_RSAKEY; *phKey=k;
    EXB_TRACE_V("Ex2 import ok modbytes",k->modbytes);
    return EXB_STATUS_SUCCESS;
}

NTSTATUS WINAPI BCryptVerifySignature(void *hKey, void *pPaddingInfo, BYTE *pbHash, ULONG cbHash,
                                      BYTE *pbSignature, ULONG cbSignature, ULONG dwFlags){
    EXB_RSAKEY *k=(EXB_RSAKEY*)hKey; ULONG s[EXB_RSA_LN], em[EXB_RSA_LN];
    BYTE emb[EXB_RSA_LN*4], expect[EXB_RSA_LN*4]; const BYTE *prefix; int preflen,i,pad,tlen; (void)dwFlags;
    EXB_TRACE_V("Verify cbHash",cbHash); EXB_TRACE_V("Verify cbSig",cbSignature); EXB_TRACE_V("Verify flags",dwFlags);
    if(!k||k->tag!=EXB_TAG_RSAKEY||!pbHash||!pbSignature){ EXB_TRACE_V("Verify badparam",0); return EXB_STATUS_INVALID_PARAMETER; }
    if((int)cbSignature!=k->modbytes){ EXB_TRACE_V("Verify sizemismatch modbytes",k->modbytes); return EXB_STATUS_INVALID_SIGNATURE; }
    if(!bn_load_be(s,EXB_RSA_LN,pbSignature,cbSignature)) return EXB_STATUS_INVALID_SIGNATURE;
    if(bn_cmp(s,k->n,k->klimbs)>=0){                            /* signature must be < modulus */
        ULONG t[EXB_RSA_PN]; for(i=0;i<k->klimbs;i++) t[i]=s[i]; for(;i<2*k->klimbs;i++) t[i]=0;
        bn_mod(s,t,2*k->klimbs,k->n,k->klimbs);
    }
    bn_modexp(em,s,k->e,k->elen,k->n,k->klimbs);               /* m = s^e mod n               */
    bn_to_be(emb,k->modbytes,em);
    prefix=ex_digestinfo(pPaddingInfo,cbHash,&preflen);        /* rebuild the expected EM ... */
    tlen=preflen+(int)cbHash;
    if(tlen+11 > k->modbytes) return EXB_STATUS_INVALID_SIGNATURE;
    expect[0]=0x00; expect[1]=0x01; pad=k->modbytes-3-tlen;
    for(i=0;i<pad;i++) expect[2+i]=0xFF; expect[2+pad]=0x00;
    for(i=0;i<preflen;i++) expect[3+pad+i]=prefix[i];
    for(i=0;i<(int)cbHash;i++) expect[3+pad+preflen+i]=pbHash[i];
    for(i=0;i<k->modbytes;i++) if(emb[i]!=expect[i]){
        EXB_TRACE_V("Verify MISMATCH at byte",i); EXB_TRACE_V("  got",emb[i]); EXB_TRACE_V("  exp",expect[i]); EXB_TRACE_V("  emb[0..1]",((ULONG)emb[0]<<8)|emb[1]);
        return EXB_STATUS_INVALID_SIGNATURE; }
    EXB_TRACE_V("Verify SUCCESS preflen",preflen);
    return EXB_STATUS_SUCCESS;                                  /* ... and compare byte-for-byte */
}

NTSTATUS WINAPI BCryptDestroyKey(void *hKey){
    EXB_RSAKEY *k=(EXB_RSAKEY*)hKey;
    if(k && k->tag==EXB_TAG_RSAKEY){ k->tag=0; HeapFree(GetProcessHeap(),0,k); }
    return EXB_STATUS_SUCCESS;
}
void WINAPI BCryptFreeBuffer(void *pv){ if(pv) HeapFree(GetProcessHeap(),0,pv); }

/*===========================================================================
  BCryptGenRandom. Uses W2K's CryptGenRandom for genuine entropy; if the provider
  cannot be acquired, falls back to a SHA-256 counter DRBG seeded from volatile
  system state (tick count, perf counter, pid/tid and a running counter).
===========================================================================*/
NTSTATUS WINAPI BCryptGenRandom(void *hAlgorithm, BYTE *pbBuffer, ULONG cbBuffer, ULONG dwFlags){
    void *prov=0; (void)hAlgorithm; (void)dwFlags;
    if(!pbBuffer) return EXB_STATUS_INVALID_PARAMETER;
    /* 0xF0000000 = CRYPT_VERIFYCONTEXT, 1 = PROV_RSA_FULL */
    if(CryptAcquireContextW(&prov,0,0,1,0xF0000000)){ BOOL ok=CryptGenRandom(prov,cbBuffer,pbBuffer); CryptReleaseContext(prov,0); if(ok) return EXB_STATUS_SUCCESS; }
    { /* DRBG fallback */
        static ULONG counter=0; BYTE seed[64],block[32]; ULONG off=0,i; EXB_U64 pc=0;
        QueryPerformanceCounter(&pc);
        while(off<cbBuffer){ SHA256_CTX s; ULONG take; ExbZero(seed,sizeof seed);
            *(ULONG*)(seed+0)=GetTickCount(); *(ULONG*)(seed+4)=GetCurrentProcessId(); *(ULONG*)(seed+8)=GetCurrentThreadId();
            *(EXB_U64*)(seed+12)=pc; *(ULONG*)(seed+20)=++counter; *(ULONG*)(seed+24)=off;
            sha256_init(&s); sha256_update(&s,seed,sizeof seed); sha256_final(&s,block);
            take=cbBuffer-off; if(take>32)take=32; for(i=0;i<take;i++) pbBuffer[off+i]=block[i]; off+=take; pc+=0x9e3779b97f4a7c15ULL; }
    }
    return EXB_STATUS_SUCCESS;
}

/*===========================================================================
  Self-installing CryptImportPublicKeyInfoEx2 redirect.

  The SPP engine (OSPPOBJS in the service, OSPPCEXT in the setup custom-action
  host) resolves the Vista+ key importer crypt32!CryptImportPublicKeyInfoEx2 via
  GetProcAddress. Windows 2000's crypt32 lacks it, so the lookup returns NULL and
  product-key validation fails (SL_E_INVALID_PRODUCT_KEY). Because this DLL is
  loaded *by* that engine while it initializes its CNG crypto, our DllMain runs
  in the very process doing the verification, with the engine module already
  mapped. We patch that module's kernel32!GetProcAddress import slot (in memory
  only -- no binary patching) so the engine's lookup of the missing importer is
  answered with our own RSA importer; every other lookup passes straight through.
===========================================================================*/
typedef EXB_FARPROC (WINAPI *PFN_ExbGpa)(HANDLE, const char*);
static PFN_ExbGpa ExbRealGpa;                        /* captured real kernel32!GetProcAddress */

static int ExbStrEq(const char*a,const char*b){ while(*a&&*a==*b){a++;b++;} return *a==*b; }
static int ExbStrEqI(const char*a,const char*b){    /* ASCII case-insensitive (module names) */
    while(*a&&*b){ char ca=*a,cb=*b; if(ca>='A'&&ca<='Z')ca+=32; if(cb>='A'&&cb<='Z')cb+=32;
        if(ca!=cb) return 0; a++; b++; }
    return *a==*b;
}

/* Our GetProcAddress: redirect only the one missing name, pass through the rest. */
static EXB_FARPROC WINAPI ExbGetProcAddressHook(HANDLE mod, const char*name){
    if((SIZE_T)name>0xffff && ExbStrEq(name,"CryptImportPublicKeyInfoEx2")){
        EXB_TRACE_V("GPA redirect Ex2 -> ExBcrypt",1);
        return (EXB_FARPROC)ExRsaImportPublicKeyInfoEx2;
    }
    if(ExbRealGpa) return ExbRealGpa(mod,name);
    return GetProcAddress(mod,name);
}

/* Find module 'mod's live IAT slot for kernel32!GetProcAddress. 'mod' is a
   loaded image (its HMODULE is its base address), so RVAs resolve against it. */
static void** ExbFindGpaSlot(const BYTE*mod){
    DWORD peoff,impRva,i; const BYTE*pe; const BYTE*imp;
    if(mod[0]!='M'||mod[1]!='Z') return 0;
    peoff=*(DWORD*)(mod+0x3c); pe=mod+peoff;
    if(pe[0]!='P'||pe[1]!='E') return 0;
    impRva=*(DWORD*)(pe+24+96);                       /* optional hdr + data dir[1] (import) RVA */
    if(!impRva) return 0;
    imp=mod+impRva;
    for(;;){
        DWORD oft=*(DWORD*)(imp+0), nameRva=*(DWORD*)(imp+12), ft=*(DWORD*)(imp+16);
        const char*dll; const DWORD*intT; const DWORD*iatT;
        if(nameRva==0) break;                         /* end of import descriptor array */
        dll=(const char*)(mod+nameRva);
        if(ExbStrEqI(dll,"kernel32.dll")){
            intT=(const DWORD*)(mod+(oft?oft:ft));     /* names from INT, falling back to IAT */
            iatT=(const DWORD*)(mod+ft);
            for(i=0;intT[i];i++){
                DWORD t=intT[i];
                if(!(t&0x80000000)){                   /* import by name, not ordinal */
                    const char*fn=(const char*)(mod+t+2);  /* +2 skips the hint WORD */
                    if(ExbStrEq(fn,"GetProcAddress")) return (void**)&iatT[i];
                }
            }
        }
        imp+=20;                                       /* sizeof IMAGE_IMPORT_DESCRIPTOR */
    }
    return 0;
}

/* Patch one engine module's GetProcAddress slot to our redirect (idempotent). */
static int ExbPatchModule(const WCHAR*modName){
    HANDLE mod; void**slot; DWORD oldProt;
    mod=GetModuleHandleW(modName); if(!mod) return 0;  /* not loaded in this process */
    slot=ExbFindGpaSlot((const BYTE*)mod); if(!slot) return 0;
    if(*slot==(void*)ExbGetProcAddressHook) return 1;  /* already redirected */
    if(!ExbRealGpa) ExbRealGpa=(PFN_ExbGpa)*slot;      /* real GPA (or an upstream hook) */
    if(VirtualProtect(slot,sizeof(void*),0x04/*PAGE_READWRITE*/,&oldProt)){
        *slot=(void*)ExbGetProcAddressHook;
        VirtualProtect(slot,sizeof(void*),oldProt,&oldProt);
        return 1;
    }
    return 0;
}

/* Redirect the key importer in whichever SPP engine module is present here. */
static void ExbInstallEx2Redirect(void){
    static const WCHAR kObjs[]={'o','s','p','p','o','b','j','s','.','d','l','l',0};
    static const WCHAR kCext[]={'o','s','p','p','c','e','x','t','.','d','l','l',0};
    int a=ExbPatchModule(kObjs), b=ExbPatchModule(kCext);
    (void)a; (void)b;
    EXB_TRACE_V("DllMain pid",GetCurrentProcessId());
    EXB_TRACE_V("  patched osppobjs",a);
    EXB_TRACE_V("  patched osppcext",b);
}

BOOL WINAPI DllEntry(HINSTANCE inst, DWORD reason, PVOID reserved){
    (void)inst;(void)reserved;
    if(reason==1/*DLL_PROCESS_ATTACH*/) ExbInstallEx2Redirect();
    return 1;
}
