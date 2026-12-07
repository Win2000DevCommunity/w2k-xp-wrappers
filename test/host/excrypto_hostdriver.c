/*===========================================================================
  excrypto_hostdriver.c -- host-side (Linux x86-64) command driver for the
                           ExCrypto primitive library.

  This program is NOT part of the Windows 2000 build. It links the very same
  core/crypto sources the shim modules link, and exposes each primitive as
  a line-oriented command so that test/host/excrypto_hosttest.py can compare
  every result against independent reference implementations (Python's
  hashlib and the "cryptography" package). All data crosses the boundary as
  hexadecimal strings.

  Commands (one per line; tokens separated by spaces; "-" means empty):
    HASH      <alg> <message>                      -> digest
    AESENC    <key> <block16>                      -> block16
    AESDEC    <key> <block16>                      -> block16
    RSAPUB    <n> <e> <input>                      -> output     (big-endian)
    RSAPRIV   <n> <e> <p> <q> <dp> <dq> <qinv> <d|-> <input> -> output
    SIGENC    <alg> <digest> <k>                   -> EM
    PKCS1ENC  <message> <k> <random>               -> EM   (random = PS supply)
    PKCS1DEC  <EM>                                 -> message
    OAEPENC   <alg> <label> <message> <k> <seed>   -> EM
    OAEPDEC   <alg> <label> <EM>                   -> message
  <alg> is the EXCRYPTO_HASH_ALGORITHM number. Output is "OK <hex>" or
  "ERR <status>".
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "excrypto.h"

#define MAX_BYTES 70000   /* largest test message is 64 KB + 13 */

static int HexValue(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode a hex token ("-" = empty). Returns the byte count or -1. */
static int DecodeHex(const char *text, EXCRYPTO_BYTE *out, int capacity)
{
    int length, i;
    if (strcmp(text, "-") == 0) return 0;
    length = (int)strlen(text);
    if (length % 2 != 0 || length / 2 > capacity) return -1;
    for (i = 0; i < length / 2; i++) {
        int high = HexValue(text[2 * i]), low = HexValue(text[2 * i + 1]);
        if (high < 0 || low < 0) return -1;
        out[i] = (EXCRYPTO_BYTE)(high * 16 + low);
    }
    return length / 2;
}

static void PrintHex(const EXCRYPTO_BYTE *data, unsigned int length)
{
    unsigned int i;
    printf("OK ");
    if (length == 0) printf("-");
    for (i = 0; i < length; i++) printf("%02x", data[i]);
    printf("\n");
}

/* Deterministic "random" source for reproducible padding tests: hands out
   the bytes the test script supplied, in order. */
typedef struct { const EXCRYPTO_BYTE *bytes; unsigned int length, used; } SCRIPTED_RANDOM;
static int ScriptedRandom(void *context, EXCRYPTO_BYTE *buffer, EXCRYPTO_UINT32 length)
{
    SCRIPTED_RANDOM *source = (SCRIPTED_RANDOM *)context;
    unsigned int i;
    if (source->used + length > source->length) return 0;
    for (i = 0; i < length; i++) buffer[i] = source->bytes[source->used++];
    return 1;
}

static EXCRYPTO_BYTE a[MAX_BYTES], b[MAX_BYTES], c[MAX_BYTES], d[MAX_BYTES], e[MAX_BYTES];
static EXCRYPTO_BYTE f[MAX_BYTES], g[MAX_BYTES], h[MAX_BYTES], in[MAX_BYTES], out[MAX_BYTES];

int main(void)
{
    static char line[1 << 20];   /* holds a 64 KB message as hex with room to spare */
    static EXCRYPTO_RSA_KEY key;
    static EXCRYPTO_RSA_WORKSPACE workspace;

    /* One reply line per command, delivered immediately: the test script
       waits for each reply before sending the next command. */
    setvbuf(stdout, NULL, _IOLBF, 0);

    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *tokens[16];
        int count = 0;
        char *token = strtok(line, " \r\n");
        while (token != NULL && count < 16) { tokens[count++] = token; token = strtok(NULL, " \r\n"); }
        if (count == 0) continue;

        if (strcmp(tokens[0], "HASH") == 0 && count == 3) {
            int length = DecodeHex(tokens[2], a, MAX_BYTES);
            EXCRYPTO_HASH_ALGORITHM algorithm = (EXCRYPTO_HASH_ALGORITHM)atoi(tokens[1]);
            EXCRYPTO_HASH hash;
            /* Feed the message in uneven pieces to exercise the buffering. */
            int offset = 0, piece = 1;
            if (ExCryptoHashBegin(&hash, algorithm) != ExCryptoSuccess) { printf("ERR unsupported\n"); continue; }
            while (offset < length) {
                int take = (piece < length - offset) ? piece : length - offset;
                ExCryptoHashAppend(&hash, a + offset, (EXCRYPTO_UINT32)take);
                offset += take; piece = piece * 3 + 1;
            }
            ExCryptoHashFinish(&hash, out);
            PrintHex(out, hash.digestBytes);
        } else if ((strcmp(tokens[0], "AESENC") == 0 || strcmp(tokens[0], "AESDEC") == 0) && count == 3) {
            EXCRYPTO_AES_KEY aesKey;
            int keyLength = DecodeHex(tokens[1], a, MAX_BYTES);
            if (DecodeHex(tokens[2], b, MAX_BYTES) != 16 ||
                ExCryptoAesExpandKey(&aesKey, a, (EXCRYPTO_UINT32)keyLength) != ExCryptoSuccess) {
                printf("ERR param\n"); continue;
            }
            if (tokens[0][3] == 'E') ExCryptoAesEncryptBlock(&aesKey, b, out);
            else                     ExCryptoAesDecryptBlock(&aesKey, b, out);
            PrintHex(out, 16);
        } else if (strcmp(tokens[0], "RSAPUB") == 0 && count == 4) {
            EXCRYPTO_RSA_COMPONENTS components;
            EXCRYPTO_STATUS status;
            memset(&components, 0, sizeof(components));
            components.modulus.length = (EXCRYPTO_UINT32)DecodeHex(tokens[1], a, MAX_BYTES); components.modulus.data = a;
            components.publicExponent.length = (EXCRYPTO_UINT32)DecodeHex(tokens[2], b, MAX_BYTES); components.publicExponent.data = b;
            status = ExCryptoRsaLoadKey(&key, &components, ExCryptoBigEndian);
            if (status != ExCryptoSuccess) { printf("ERR %d\n", status); continue; }
            DecodeHex(tokens[3], in, MAX_BYTES);
            status = ExCryptoRsaPublicOperation(&key, in, out, &workspace);
            if (status != ExCryptoSuccess) { printf("ERR %d\n", status); continue; }
            PrintHex(out, key.modulusBytes);
        } else if (strcmp(tokens[0], "RSAPRIV") == 0 && count == 10) {
            EXCRYPTO_RSA_COMPONENTS components;
            EXCRYPTO_STATUS status;
            memset(&components, 0, sizeof(components));
            components.modulus.length         = (EXCRYPTO_UINT32)DecodeHex(tokens[1], a, MAX_BYTES); components.modulus.data = a;
            components.publicExponent.length  = (EXCRYPTO_UINT32)DecodeHex(tokens[2], b, MAX_BYTES); components.publicExponent.data = b;
            components.prime1.length          = (EXCRYPTO_UINT32)DecodeHex(tokens[3], c, MAX_BYTES); components.prime1.data = c;
            components.prime2.length          = (EXCRYPTO_UINT32)DecodeHex(tokens[4], d, MAX_BYTES); components.prime2.data = d;
            components.exponent1.length       = (EXCRYPTO_UINT32)DecodeHex(tokens[5], e, MAX_BYTES); components.exponent1.data = e;
            components.exponent2.length       = (EXCRYPTO_UINT32)DecodeHex(tokens[6], f, MAX_BYTES); components.exponent2.data = f;
            components.coefficient.length     = (EXCRYPTO_UINT32)DecodeHex(tokens[7], g, MAX_BYTES); components.coefficient.data = g;
            components.privateExponent.length = (EXCRYPTO_UINT32)DecodeHex(tokens[8], h, MAX_BYTES);
            components.privateExponent.data   = components.privateExponent.length ? h : NULL;
            status = ExCryptoRsaLoadKey(&key, &components, ExCryptoBigEndian);
            if (status != ExCryptoSuccess) { printf("ERR %d\n", status); continue; }
            DecodeHex(tokens[9], in, MAX_BYTES);
            status = ExCryptoRsaPrivateOperation(&key, in, out, &workspace);
            if (status != ExCryptoSuccess) { printf("ERR %d\n", status); continue; }
            PrintHex(out, key.modulusBytes);
        } else if (strcmp(tokens[0], "SIGENC") == 0 && count == 4) {
            int digestLength = DecodeHex(tokens[2], a, MAX_BYTES);
            unsigned int k = (unsigned int)atoi(tokens[3]);
            EXCRYPTO_STATUS status = ExCryptoPkcs1SignatureEncode((EXCRYPTO_HASH_ALGORITHM)atoi(tokens[1]),
                                                                  a, (EXCRYPTO_UINT32)digestLength, out, k);
            if (status != ExCryptoSuccess) { printf("ERR %d\n", status); continue; }
            PrintHex(out, k);
        } else if (strcmp(tokens[0], "PKCS1ENC") == 0 && count == 4) {
            SCRIPTED_RANDOM source;
            int messageLength = DecodeHex(tokens[1], a, MAX_BYTES);
            unsigned int k = (unsigned int)atoi(tokens[2]);
            EXCRYPTO_STATUS status;
            source.length = (unsigned int)DecodeHex(tokens[3], b, MAX_BYTES); source.bytes = b; source.used = 0;
            status = ExCryptoPkcs1EncryptionEncode(a, (EXCRYPTO_UINT32)messageLength, out, k, ScriptedRandom, &source);
            if (status != ExCryptoSuccess) { printf("ERR %d\n", status); continue; }
            PrintHex(out, k);
        } else if (strcmp(tokens[0], "PKCS1DEC") == 0 && count == 2) {
            EXCRYPTO_UINT32 offset, length;
            int k = DecodeHex(tokens[1], a, MAX_BYTES);
            EXCRYPTO_STATUS status = ExCryptoPkcs1EncryptionDecode(a, (EXCRYPTO_UINT32)k, &offset, &length);
            if (status != ExCryptoSuccess) { printf("ERR %d\n", status); continue; }
            PrintHex(a + offset, length);
        } else if (strcmp(tokens[0], "OAEPENC") == 0 && count == 6) {
            SCRIPTED_RANDOM source;
            int labelLength = DecodeHex(tokens[2], a, MAX_BYTES);
            int messageLength = DecodeHex(tokens[3], b, MAX_BYTES);
            unsigned int k = (unsigned int)atoi(tokens[4]);
            EXCRYPTO_STATUS status;
            source.length = (unsigned int)DecodeHex(tokens[5], c, MAX_BYTES); source.bytes = c; source.used = 0;
            status = ExCryptoOaepEncode((EXCRYPTO_HASH_ALGORITHM)atoi(tokens[1]), labelLength ? a : NULL,
                                        (EXCRYPTO_UINT32)labelLength, b, (EXCRYPTO_UINT32)messageLength,
                                        out, k, ScriptedRandom, &source);
            if (status != ExCryptoSuccess) { printf("ERR %d\n", status); continue; }
            PrintHex(out, k);
        } else if (strcmp(tokens[0], "OAEPDEC") == 0 && count == 4) {
            EXCRYPTO_UINT32 offset, length;
            int labelLength = DecodeHex(tokens[2], a, MAX_BYTES);
            int k = DecodeHex(tokens[3], b, MAX_BYTES);
            EXCRYPTO_STATUS status = ExCryptoOaepDecode((EXCRYPTO_HASH_ALGORITHM)atoi(tokens[1]),
                                                        labelLength ? a : NULL, (EXCRYPTO_UINT32)labelLength,
                                                        b, (EXCRYPTO_UINT32)k, &offset, &length);
            if (status != ExCryptoSuccess) { printf("ERR %d\n", status); continue; }
            PrintHex(b + offset, length);
        } else {
            printf("ERR badcommand\n");
        }
        fflush(stdout);
    }
    return 0;
}
