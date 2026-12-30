/*===========================================================================
  exlocaltrust.h -- this installation's own Windows File Protection trust
                    (ExWrapperSetup, install time).

  The system DLLs the installer augments on the machine (exaugment.h) have
  hashes that exist only there, so the catalog that makes Windows File
  Protection accept them is made there too (excatalog.h), for them and for
  every other protected file the package replaces. Its signature must chain to
  a root the machine trusts. A root whose private key somebody keeps would be
  a danger to every machine that trusts it, so there is none: the installation
  makes its own, with Windows' own CryptoAPI:

    * two RSA key pairs of 2048 bits, each generated in a verify-only
      context: ephemeral keys that never reach a key container or the disk
      and are gone when the context is released -- the root authority and
      the catalog signer it certifies (the policy wants a chain, not a lone
      self-signed certificate);
    * the two certificates and the signed catalog of the given members
      (excatalog.c lays out the DER), every signature checked against its
      public key before it is used;
    * the root certificate's SHA-1 thumbprint -- the name the machine's ROOT
      store files it under, so the uninstaller removes exactly this root.

  Both private keys are destroyed before ExLocalTrustBuild returns: nothing
  can ever sign with this root again, so it vouches for exactly the files
  listed in this one catalog and for nothing else.
===========================================================================*/
#ifndef EXLOCALTRUST_H
#define EXLOCALTRUST_H

#define EXLT_KEY_BITS              2048u
#define EXLT_MAX_CERTIFICATE_BYTES 2048u
#define EXLT_THUMBPRINT_BYTES      20u

/* What ExLocalTrustBuild made. */
typedef struct _EXLT_TRUST {
    unsigned char rootCertificate[EXLT_MAX_CERTIFICATE_BYTES];  /* DER          */
    unsigned int  rootCertificateBytes;
    unsigned char rootThumbprint[EXLT_THUMBPRINT_BYTES];        /* SHA-1 of it  */
    unsigned int  catalogBytes;              /* the catalog, in the caller's buffer */
    char          detail[256];               /* how the keys were made, or what
                                                failed -- plain ASCII, for the log */
} EXLT_TRUST;

/* Make the keys, the two certificates and the catalog listing memberCount
   Authenticode SHA-1 hashes (memberHashes: memberCount x 20 bytes, see
   ExCatAuthenticodeSha1), signed by the new signer. The catalog is written to
   catalog[0..catalogCapacity). Returns non-zero on success; on failure
   trust->detail says which step failed (and nothing was made that could be
   installed). */
int ExLocalTrustBuild(const unsigned char *memberHashes, unsigned int memberCount,
                      unsigned char *catalog, unsigned int catalogCapacity, EXLT_TRUST *trust);

#endif /* EXLOCALTRUST_H */
