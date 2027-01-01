/*===========================================================================
  exrpcrt4_private.h -- what ExRpcrt4's source files share.
===========================================================================*/
#ifndef EXRPCRT4_PRIVATE_H
#define EXRPCRT4_PRIVATE_H

#include "excore.h"

/* The RPC runtime's types and answers (rpcdce.h, rpcnterr.h, winerror.h). */
typedef LONG  RPC_STATUS;
typedef PVOID RPC_BINDING_HANDLE;
#define RPC_S_OK              0L
#define RPC_S_INVALID_ARG     87L     /* ERROR_INVALID_PARAMETER */
#define RPC_S_INVALID_BINDING 1702L
#define RPC_S_CANNOT_SUPPORT  1764L

/* Put Windows XP's key import in place in Office 2010's Software Protection
   service as soon as its engine is loaded (exrpcrt4.c); cheap when there is
   nothing to do. */
VOID ExRpcrt4EnsureCryptRedirect(VOID);

#endif /* EXRPCRT4_PRIVATE_H */
