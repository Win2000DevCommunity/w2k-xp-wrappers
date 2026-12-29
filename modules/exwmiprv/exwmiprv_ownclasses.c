/*===========================================================================
  exwmiprv_ownclasses.c -- the classes of the providers this program has itself,
                           as a provider's DLL would give them.

      exwmiprv_drivers.c     drivers' methods with a list among their parameters
      exwmiprv_clients.c     the programs that have a provider of their own
      exwmiprv_decoupled.c   a provider that runs in such programs
===========================================================================*/
#include "exwmiprv.h"
#include "exwmidecoupled.h"

static const EXWMI_GUID kIidClassFactory = EXWMI_IID_CLASS_FACTORY;

typedef struct {
    COM_CLASS_FACTORY        Factory;
    EXWMI_GUID               ClassId;
    const OWN_PROVIDER_KIND *Kind;
} OWN_CLASS;

static HRESULT WINAPI FactoryQueryInterface(COM_CLASS_FACTORY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidClassFactory) ? self : NULL;
    return *object != NULL ? S_OK_ : E_NOINTERFACE_;
}
/* They are there as long as the program. */
static ULONG WINAPI FactoryAddRef(COM_CLASS_FACTORY *self) { (void)self; return 2; }
static ULONG WINAPI FactoryRelease(COM_CLASS_FACTORY *self) { (void)self; return 1; }

static HRESULT WINAPI FactoryCreateInstance(COM_CLASS_FACTORY *self, COM_UNKNOWN *outer, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    return outer != NULL ? CLASS_E_NOAGGREGATION_ : MakeOwnProvider(((OWN_CLASS *)self)->Kind, interfaceId, object);
}

static HRESULT WINAPI FactoryLockServer(COM_CLASS_FACTORY *self, BOOL lock) { (void)self; (void)lock; return S_OK_; }

HRESULT WINAPI GetOwnProviderClass(const EXWMI_GUID *classId, const EXWMI_GUID *interfaceId, PVOID *object)
{
    static const COM_CLASS_FACTORY_METHODS methods = {
        FactoryQueryInterface, FactoryAddRef, FactoryRelease, FactoryCreateInstance, FactoryLockServer
    };
    static OWN_CLASS classes[] = {
        { { &methods }, { 0x06CD0BE4, 0x3BF1, 0x4910, { 0x88, 0xD9, 0xD2, 0x23, 0xCE, 0x2D, 0xF1, 0xBF } }, &g_driverMethods },
        { { &methods }, { 0x8BD5E7E9, 0x4B58, 0x4FD2, { 0x9A, 0x35, 0x70, 0x1C, 0x7E, 0x0B, 0x51, 0xE4 } }, &g_clientRegistry },
        { { &methods }, EXWMI_CLSID_DECOUPLED_PROVIDER, &g_decoupledProvider },
    };
    DWORD index;
    for (index = 0; index < sizeof(classes) / sizeof(classes[0]); index++)
        if (ExWmiSameGuid(classId, &classes[index].ClassId)) return FactoryQueryInterface(&classes[index].Factory, interfaceId, object);
    return CLASS_E_CLASSNOTAVAILABLE_;
}
