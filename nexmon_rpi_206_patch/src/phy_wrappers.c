#include <firmware_version.h>
#include <wrapper.h>


#define VOID_DUMMY { }
#define RETURN_DUMMY { return 0; }

#define BCM43455c0_7_45_206_BIND(ADDR) \
    __attribute__((at(ADDR, "dummy", \
                      CHIP_VER_BCM43455c0, FW_VER_7_45_206)))


BCM43455c0_7_45_206_BIND(0x1E0864)
void
phy_reg_mod(void *pi, unsigned short addr, unsigned short mask, unsigned short val)
VOID_DUMMY


BCM43455c0_7_45_206_BIND(0x1DD034)
int
phy_reg_read(void *pi, int add)
RETURN_DUMMY


BCM43455c0_7_45_206_BIND(0x1DF552)
void
wlc_phyreg_enter(void *pi)
VOID_DUMMY


BCM43455c0_7_45_206_BIND(0x1DF582)
void
wlc_phyreg_exit(void *pi)
VOID_DUMMY


#undef VOID_DUMMY
#undef RETURN_DUMMY
#undef BCM43455c0_7_45_206_BIND