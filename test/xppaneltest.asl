/*===========================================================================
  xppaneltest.asl -- a notebook's panel and power for a virtual machine: the
                     ACPI table (SSDT) that test/xppaneltest.c needs.

  A notebook's firmware describes its built-in panel as a child of the display
  adapter's ACPI device, with methods to list and set its brightness, and the
  machine's mains adapter and battery as devices of their own. QEMU has none
  of the three. This table gives them to its machine "pc":

    - the display adapter in PCI slot 5 (QEMU's bochs-display, whose driver is
      test/xpdualviewtest_driver.c) has a panel, ACPI's display 0110h, with the
      levels 10, 20 ... 100 percent; the maker recommends 80 on mains power and
      40 on battery power, and the firmware has set it to 55;
    - a mains adapter and a battery. Whether the machine runs on mains power is
      what the test says with the method XPWR.

  The methods whose names begin with X are the test's: they tell what has
  arrived at the panel.

    iasl -p xppaneltest xppaneltest.asl
    qemu-system-i386 ... -device bochs-display,addr=5 -acpitable file=xppaneltest.aml

  Windows 2000's ACPI driver knows ACPI 1.0; nothing newer is used here.
===========================================================================*/
DefinitionBlock ("xppaneltest.aml", "SSDT", 1, "EXWRAP", "XPPANEL", 0x00000001)
{
    External (\_SB.PCI0.S28, DeviceObj)             // PCI slot 5, function 0

    Scope (\_SB)
    {
        Name (MAIN, One)                            // the machine runs on mains power

        Device (XADP)                               // the mains adapter
        {
            Name (_HID, "ACPI0003")
            Name (_PCL, Package (1) { \_SB })
            Method (_STA, 0) { Return (0x0F) }
            Method (_PSR, 0) { Return (MAIN) }
        }

        Device (XBAT)                               // the battery, nearly full
        {
            Name (_HID, EisaId ("PNP0C0A"))
            Name (_UID, One)
            Name (_PCL, Package (1) { \_SB })
            Method (_STA, 0) { Return (0x1F) }
            // In mWh: as designed, when full, rechargeable, 14.4 V, warning and low marks, steps, then four names
            Name (_BIF, Package (13) { Zero, 60000, 58000, One, 14400, 3000, 1000, 100, 100, "ExWrapper", "1", "LION", "XPPANEL" })
            Name (STAT, Package (4) { Zero, Zero, 55000, 14400 })
            Method (_BST, 0)
            {
                If (MAIN)
                {
                    Store (Zero, Index (STAT, Zero))
                    Store (Zero, Index (STAT, One))
                }
                Else
                {
                    Store (One, Index (STAT, Zero)) // it is being discharged, at 20 W
                    Store (20000, Index (STAT, One))
                }
                Return (STAT)
            }
        }
    }

    Scope (\_SB.PCI0.S28)
    {
        Method (_DOS, 1) { Noop }                   // who switches between displays: nothing to do
        Method (_DOD, 0) { Return (Package (1) { 0x00010110 }) }

        Device (LCDP)                               // the panel
        {
            Name (_ADR, 0x0110)
            Name (LEVL, 55)                         // its level now
            Name (CNTR, Zero)                       // how often it was set
            Method (_DCS, 0) { Return (0x1F) }
            Method (_DGS, 0) { Return (One) }
            Method (_DSS, 1) { Noop }
            Method (_BCL, 0)
            {
                Return (Package (12) { 80, 40, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100 })
            }
            Method (_BCM, 1)
            {
                Store (Arg0, LEVL)
                Increment (CNTR)
            }
            Method (XLEV, 0) { Return (LEVL) }
            Method (XCNT, 0) { Return (CNTR) }
            Method (XPWR, 1)
            {
                Store (Arg0, \_SB.MAIN)
                Notify (\_SB.XADP, 0x80)
                Notify (\_SB.XBAT, 0x80)
                Return (Arg0)
            }
        }
    }
}
