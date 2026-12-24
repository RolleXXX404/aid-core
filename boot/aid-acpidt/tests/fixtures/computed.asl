// SPDX-License-Identifier: Apache-2.0
DefinitionBlock ("", "DSDT", 2, "AIDTST", "RESOURCE", 1)
{
    Scope (\_SB) {
        Device (VR00) {
            Name (_HID, "LNRO0005")
            Name (_CCA, One)
            Method (_STA, 0, NotSerialized) {
                Return (Or (0x03, 0x0C))
            }
            Method (_CRS, 0, Serialized) {
                Name (RBUF, ResourceTemplate () {
                    Memory32Fixed (ReadWrite, 0x00000000, 0x00000200, MEM0)
                    Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, , , INT0) {0}
                })
                CreateDWordField (RBUF, MEM0._BAS, BASE)
                CreateDWordField (RBUF, INT0._INT, INTR)
                Store (0xA000000, Local0)
                Add (Local0, 0x200, BASE)
                Store (0x20, Local1)
                Store (Add (Local1, 0x11), INTR)
                Return (RBUF)
            }
        }
    }
}
