/*===========================================================================
  xpwirelesstest.h -- what the wireless network adapter of the test
                      (xpwirelesstest_driver.c, XPWLANT.SYS) says, for the test
                      that asks WMI for it (xpwmiclassestest_network.c).
===========================================================================*/
#ifndef XPWIRELESSTEST_H
#define XPWIRELESSTEST_H

#define WLAN_SERVICE_NAME       L"XpWirelessTest"
#define WLAN_DRIVER_FILE        L"XPWLANT.SYS"
#define WLAN_DEVICE_NAME        L"XPWLANT"
#define WLAN_HARDWARE_ID        L"EXWRAPPER_TEST_WLAN"
#define WLAN_ADAPTER_NAME       L"ExWrapper Test Wireless Adapter"      /* also the name of its instances in WMI */

/* The adapter's network. */
#define WLAN_NETWORK_NAME       "ExWrapper test network"
#define WLAN_NETWORK_NAME_BYTES 22
#define WLAN_ACCESS_POINT       { 0x02, 0x45, 0x58, 0x57, 0x41, 0x50 }
#define WLAN_SIGNAL             (-57)           /* dBm */
#define WLAN_TRIGGER            (-80)
#define WLAN_POWER              100             /* mW  */
#define WLAN_FRAGMENTATION      2346
#define WLAN_RTS                2347
#define WLAN_ANTENNAS           2
#define WLAN_RECEIVE_ANTENNA    1
#define WLAN_TRANSMIT_ANTENNA   0
#define WLAN_NETWORK_TYPE       1               /* direct sequence     */
#define WLAN_INFRASTRUCTURE     1               /* by an access point  */
#define WLAN_POWER_MODE         2               /* fast saving         */
#define WLAN_AUTHENTICATION     0               /* open                */
#define WLAN_PRIVACY_FILTER     1
#define WLAN_WEP_STATUS         0               /* enabled             */
#define WLAN_RATES              { 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x18, 0x30, 0x6C }
#define WLAN_BEACON_PERIOD      100
#define WLAN_ATIM_WINDOW        10
#define WLAN_CHANNEL_KHZ        2437000
#define WLAN_PHYSICAL_MEDIUM    1               /* NdisPhysicalMediumWirelessLan */
#define WLAN_VLAN               7
/* The networks in reach: this many, the signal of each three weaker. */
#define WLAN_NETWORKS           3
/* The counters: 1000, 1001, ... in the order of NDIS_802_11_STATISTICS. */
#define WLAN_FIRST_COUNTER      1000
#define WLAN_COUNTERS           12

#endif /* XPWIRELESSTEST_H */
