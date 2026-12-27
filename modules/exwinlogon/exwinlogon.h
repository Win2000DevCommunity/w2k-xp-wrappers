/*===========================================================================
  exwinlogon.h -- what the parts of ExWinlogon.dll (ExWrapper's winlogon
                  notification package) tell each other.
===========================================================================*/
#ifndef EXWINLOGON_H
#define EXWINLOGON_H

/* exwinlogon_power.c: the power button's orderly shutdown (Windows XP's)
   applies while a user is logged on; the first logon also puts ExWinlogon's
   window procedure in front of winlogon's SAS window. */
void ExWinlogonPowerUserLoggedOn(void);
void ExWinlogonPowerUserLoggedOff(void);

/* exwinlogon_startup.c: exported, called by ExCompat in winlogon.exe before
   winlogon's own code runs: Windows XP's rule for the wait for the network
   before the first logon. */
void WINAPI ExWinlogonStartup(void);

#endif /* EXWINLOGON_H */
