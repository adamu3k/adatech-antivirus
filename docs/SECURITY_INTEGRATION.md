# Registering with Windows Security (and why Adatech won't just disable Defender)

You asked for Adatech to "turn off the Windows antivirus and take over." This
document explains why that exact behaviour is off the table, and the **legitimate,
supported** way to achieve the real goal — Adatech being recognised as *the*
antivirus so Windows steps Defender down on its own.

## Why "silently disable Defender" is not implemented

A program that quietly switches off Windows Security so it can take over is the
textbook definition of a trojan. If Adatech did this:

- **Microsoft Defender, SmartScreen and Chrome** would flag `adatech-gui.exe`
  itself as malware and quarantine it — your product would be undeliverable.
- Tamper Protection (on by default in Windows 10/11) **blocks** programmatic
  disabling of Defender anyway; the only "workarounds" are the same exploits
  real malware uses, which get the binary blacklisted fast.
- It would put your customers at risk during the window where neither engine is
  fully active.

So Adatech never touches Defender's state. Instead, it coexists: Windows is happy
running Defender alongside a third-party scanner, and users get both.

## The supported path: become a registered AV (WSC) via the MVI program

When a **properly registered** antivirus is installed, Windows *automatically*
puts Defender into passive mode — no forced shutdown, no tampering. Getting there
is a real process, not something code alone can do:

1. **Build an anti-malware driver.** Registration with the Windows Security
   Center (WSC) requires an **Early-Launch Anti-Malware (ELAM)** driver plus a
   minifilter driver. These are kernel components written against the WDK.
   Adatech today is user-mode; this is the big engineering step.

2. **Join the Microsoft Virus Initiative (MVI).** Requirements include:
   - Membership in a recognised **third-party testing** organisation (e.g.
     AV-TEST, AV-Comparatives, SKD Labs) with recent certified results.
   - An **Extended Validation (EV) code-signing certificate** for your company.
   - Passing Microsoft's onboarding and the Windows app certification tests.
   See: <https://learn.microsoft.com/en-us/microsoft-365/security/intelligence/virus-initiative-criteria>

3. **Get the ELAM driver signed by Microsoft.** ELAM drivers carry a special
   Microsoft signature; you submit through the Hardware Dev Center.

4. **Register with WSC** using the `Wsc*` APIs (`WscRegisterForUserNotifications`,
   `WscRegister…`) from your signed service. Once registered and reporting
   "healthy", Windows shows Adatech in **Windows Security → Virus & threat
   protection** and flips Defender to passive automatically.

### Realistic near-term alternative
Full MVI/ELAM membership suits an established company with testing-lab results.
Until then, the honest and effective setup is what Adatech already does:

- Run as a user-mode real-time scanner + ransomware shield that **coexists** with
  Defender (two layers is genuinely safer than one).
- **Code-sign** both exes (OV or EV certificate) so there are no SmartScreen
  warnings and users trust the installer. This is also prerequisite step toward
  MVI, so it's not wasted effort.

## Running as a background service (no admin prompts at logon)

Separately from WSC: today Adatech's real-time protection runs in the tray app,
started at logon via the `Run` key, so it needs no admin rights but also can't
show on the lock screen. To run as a true **Windows Service**:

1. Add a service binary (e.g. using the `windows-service` crate) that hosts the
   `realtime::run` loop.
2. Install it with `sc create AdatechProtect start= auto binPath= "…"` (requires
   admin once, during install).
3. Keep the tray app for the UI and desktop notifications; have it talk to the
   service over a local socket (the app already uses `127.0.0.1` for its
   single-instance channel, so the pattern is in place).

A service survives logoff and starts before login, but **cannot show desktop
toasts** itself — which is why the current design keeps the user-facing parts in
the tray app. The split above gives you both.
