# PersonGuard

A local password manager for Windows 11 x64. A native WPF app with no account, server, telemetry or sync. The vault is a single encrypted `.pgd` file unlocked with a master password or a passkey (Windows WebAuthn PRF). Inside: entries with a website, login, phone number and password, detection of reused passwords, grouping by email, and a relationship graph.

![PersonGuard](docs/screenshot.png)

> [!IMPORTANT]
> There is no cloud and no account recovery. Keep a backup of your `.pgd` file and your master password in separate places.

## Security

- Argon2id (128 MiB, 4 passes) and AES-256-GCM; the file header is authenticated.
- Changing the master password or disabling the passkey replaces the vault's encryption key.
- Secrets in memory are encrypted with a process-bound key; other programs running as the same user cannot read PersonGuard's memory.
- Re-confirmation before revealing or copying, auto-lock, protection of the window from screen capture; the clipboard is disabled by default.

The threat model and limitations are described in [SECURITY.md](SECURITY.md). There has been no independent audit. Malware running with administrator rights can bypass these protections, so use a standard user account.

## Installation

Download `PersonGuard.exe` and `PersonGuard.exe.sha256` from [Releases](../../releases/latest) and verify the hash (it should print `True`):

```powershell
(Get-FileHash .\PersonGuard.exe -Algorithm SHA256).Hash -eq (Get-Content .\PersonGuard.exe.sha256).Split()[0]
```

Put the exe in `C:\Program Files\PersonGuard`: in a folder that is writable without administrator rights, malware could replace it.

## Building

Requires the .NET 10 SDK, either locally in `.dotnet` or on `PATH`.

```powershell
.\build-desktop.ps1                                                           # build\PersonGuard.exe and .sha256
.\.dotnet\dotnet.exe run --project .\desktop\PersonGuard.SecurityTests -c Release   # tests
```

To sign the build, set the certificate thumbprint in `PERSONGUARD_SIGNING_THUMBPRINT`.

## License

© 2026 Clarence Everhart (qlarens), [CC BY-NC-ND 4.0](LICENSE). The Manrope font is licensed under the [SIL OFL 1.1](desktop/PersonGuard.Desktop/Assets/Fonts/Manrope/OFL.txt).
