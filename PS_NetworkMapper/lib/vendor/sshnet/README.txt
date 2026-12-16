SSH.NET for the in-browser terminal (lib\WebTerminal.ps1)
==========================================================

Unmodified DLLs from nuget.org. lib\WebTerminal.ps1 checks every file against the SHA-256 below
before loading it and refuses to load on any mismatch ($script:MapperTerminalVendorFiles).

net462\ (Windows PowerShell 5.1, .NET Framework 4.7.2+)
  Renci.SshNet.dll                           SSH.NET 2024.1.0, lib/net462
      aa45f9cc2574e62456fdde4e4c884167fe1dce07f2bd779d0beaa56e97fbc252
  Microsoft.Bcl.AsyncInterfaces.dll          Microsoft.Bcl.AsyncInterfaces 1.0.0, lib/net461
      d50d47b9c5de82d563aff208a600da56564d055cfed97421685e5475230d3e70
  System.Threading.Tasks.Extensions.dll      System.Threading.Tasks.Extensions 4.5.2, lib/netstandard2.0
      2c9cad6410e37e44fa73cccb576f418184f1ae5a0a257e165a136bdaa941a0c6
  System.Runtime.CompilerServices.Unsafe.dll System.Runtime.CompilerServices.Unsafe 4.5.2, lib/netstandard2.0
      1ad2dd7225d5162a0fd3a3b337a1949448520e3130a4bc8e010ec02f76097500

netstandard2.0\ (pwsh 7; its own runtime already carries the two Microsoft dependencies)
  Renci.SshNet.dll                           SSH.NET 2024.1.0, lib/netstandard2.0
      f45d005857f71120d7de5cacfb7155327f5bc294b5d7f4bcad69c78e5492827b

Licenses: SSH.NET is MIT (LICENSE-SSH.NET.txt, from github.com/sshnet/SSH.NET at tag 2024.1.0).
The three Microsoft packages are MIT (LICENSE-Microsoft.txt, THIRD-PARTY-NOTICES-Microsoft.txt, as
shipped in the packages).

To update: download the .nupkg files from api.nuget.org, copy the same lib/ folders, and update the
hashes and $script:MapperTerminalSshNetVersion in lib\WebTerminal.ps1 and this file.
