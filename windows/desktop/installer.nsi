Unicode True
RequestExecutionLevel admin
Name "Navid VPN"
Icon "resources\icon.ico"
UninstallIcon "resources\icon.ico"
OutFile "release/Navid-VPN-Setup-v4.exe"
InstallDir "$PROGRAMFILES64\Navid VPN"
SetCompressor /SOLID lzma

Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Section "Install"
  SetOutPath "$INSTDIR"
  File /r "release\win-unpacked\*"
  CreateShortcut "$DESKTOP\Navid VPN.lnk" "$INSTDIR\Navid VPN.exe"
  CreateDirectory "$SMPROGRAMS\Navid VPN"
  CreateShortcut "$SMPROGRAMS\Navid VPN\Navid VPN.lnk" "$INSTDIR\Navid VPN.exe"
  ; Clean up shortcuts/registration from the pre-rename build, if present.
  Delete "$DESKTOP\IP Hider Tunnel.lnk"
  RMDir /r "$SMPROGRAMS\IP Hider Tunnel"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\IPHiderTunnel"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NavidVPN" "DisplayName" "Navid VPN"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NavidVPN" "UninstallString" "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NavidVPN" "DisplayVersion" "4.0.0"
SectionEnd

Section "Uninstall"
  RMDir /r "$INSTDIR"
  Delete "$DESKTOP\Navid VPN.lnk"
  RMDir /r "$SMPROGRAMS\Navid VPN"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NavidVPN"
SectionEnd
