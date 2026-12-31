; Installs berid for the current user, without administrator rights.
; makensis -DVERSION=0.0.3 -DPROGRAM=path\berid.exe -DOUT=path\setup.exe windows.nsi
Unicode true
!include "MUI2.nsh"
Name "berid"
OutFile "${OUT}"
InstallDir "$LOCALAPPDATA\Programs\berid"
RequestExecutionLevel user
SetCompressor /SOLID lzma
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "berid"
VIAddVersionKey "FileDescription" "berid"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Apache-2.0"
!define MUI_ICON "..\icons\icon.ico"
!define MUI_UNICON "..\icons\icon.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\berid-desktop.exe"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Turkish"
!insertmacro MUI_LANGUAGE "Arabic"

!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\berid"

Section
  SetOutPath "$INSTDIR"
  File "/oname=berid-desktop.exe" "${PROGRAM}"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\berid.lnk" "$INSTDIR\berid-desktop.exe"
  WriteRegStr HKCU "${KEY}" "DisplayName" "berid"
  WriteRegStr HKCU "${KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${KEY}" "DisplayIcon" "$INSTDIR\berid-desktop.exe"
  WriteRegStr HKCU "${KEY}" "Publisher" "berid"
  WriteRegStr HKCU "${KEY}" "URLInfoAbout" "https://berid.link"
  WriteRegStr HKCU "${KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKCU "${KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${KEY}" "NoRepair" 1
SectionEnd

; The identity and the messages in %APPDATA%\berid stay.
Section "Uninstall"
  Delete "$INSTDIR\berid-desktop.exe"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\berid.lnk"
  DeleteRegKey HKCU "${KEY}"
SectionEnd
