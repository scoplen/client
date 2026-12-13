; SPDX-License-Identifier: Apache-2.0

Var PreviousScoplenHelper
Var PreviousSetupHandler

; Broadcast timeout applies to each top-level window individually.
!macro ScoplenRefreshPath
  SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=150
!macroend

!macro NSIS_HOOK_PREINSTALL
  ; Tauri backs up the current handler on every install, even on repair.
  ReadRegStr $PreviousSetupHandler SHCTX "Software\Classes\.scoplen-setup" "Scoplen setup_backup"
  ${If} $PreviousSetupHandler == "Scoplen setup"
    StrCpy $PreviousSetupHandler ""
  ${EndIf}
  ClearErrors

  ; A same-version reinstall can skip the old uninstaller. Only retire the
  ; former helper in a registered installation with matching file versions.
  ReadRegStr $0 SHCTX "${UNINSTKEY}" "InstallLocation"
  ReadRegStr $1 SHCTX "${UNINSTKEY}" "MainBinaryName"
  ${If} $0 == '$\"$INSTDIR$\"'
  ${AndIf} $1 == "${MAINBINARYNAME}.exe"
  ${AndIf} ${FileExists} "$INSTDIR\spl.exe"
  ${AndIfNot} ${FileExists} "$INSTDIR\sssh.exe"
    ClearErrors
    GetDLLVersion "$INSTDIR\$1" $2 $3
    GetDLLVersion "$INSTDIR\spl.exe" $4 $5
    ${IfNot} ${Errors}
    ${AndIf} $2 == $4
    ${AndIf} $3 == $5
      StrCpy $PreviousScoplenHelper "$INSTDIR\spl.exe"
    ${EndIf}
    ClearErrors
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ReadRegStr $0 SHCTX "Software\Classes\.scoplen-setup" "Scoplen setup_backup"
  ${If} $0 == "Scoplen setup"
    WriteRegStr SHCTX "Software\Classes\.scoplen-setup" "Scoplen setup_backup" "$PreviousSetupHandler"
  ${EndIf}
  ; Tauri quotes the selected file. The executable also needs quotes when the install path has spaces.
  WriteRegStr SHCTX "Software\Classes\Scoplen setup\shell\open\command" "" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" $\"%1$\""
  nsExec::Exec '"$INSTDIR\sssh.exe" --install-user-path'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONEXCLAMATION "Could not add Scoplen to your user PATH. Run $INSTDIR\sssh.exe directly." /SD IDOK
    SetErrorLevel 1
  ${Else}
    ${If} $PreviousScoplenHelper != ""
      Delete "$PreviousScoplenHelper"
    ${EndIf}
    !insertmacro ScoplenRefreshPath
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ${If} ${FileExists} "$INSTDIR\sssh.exe"
    nsExec::Exec '"$INSTDIR\sssh.exe" --remove-user-path'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONEXCLAMATION "Check your user PATH for a remaining Scoplen entry." /SD IDOK
    ${Else}
      !insertmacro ScoplenRefreshPath
    ${EndIf}
  ${EndIf}
!macroend
