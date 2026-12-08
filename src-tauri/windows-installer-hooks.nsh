; SPDX-License-Identifier: Apache-2.0

!macro NSIS_HOOK_POSTINSTALL
  ; Tauri quotes the selected file. The executable also needs quotes when the install path has spaces.
  WriteRegStr SHCTX "Software\Classes\Scoplen setup\shell\open\command" "" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" $\"%1$\""
!macroend
