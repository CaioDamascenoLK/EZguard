; Ganchos do instalador do EZguard.

!macro NSIS_HOOK_PREINSTALL
  ; atualização: para o serviço antigo pra liberar o arquivo
  IfFileExists "$INSTDIR\ezguard-service.exe" 0 +2
    nsExec::ExecToLog '"$INSTDIR\ezguard-service.exe" stop'
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; instala/atualiza e inicia o serviço de proteção
  nsExec::ExecToLog '"$INSTDIR\ezguard-service.exe" install'
  ; o app abre minimizado na bandeja quando o Windows liga
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "EZguard" '"$INSTDIR\EZguard.exe" --tray'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; para o serviço, devolve o DNS original e remove o serviço
  nsExec::ExecToLog '"$INSTDIR\ezguard-service.exe" uninstall'
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "EZguard"
!macroend
