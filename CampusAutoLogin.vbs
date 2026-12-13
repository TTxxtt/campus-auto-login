Option Explicit
Dim shell, fso, folder, command
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
folder = fso.GetParentFolderName(WScript.ScriptFullName)
command = """%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"" -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & fso.BuildPath(folder, "CampusAutoLogin.ps1") & """"
If WScript.Arguments.Count = 1 Then
    If WScript.Arguments(0) = "-AutoStart" Then command = command & " -AutoStart"
End If
shell.Run command, 0, False
