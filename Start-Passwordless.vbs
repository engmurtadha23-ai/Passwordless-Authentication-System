Option Explicit
Dim sh, fso, folder, rc
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
folder = fso.GetParentFolderName(WScript.ScriptFullName)
sh.CurrentDirectory = folder

' Check that Python is installed
rc = sh.Run("cmd /c python --version >nul 2>&1", 0, True)
If rc <> 0 Then
  MsgBox "Python was not found. Install Python and tick 'Add to PATH', then try again.", 48, "Passwordless Authentication System"
  WScript.Quit 1
End If

' Start the server hidden (no black window). If it is already running, this does nothing harmful.
sh.Run "cmd /c python app.py", 0, False

' Wait for the server to start, then open the browser
WScript.Sleep 3500
sh.Run "http://localhost:5000"
