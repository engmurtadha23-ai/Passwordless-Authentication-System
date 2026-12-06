Option Explicit
Dim sh, fso, folder, i

Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
folder = fso.GetParentFolderName(WScript.ScriptFullName)
sh.CurrentDirectory = folder

' Is the server answering? (short timeouts, no proxy, so the check is instant)
Function IsUp()
  Dim http
  IsUp = False
  On Error Resume Next
  Set http = CreateObject("MSXML2.ServerXMLHTTP.6.0")
  http.setProxy 1
  http.setTimeouts 300, 300, 300, 300
  http.open "GET", "http://127.0.0.1:5000/static/img/favicon.svg", False
  http.send
  If Err.Number = 0 Then
    If http.status = 200 Then IsUp = True
  End If
  Err.Clear
  On Error GoTo 0
End Function

' Already running? Just open the browser right away.
If Not IsUp() Then
  ' Install missing libraries (only when something is missing)
  If sh.Run("cmd /c python -c ""import flask, flask_sqlalchemy, bcrypt, cryptography, requests, webauthn, PIL, segno""", 0, True) <> 0 Then
    sh.Run "cmd /c python -m pip install -q -r requirements.txt", 0, True
  End If
  ' Start the server hidden (no black window)
  sh.Run "cmd /c python app.py", 0, False
  ' Poll every 0.2s (up to ~30s) and open the browser the moment the server is ready
  For i = 1 To 150
    WScript.Sleep 200
    If IsUp() Then Exit For
  Next
End If

If IsUp() Then
  Dim fso, paths, p, chrome
  Set fso = CreateObject("Scripting.FileSystemObject")
  chrome = ""
  paths = Array(sh.ExpandEnvironmentStrings("%ProgramFiles%") & "\Google\Chrome\Application\chrome.exe", _
                sh.ExpandEnvironmentStrings("%ProgramFiles(x86)%") & "\Google\Chrome\Application\chrome.exe", _
                sh.ExpandEnvironmentStrings("%LocalAppData%") & "\Google\Chrome\Application\chrome.exe")
  For Each p In paths
    If fso.FileExists(p) Then chrome = p
  Next
  If chrome <> "" Then
    sh.Run """" & chrome & """ --app=http://localhost:5000/splash --window-size=1200,800"
  Else
    sh.Run "http://localhost:5000/splash"
  End If
Else
  MsgBox "The server did not start. Make sure Python is installed (tick 'Add to PATH'), then run: python -m pip install -r requirements.txt", 48, "Passwordless Authentication System"
End If
