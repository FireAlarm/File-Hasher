@echo off
rem Rebuilds FileHasher.exe with the C# compiler included in Windows.
rem Close the app first, or give another file name: build.bat Test.exe
setlocal
cd /d "%~dp0"
set "NET=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319"
set "OUT=%~1"
if not defined OUT set "OUT=FileHasher.exe"
"%NET%\csc.exe" /nologo /target:winexe /platform:x64 /unsafe /optimize+ "/out:%OUT%" ^
  /win32icon:src\app.ico /win32manifest:src\app.manifest ^
  /lib:"%NET%\WPF" /r:PresentationFramework.dll /r:PresentationCore.dll /r:WindowsBase.dll ^
  /r:System.Xaml.dll /r:System.Core.dll /r:System.Windows.Forms.dll ^
  /resource:src\MainWindow.xaml,MainWindow.xaml /resource:src\Theme.xaml,Theme.xaml /resource:src\app.ico,app.ico ^
  src\*.cs
exit /b %errorlevel%
