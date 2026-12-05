@echo off
rem Gera dist\chat.exe, dist\atacante.exe e dist\ChaCha20-Poly1305.zip
rem Rodar no cmd, na pasta do projeto, depois de:
rem     python -m venv .venv
rem     .venv\Scripts\activate
rem     pip install -r requirements.txt

cd /d "%~dp0"
if not exist .venv\Scripts\activate.bat (
    echo Crie o .venv e instale o requirements.txt antes. Veja como_testar.txt, parte 0.
    exit /b 1
)
call .venv\Scripts\activate.bat

rem --onefile: um .exe so, que roda sem Python instalado
rem --specpath build: guarda o arquivo .spec dentro de build\ (fora do git)
pyinstaller --onefile --noconfirm --specpath build chat.py || exit /b 1
pyinstaller --onefile --noconfirm --specpath build atacante.py || exit /b 1

rem Monta a pasta que vai dentro do zip
set PASTA=dist\ChaCha20-Poly1305
if exist "%PASTA%" rmdir /s /q "%PASTA%"
mkdir "%PASTA%\codigo-fonte"
copy /y dist\chat.exe "%PASTA%" >nul
copy /y dist\atacante.exe "%PASTA%" >nul
copy /y LEIA-ME.txt "%PASTA%" >nul
for %%f in (cripto.py protocolo.py chat.py atacante.py chacha_manual.py teste_entrega5.py teste_forja.py requirements.txt) do copy /y %%f "%PASTA%\codigo-fonte" >nul

powershell -NoProfile -Command "Compress-Archive -Path 'dist\ChaCha20-Poly1305' -DestinationPath 'dist\ChaCha20-Poly1305.zip' -Force" || exit /b 1
rmdir /s /q "%PASTA%"

echo.
echo Pronto: dist\chat.exe, dist\atacante.exe e dist\ChaCha20-Poly1305.zip
