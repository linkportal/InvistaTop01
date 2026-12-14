@echo off
:: Script de Deploy - InvistaTop
:: Publica as alterações locais para o GitHub (linkportal/InvistaTop01)

echo ========================================
echo   INVISTATOP - DEPLOY PARA GITHUB
echo ========================================
echo.

cd /d "C:\Dados\OneDrive\Codigo\MeuCodigo\_InvistaTop\InvistaTop01"

echo [1/4] Verificando status do Git...
git status

echo.
echo [2/4] Adicionando todos os arquivos...
git add .

echo.
echo [3/4] Fazendo commit...
set /p commit_msg="Mensagem do commit (ou Enter para padrao): "
if "%commit_msg%"=="" (
    git commit -m "Deploy: %date% %time%"
) else (
    git commit -m "%commit_msg%"
)

echo.
echo [4/4] Enviando para o GitHub...
git push origin main

echo.
echo ========================================
echo   DEPLOY CONCLUIDO!
echo   Site: https://linkportal.github.io/InvistaTop01/
echo ========================================
pause
