@echo off
echo ========================================
echo   InvistaTop - PM2 Manager
echo ========================================
echo.
echo   Comandos disponiveis:
echo   1. Iniciar servidor
echo   2. Parar servidor
echo   3. Status
echo   4. Logs
echo   5. Reiniciar
echo   6. Abrir no navegador
echo.
set /p choice="Escolha (1-6): "

if "%choice%"=="1" goto start
if "%choice%"=="2" goto stop
if "%choice%"=="3" goto status
if "%choice%"=="4" goto logs
if "%choice%"=="5" goto restart
if "%choice%"=="6" goto open
goto end

:start
echo.
echo Iniciando servidor com PM2...
pm2 start ecosystem.config.js
pm2 save
echo.
echo Servidor iniciado em http://localhost:3000
goto end

:stop
echo.
echo Parando servidor...
pm2 stop invistatop
echo Servidor parado.
goto end

:status
echo.
pm2 status
goto end

:logs
echo.
pm2 logs invistatop --lines 50
goto end

:restart
echo.
echo Reiniciando servidor...
pm2 restart invistatop
echo Servidor reiniciado.
goto end

:open
start http://189.26.55.28:3000
goto end

:end
echo.
pause
