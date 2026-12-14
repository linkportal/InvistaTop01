@echo off
pm2 start ecosystem.config.js
pm2 save
start http://189.26.55.28:3000
echo Servidor iniciado em http://189.26.55.28:3000
