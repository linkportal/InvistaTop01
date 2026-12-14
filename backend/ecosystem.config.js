module.exports = {
  apps: [{
    name: 'invistatop',
    script: 'server.js',
    cwd: 'C:\\Dados\\OneDrive\\Codigo\\MeuCodigo\\_InvistaTop\\InvistaTop01\\backend',
    instances: 1,
    exec_mode: 'fork',
    autorestart: true,
    watch: false,
    max_memory_restart: '256M',
    env: {
      NODE_ENV: 'production',
      PORT: 3000
    },
    error_file: 'logs/error.log',
    out_file: 'logs/out.log',
    log_date_format: 'YYYY-MM-DD HH:mm:ss',
    merge_logs: true
  }]
};
