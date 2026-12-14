const express = require('express');
const { exec } = require('child_process');
const { auth, adminAuth } = require('./middleware/auth');

const router = express.Router();

// Endpoint de deploy - executa git push para o GitHub
// Apenas administradores podem acionar
router.post('/', auth, adminAuth, (req, res) => {
  const repoDir = 'C:\\Dados\\OneDrive\\Codigo\\MeuCodigo\\_InvistaTop\\InvistaTop01';

  // Executa git add, commit e push
  const commands = `cd /d "${repoDir}" && git add . && git commit -m "Deploy: $(date)" && git push origin main`;

  exec(commands, { shell: true, maxBuffer: 10 * 1024 * 1024 }, (error, stdout, stderr) => {
    if (error) {
      console.error('Deploy error:', error);
      return res.status(500).json({
        error: 'Falha no deploy',
        details: error.message,
        stderr: stderr
      });
    }

    res.json({
      success: true,
      message: 'Deploy enviado para o GitHub com sucesso!',
      output: stdout.trim(),
      site: 'https://linkportal.github.io/InvistaTop01/'
    });
  });
});

module.exports = router;
