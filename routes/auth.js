const express = require('express')
const bcrypt = require('bcrypt')
const path = require('path')
const QRCode = require('qrcode')
const { authenticator } = require('@otplib/preset-v11')
const db = require('../db')
const isAuthenticated = require('../middlewares/authCheck')
const {
  createAccessToken,
  createRefreshToken,
  getRefreshTokenExpiry,
  setAuthCookies,
  clearAuthCookies
} = require('../utils/authTokens')

const router = express.Router()
const appName = 'Batcave'

const passwordStrengthRegex =
  /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,}$/

const deleteExpiredRefreshTokens = () => {
  db.prepare('DELETE FROM refresh_tokens WHERE expires_at <= ?').run(
    new Date().toISOString()
  )
}

const storeRefreshToken = (userId, refreshToken) => {
  db.prepare(
    'INSERT INTO refresh_tokens (user_id, token, expires_at) VALUES (?, ?, ?)'
  ).run(userId, refreshToken, getRefreshTokenExpiry())
}

const findRefreshToken = refreshToken => {
  return db
    .prepare(
      `
      SELECT refresh_tokens.token, refresh_tokens.user_id, refresh_tokens.expires_at, refresh_tokens.is_used, users.username, users.two_factor_enabled
      FROM refresh_tokens
      JOIN users ON users.id = refresh_tokens.user_id
      WHERE refresh_tokens.token = ?
    `
    )
    .get(refreshToken)
}

const issueAuthCookies = (res, user) => {
  deleteExpiredRefreshTokens()

  const accessToken = createAccessToken(user)
  const refreshToken = createRefreshToken()

  storeRefreshToken(user.id, refreshToken)
  setAuthCookies(res, accessToken, refreshToken)
}

const getUserFromCredentials = async (username, password) => {
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username)
  const validPassword = user && (await bcrypt.compare(password, user.password_hash))

  return validPassword ? user : null
}

const isTotpValid = (code, secret) => {
  return /^\d{6}$/.test(code) && authenticator.check(code, secret)
}

router.post('/register', async (req, res) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : ''
  const password = typeof req.body.password === 'string' ? req.body.password : ''

  if (!username || /\s/.test(username)) {
    return res.status(400).send("Nom d'utilisateur invalide.")
  }

  if (password.length < 8) {
    return res.status(400).send('Le mot de passe doit contenir au moins 8 caractères.')
  }

  const hash = await bcrypt.hash(password, 10)

  try {
    const insert = db.prepare(
      'INSERT INTO users (username, password_hash) VALUES (?, ?)'
    )
    insert.run(username, hash)
    res.status(201).send('Utilisateur créé avec succès !')
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).send("Erreur : l'utilisateur existe déjà.")
    }

    res.status(500).send('Erreur serveur.')
  }
})

router.get('/login', (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html lang="fr-FR">
      <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <title>Connexion</title>
        <link
          href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/css/bootstrap.min.css"
          rel="stylesheet"
          integrity="sha384-sRIl4kxILFvY47J16cr9ZwB07vP4J8+LH7qKQnuqkuIAvNWLzeN8tE5YBujZqJLB"
          crossorigin="anonymous"
        />
      </head>
      <body>
        <nav class="navbar navbar-expand-lg bg-body-tertiary">
          <div class="container-fluid">
            <a class="navbar-brand" href="/auth/login">Batcave</a>
            <div class="navbar-nav">
              <a class="nav-link active" href="/auth/login">Connexion</a>
              <a class="nav-link" href="/register.html">Inscription</a>
            </div>
          </div>
        </nav>
        <main class="container py-4">
          <h1>Connexion</h1>
          <div id="message" class="alert d-none" role="alert"></div>
          <form id="login-form" class="mt-3">
            <label class="form-label" for="username">Nom d'utilisateur</label>
            <input class="form-control" type="text" id="username" name="username" required />
            <label class="form-label mt-3" for="password">Mot de passe</label>
            <input class="form-control" type="password" id="password" name="password" required />
            <button class="btn btn-primary mt-3" type="submit">Se connecter</button>
          </form>
          <form id="totp-form" class="mt-3 d-none">
            <label class="form-label" for="totp-code">Code 2FA</label>
            <input class="form-control" type="text" id="totp-code" name="code" inputmode="numeric" minlength="6" maxlength="6" required />
            <button class="btn btn-primary mt-3" type="submit">Valider la 2FA</button>
          </form>
          <p class="mt-3"><a href="/register.html">Créer un compte</a></p>
          <p><a href="/setup-2fa.html">Activer la double authentification</a></p>
          <hr />
          <p><a class="btn btn-outline-dark" href="/oauth/batauth/login">Connexion via Bat-Auth</a></p>
        </main>
        <script src="/login.js"></script>
        <script
          src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/js/bootstrap.bundle.min.js"
          integrity="sha384-FKyoEForCGlyvwx9Hj09JcYn3nv7wiPVlz7YYwJrWVcXK/BmnVDxM+D2scQbITxI"
          crossorigin="anonymous"
        ></script>
      </body>
    </html>
  `)
})

router.get('/setup-2fa', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'setup-2fa.html'))
})

router.post('/login', async (req, res) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : ''
  const password = typeof req.body.password === 'string' ? req.body.password : ''
  const user = await getUserFromCredentials(username, password)

  if (!user) {
    return res.status(401).json({ error: 'Identifiants invalides.' })
  }

  if (Number(user.two_factor_enabled) !== 1) {
    return res.status(403).json({
      requires2FASetup: true,
      message: 'Activez la double authentification avant de vous connecter.',
      username: user.username
    })
  }

  res.json({
    requires2FA: true,
    message: 'Étape 1 validée. Veuillez fournir votre code TOTP.',
    username: user.username
  })
})

router.get('/logout', (req, res) => {
  const refreshToken = req.cookies && req.cookies.refreshToken

  if (refreshToken) {
    db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshToken)
  }

  clearAuthCookies(res)
  res.redirect('/auth/login')
})

router.post('/refresh', (req, res) => {
  const refreshToken = req.cookies && req.cookies.refreshToken

  if (!refreshToken) {
    clearAuthCookies(res)
    return res.status(401).json({ error: 'Refresh token absent.' })
  }

  deleteExpiredRefreshTokens()

  const storedToken = findRefreshToken(refreshToken)

  if (!storedToken) {
    clearAuthCookies(res)
    return res.status(401).json({ error: 'Refresh token invalide ou expiré.' })
  }

  if (Number(storedToken.is_used) === 1) {
    db.prepare('UPDATE users SET tokens_revoked_at = ? WHERE id = ?').run(
      new Date().toISOString(),
      storedToken.user_id
    )
    db.prepare('DELETE FROM refresh_tokens WHERE user_id = ? AND is_used = 0').run(
      storedToken.user_id
    )
    clearAuthCookies(res)
    return res.status(401).json({
      error: 'Réutilisation de refresh token détectée. Toutes les sessions actives ont été révoquées.'
    })
  }

  if (new Date(storedToken.expires_at).getTime() <= Date.now()) {
    clearAuthCookies(res)
    return res.status(401).json({ error: 'Refresh token expiré.' })
  }

  if (Number(storedToken.two_factor_enabled) !== 1) {
    db.prepare('DELETE FROM refresh_tokens WHERE user_id = ?').run(storedToken.user_id)
    clearAuthCookies(res)
    return res.status(403).json({ error: 'Double authentification requise.' })
  }

  const newRefreshToken = createRefreshToken()

  db.transaction(() => {
    db.prepare('UPDATE refresh_tokens SET is_used = 1, used_at = ? WHERE token = ?').run(
      new Date().toISOString(),
      refreshToken
    )
    storeRefreshToken(storedToken.user_id, newRefreshToken)
  })()

  const accessToken = createAccessToken({
    id: storedToken.user_id,
    username: storedToken.username
  })

  setAuthCookies(res, accessToken, newRefreshToken)
  res.json({ message: 'Access token renouvelé.' })
})

router.post('/setup-2fa', async (req, res) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : ''
  const password = typeof req.body.password === 'string' ? req.body.password : ''
  const user = await getUserFromCredentials(username, password)

  if (!user) {
    return res.status(401).json({ error: 'Identifiants invalides.' })
  }

  const secret = authenticator.generateSecret()
  const otpauth = authenticator.keyuri(user.username, appName, secret)
  const qrCode = await QRCode.toDataURL(otpauth)

  db.prepare(
    'UPDATE users SET two_factor_secret = ?, two_factor_enabled = 0 WHERE id = ?'
  ).run(secret, user.id)

  res.json({
    qrCode,
    secret,
    username: user.username
  })
})

router.post('/confirm-2fa', (req, res) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : ''
  const code = typeof req.body.code === 'string' ? req.body.code.trim() : ''
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username)

  if (!user || !user.two_factor_secret) {
    return res.status(401).json({ error: 'Initialisation 2FA introuvable.' })
  }

  if (!isTotpValid(code, user.two_factor_secret)) {
    return res.status(401).json({ error: 'Code 2FA invalide ou expiré.' })
  }

  db.prepare('UPDATE users SET two_factor_enabled = 1 WHERE id = ?').run(user.id)

  res.json({ message: 'Double authentification activée.' })
})

router.post('/verify-2fa', (req, res) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : ''
  const code = typeof req.body.code === 'string' ? req.body.code.trim() : ''
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username)

  if (!user || Number(user.two_factor_enabled) !== 1 || !user.two_factor_secret) {
    return res.status(401).json({ error: 'Compte 2FA invalide.' })
  }

  if (!isTotpValid(code, user.two_factor_secret)) {
    return res.status(401).json({ error: 'Code 2FA invalide ou expiré.' })
  }

  issueAuthCookies(res, user)
  res.json({ message: 'Connexion validée.', redirect: '/bat-computer' })
})

router.post('/change-password', isAuthenticated, async (req, res) => {
  const oldPassword = typeof req.body.oldPassword === 'string' ? req.body.oldPassword : ''
  const newPassword = typeof req.body.newPassword === 'string' ? req.body.newPassword : ''

  if (!passwordStrengthRegex.test(newPassword)) {
    return res.status(400).json({
      error:
        'Le nouveau mot de passe doit contenir au moins 12 caractères, une majuscule, une minuscule, un chiffre et un caractère spécial.'
    })
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id)
  const validPassword = user && (await bcrypt.compare(oldPassword, user.password_hash))

  if (!validPassword) {
    return res.status(401).json({ error: 'Ancien mot de passe incorrect.' })
  }

  const hash = await bcrypt.hash(newPassword, 10)

  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hash, req.user.id)

  res.json({ message: 'Mot de passe modifié.' })
})

module.exports = router
