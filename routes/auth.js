const express = require('express')
const bcrypt = require('bcrypt')
const db = require('../db')
const isAuthenticated = require('../middlewares/authCheck')
const {
  createAccessToken,
  createRefreshToken,
  getRefreshTokenExpiry,
  setAccessTokenCookie,
  setAuthCookies,
  clearAuthCookies
} = require('../utils/authTokens')

const router = express.Router()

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

const findValidRefreshToken = refreshToken => {
  return db
    .prepare(
      `
      SELECT refresh_tokens.token, refresh_tokens.user_id, users.username
      FROM refresh_tokens
      JOIN users ON users.id = refresh_tokens.user_id
      WHERE refresh_tokens.token = ?
      AND refresh_tokens.expires_at > ?
    `
    )
    .get(refreshToken, new Date().toISOString())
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
          <form method="POST" action="/auth/login" class="mt-3">
            <label class="form-label" for="username">Nom d'utilisateur</label>
            <input class="form-control" type="text" id="username" name="username" required />
            <label class="form-label mt-3" for="password">Mot de passe</label>
            <input class="form-control" type="password" id="password" name="password" required />
            <button class="btn btn-primary mt-3" type="submit">Se connecter</button>
          </form>
          <p class="mt-3"><a href="/register.html">Créer un compte</a></p>
        </main>
        <script
          src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/js/bootstrap.bundle.min.js"
          integrity="sha384-FKyoEForCGlyvwx9Hj09JcYn3nv7wiPVlz7YYwJrWVcXK/BmnVDxM+D2scQbITxI"
          crossorigin="anonymous"
        ></script>
      </body>
    </html>
  `)
})

router.post('/login', async (req, res) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : ''
  const password = typeof req.body.password === 'string' ? req.body.password : ''
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username)
  const validPassword = user && (await bcrypt.compare(password, user.password_hash))

  if (!validPassword) {
    return res.status(401).send('Identifiants invalides.')
  }

  deleteExpiredRefreshTokens()

  const accessToken = createAccessToken(user)
  const refreshToken = createRefreshToken()

  storeRefreshToken(user.id, refreshToken)
  setAuthCookies(res, accessToken, refreshToken)
  res.redirect('/bat-computer')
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

  const storedToken = findValidRefreshToken(refreshToken)

  if (!storedToken) {
    clearAuthCookies(res)
    return res.status(401).json({ error: 'Refresh token invalide ou expiré.' })
  }

  const accessToken = createAccessToken({
    id: storedToken.user_id,
    username: storedToken.username
  })

  setAccessTokenCookie(res, accessToken)
  res.json({ message: 'Access token renouvelé.' })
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
