const express = require('express')
const crypto = require('crypto')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')
const { verifyChallenge } = require('../lib/pkce')

const escapeHtml = s =>
  String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;')

const errorPage = (res, status, message) =>
  res.status(status).send(`<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Erreur</title></head><body><h1>Requête invalide</h1><p>${escapeHtml(message)}</p></body></html>`)

const loginForm = (params, errorMessage = '') => {
  const hidden = ['response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'code_challenge', 'code_challenge_method']
    .map(k => `<input type="hidden" name="${k}" value="${escapeHtml(params[k] || '')}" />`).join('\n')
  const alert = errorMessage ? `<p style="color:red">${escapeHtml(errorMessage)}</p>` : ''
  return `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Bat-Auth — Connexion</title></head>
<body><h1>Bat-Auth</h1><p>Autoriser <strong>${escapeHtml(params.client_id)}</strong> à accéder à vos missions ?</p>
${alert}
<form method="POST" action="/authorize">
${hidden}
<label>Email <input type="email" name="email" required></label><br>
<label>Mot de passe <input type="password" name="password" required></label><br>
<button type="submit" name="action" value="login">Se connecter</button>
<button type="submit" name="action" value="cancel">Annuler</button>
</form></body></html>`
}

const createProviderApp = ({ db, jwtSecret, client, codeTtlMs = 60000, issuer = 'batauth', audience = 'batcave-resource', accessTtl = '15m' }) => {
  const app = express()
  app.use(express.urlencoded({ extended: true }))
  app.use(express.json())

  const validateClient = params => {
    if (params.response_type !== 'code') return 'response_type doit valoir "code".'
    if (params.client_id !== client.id) return 'client_id inconnu.'
    if (params.redirect_uri !== client.redirectUri) return 'redirect_uri non autorisé.'
    if (params.code_challenge_method !== 'S256') return 'code_challenge_method doit valoir "S256".'
    if (!params.code_challenge) return 'code_challenge manquant.'
    return null
  }

  app.get('/authorize', (req, res) => {
    const err = validateClient(req.query)
    if (err) return errorPage(res, 400, err)
    res.send(loginForm(req.query))
  })

  app.post('/authorize', (req, res) => {
    const p = req.body
    const err = validateClient(p)
    if (err) return errorPage(res, 400, err)

    const redirect = new URL(p.redirect_uri)
    if (p.state) redirect.searchParams.set('state', p.state)

    if (p.action === 'cancel') {
      redirect.searchParams.set('error', 'access_denied')
      return res.redirect(302, redirect.toString())
    }

    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(String(p.email || ''))
    const valid = user && bcrypt.compareSync(String(p.password || ''), user.password_hash)
    if (!valid) return res.status(401).send(loginForm(p, 'Identifiants invalides.'))

    const code = crypto.randomBytes(32).toString('hex')
    const expiresAt = new Date(Date.now() + codeTtlMs).toISOString()
    db.prepare(`INSERT INTO authorization_codes (code, user_id, client_id, redirect_uri, code_challenge, scope, expires_at, used)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0)`)
      .run(code, user.id, p.client_id, p.redirect_uri, p.code_challenge, p.scope || '', expiresAt)

    redirect.searchParams.set('code', code)
    res.redirect(302, redirect.toString())
  })

  app.post('/token', (req, res) => {
    const { grant_type, code, code_verifier, client_id, redirect_uri } = req.body
    const invalid = msg => res.status(400).json({ error: 'invalid_grant', error_description: msg })

    if (grant_type !== 'authorization_code') return res.status(400).json({ error: 'unsupported_grant_type' })
    if (!code || !code_verifier) return invalid('code et code_verifier requis.')

    const row = db.prepare('SELECT * FROM authorization_codes WHERE code = ?').get(String(code))
    if (!row) return invalid('code inconnu.')
    if (row.used) return invalid('code déjà utilisé.')
    if (new Date(row.expires_at).getTime() <= Date.now()) return invalid('code expiré.')
    if (row.client_id !== client_id || row.redirect_uri !== redirect_uri) return invalid('client_id/redirect_uri incohérents.')
    if (!verifyChallenge(String(code_verifier), row.code_challenge)) return invalid('PKCE invalide.')

    const claim = db.prepare('UPDATE authorization_codes SET used = 1 WHERE code = ? AND used = 0').run(String(code))
    if (claim.changes !== 1) return invalid('code déjà utilisé.')

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(row.user_id)
    const access_token = jwt.sign(
      { email: user.email, scope: row.scope },
      jwtSecret,
      { subject: String(user.id), issuer, audience, expiresIn: accessTtl }
    )
    res.json({ access_token, token_type: 'Bearer', expires_in: 900 })
  })

  return app
}

module.exports = { createProviderApp }
