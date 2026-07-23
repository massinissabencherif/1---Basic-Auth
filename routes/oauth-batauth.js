const express = require('express')
const { generateVerifier, challengeFromVerifier, generateState } = require('../lib/pkce')

const PKCE_COOKIE = 'batauth_pkce'
const TOKEN_COOKIE = 'batauth_token'

const escapeHtml = s =>
  String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;')

const page = (title, bodyHtml) =>
  `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title></head><body>${bodyHtml}</body></html>`

const createBatauthRouter = ({ providerBaseUrl, resourceBaseUrl, clientId, redirectUri }) => {
  const router = express.Router()

  router.get('/login', (req, res) => {
    const verifier = generateVerifier()
    const state = generateState()
    res.cookie(PKCE_COOKIE, JSON.stringify({ verifier, state }), {
      httpOnly: true, sameSite: 'lax', maxAge: 5 * 60 * 1000
    })
    const authUrl = new URL(providerBaseUrl + '/authorize')
    authUrl.searchParams.set('response_type', 'code')
    authUrl.searchParams.set('client_id', clientId)
    authUrl.searchParams.set('redirect_uri', redirectUri)
    authUrl.searchParams.set('scope', 'missions')
    authUrl.searchParams.set('state', state)
    authUrl.searchParams.set('code_challenge', challengeFromVerifier(verifier))
    authUrl.searchParams.set('code_challenge_method', 'S256')
    res.redirect(302, authUrl.toString())
  })

  router.get('/callback', async (req, res) => {
    if (req.query.error) {
      return res.send(page('Connexion annulée',
        `<h1>Connexion Bat-Auth annulée</h1><p>Motif : ${escapeHtml(req.query.error)}.</p><p><a href="/auth/login">Retour</a></p>`))
    }

    let stash
    try { stash = JSON.parse(req.cookies[PKCE_COOKIE] || '{}') } catch { stash = {} }
    res.clearCookie(PKCE_COOKIE)

    if (!stash.state || stash.state !== req.query.state) {
      return res.status(400).send(page('Erreur', '<h1>State invalide</h1><p>Tentative CSRF ou session expirée.</p>'))
    }
    if (!req.query.code) {
      return res.status(400).send(page('Erreur', '<h1>Code manquant</h1>'))
    }

    const tokenRes = await fetch(providerBaseUrl + '/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: req.query.code,
        code_verifier: stash.verifier,
        client_id: clientId,
        redirect_uri: redirectUri
      })
    })
    if (!tokenRes.ok) {
      return res.status(502).send(page('Erreur', '<h1>Échange de jeton échoué</h1>'))
    }
    const { access_token } = await tokenRes.json()
    res.cookie(TOKEN_COOKIE, access_token, { httpOnly: true, sameSite: 'lax', maxAge: 15 * 60 * 1000 })

    const missionsRes = await fetch(resourceBaseUrl + '/api/missions', {
      headers: { Authorization: `Bearer ${access_token}` }
    })
    if (!missionsRes.ok) {
      return res.status(502).send(page('Erreur', '<h1>Accès aux missions refusé</h1>'))
    }
    const missions = await missionsRes.json()
    const items = missions.map(m => `<li><strong>${escapeHtml(m.titre)}</strong> — priorité ${escapeHtml(m.priorite)}</li>`).join('')
    res.send(page('Missions', `<h1>Connexion Bat-Auth réussie</h1><h2>Vos missions</h2><ul>${items}</ul>`))
  })

  return router
}

module.exports = { createBatauthRouter, PKCE_COOKIE, TOKEN_COOKIE }
