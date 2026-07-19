const { verifyAccessToken } = require('../utils/authTokens')
const db = require('../db')

const isApiRequest = req => req.originalUrl.startsWith('/api/')

const isAuthenticated = (req, res, next) => {
  const token = req.cookies && req.cookies.token

  if (!token) {
    if (isApiRequest(req)) {
      return res.status(401).json({ error: 'Token absent.' })
    }

    return res.redirect('/auth/login')
  }

  try {
    const payload = verifyAccessToken(token)
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(payload.sub))

    if (!user || Number(user.two_factor_enabled) !== 1) {
      if (isApiRequest(req)) {
        return res.status(403).json({ error: 'Double authentification requise.' })
      }

      return res.redirect('/auth/login')
    }

    if (
      user.tokens_revoked_at &&
      payload.iat * 1000 < new Date(user.tokens_revoked_at).getTime()
    ) {
      if (isApiRequest(req)) {
        return res.status(401).json({ error: 'Jeton révoqué.' })
      }

      return res.redirect('/auth/login')
    }

    req.user = {
      id: Number(payload.sub),
      username: payload.username
    }
    return next()
  } catch (err) {
    if (isApiRequest(req)) {
      return res.status(401).json({ error: 'Token invalide ou expiré.' })
    }

    return res.redirect('/auth/login')
  }
}

module.exports = isAuthenticated
