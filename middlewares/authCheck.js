const { verifyAccessToken } = require('../utils/authTokens')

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
