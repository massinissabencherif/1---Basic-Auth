const isAuthenticated = (req, res, next) => {
  if (req.session && req.session.user) {
    return next()
  }

  if (req.path.startsWith('/api/')) {
    return res.status(401).json({ error: 'Connexion requise.' })
  }

  return res.redirect('/auth/login')
}

module.exports = isAuthenticated
