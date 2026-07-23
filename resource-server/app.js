const express = require('express')
const jwt = require('jsonwebtoken')
const defaultMissions = require('./missions')

const createResourceApp = ({ jwtSecret, issuer = 'batauth', audience = 'batcave-resource', missions = defaultMissions }) => {
  const app = express()

  const bearerAuth = (req, res, next) => {
    const header = req.headers.authorization || ''
    const match = header.match(/^Bearer (.+)$/)
    if (!match) return res.status(401).json({ error: 'Jeton absent.' })
    try {
      req.token = jwt.verify(match[1], jwtSecret, { issuer, audience })
      next()
    } catch (e) {
      res.status(401).json({ error: 'Jeton invalide, expiré ou audience incorrecte.' })
    }
  }

  app.get('/api/missions', bearerAuth, (req, res) => res.json(missions))
  return app
}

module.exports = { createResourceApp, MISSIONS: defaultMissions }
