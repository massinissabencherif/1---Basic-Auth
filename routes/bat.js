const express = require('express')
const fs = require('fs')
const path = require('path')
const db = require('../db')
const isAuthenticated = require('../middlewares/authCheck')

const router = express.Router()

const gadgets = [
  { name: 'Batarang', desc: 'Arme de jet compacte', icon: 'fa-shuriken' },
  { name: 'Grappin', desc: 'Câble de déplacement rapide', icon: 'fa-anchor' },
  { name: 'Batmobile', desc: 'Véhicule blindé de poursuite', icon: 'fa-car-side' },
  { name: 'Bombe fumigène', desc: 'Fuite discrète en zone hostile', icon: 'fa-cloud' },
  { name: 'Détecteur', desc: 'Analyse les indices de terrain', icon: 'fa-magnifying-glass' },
  { name: 'Bat-Signal', desc: 'Alerte prioritaire de Gotham', icon: 'fa-lightbulb' }
]

router.get('/', (req, res) => {
  res.redirect('/auth/login')
})

router.get('/bat-computer', (req, res) => {
  if (!req.cookies.token && !req.cookies.refreshToken) {
    return res.redirect('/auth/login')
  }

  const file = path.join(__dirname, '..', 'private', 'bat-computer.html')
  res.send(fs.readFileSync(file, 'utf8'))
})

router.get('/admin-page', (req, res) => {
  res.redirect('/bat-computer')
})

router.get('/api/secrets', isAuthenticated, (req, res) => {
  res.json(gadgets)
})

router.get('/api/me', isAuthenticated, (req, res) => {
  res.json(req.user)
})

router.post('/api/reports', isAuthenticated, (req, res) => {
  const note = typeof req.body.note === 'string' ? req.body.note.trim() : ''

  if (!note) {
    return res.status(400).send('Rapport vide.')
  }

  const result = db
    .prepare('INSERT INTO reports (user_id, note) VALUES (?, ?)')
    .run(req.user.id, note)

  res.status(201).json({
    id: result.lastInsertRowid,
    user_id: req.user.id,
    note
  })
})

module.exports = router
