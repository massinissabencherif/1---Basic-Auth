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

const escapeHtml = value =>
  String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;')

router.get('/', (req, res) => {
  res.redirect('/auth/login')
})

router.get('/bat-computer', isAuthenticated, (req, res) => {
  const file = path.join(__dirname, '..', 'private', 'bat-computer.html')
  const html = fs
    .readFileSync(file, 'utf8')
    .replaceAll('{{username}}', escapeHtml(req.session.user.username))

  res.send(html)
})

router.get('/admin-page', isAuthenticated, (req, res) => {
  res.redirect('/bat-computer')
})

router.get('/api/secrets', isAuthenticated, (req, res) => {
  res.json(gadgets)
})

router.get('/api/me', isAuthenticated, (req, res) => {
  res.json(req.session.user)
})

router.post('/api/reports', isAuthenticated, (req, res) => {
  const note = typeof req.body.note === 'string' ? req.body.note.trim() : ''

  if (!note) {
    return res.status(400).send('Rapport vide.')
  }

  const result = db
    .prepare('INSERT INTO reports (user_id, note) VALUES (?, ?)')
    .run(req.session.user.id, note)

  res.status(201).json({
    id: result.lastInsertRowid,
    user_id: req.session.user.id,
    note
  })
})

module.exports = router
