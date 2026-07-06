const express = require('express')
const bcrypt = require('bcrypt')
const path = require('path')
const db = require('./db')

const app = express()
app.use(express.json())
app.use(express.static('public'))

app.get('/', (req, res) => {
  res.redirect('/register.html')
})

const gadgets = [
  { name: 'Batarang', desc: 'Arme de jet compacte', icon: 'fa-shuriken' },
  { name: 'Grappin', desc: 'Câble de déplacement rapide', icon: 'fa-anchor' },
  { name: 'Batmobile', desc: 'Véhicule blindé de poursuite', icon: 'fa-car-side' },
  { name: 'Bombe fumigène', desc: 'Fuite discrète en zone hostile', icon: 'fa-cloud' },
  { name: 'Détecteur', desc: 'Analyse les indices de terrain', icon: 'fa-magnifying-glass' },
  { name: 'Bat-Signal', desc: 'Alerte prioritaire de Gotham', icon: 'fa-lightbulb' }
]

const askForAuth = res => {
  res.setHeader('WWW-Authenticate', 'Basic realm="Batcave"')
  return res.status(401).send('Authentification requise')
}

app.post('/register', async (req, res) => {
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

const checkAuth = async (req, res, next) => {
  const authHeader = req.headers.authorization

  if (!authHeader || !authHeader.startsWith('Basic ')) {
    return askForAuth(res)
  }

  const decoded = Buffer.from(authHeader.slice(6), 'base64').toString('utf8')
  const separator = decoded.indexOf(':')

  if (separator === -1) {
    return askForAuth(res)
  }

  const username = decoded.slice(0, separator)
  const password = decoded.slice(separator + 1)
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username)

  if (user && (await bcrypt.compare(password, user.password_hash))) {
    req.user = { id: user.id, username: user.username }
    return next()
  }

  return askForAuth(res)
}

app.get('/bat-computer', checkAuth, (req, res) => {
  res.sendFile(path.join(__dirname, 'private', 'bat-computer.html'))
})

app.get('/admin-page', checkAuth, (req, res) => {
  res.redirect('/bat-computer')
})

app.get('/api/secrets', checkAuth, (req, res) => {
  res.json(gadgets)
})

app.get('/api/me', checkAuth, (req, res) => {
  res.json(req.user)
})

app.post('/api/reports', checkAuth, (req, res) => {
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

const PORT = Number(process.env.PORT) || 3000
const server = app.listen(PORT, () => {
  console.log(`Serveur démarré sur http://localhost:${PORT}`)
})
