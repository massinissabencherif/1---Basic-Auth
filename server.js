require('dotenv').config({ quiet: true })

const express = require('express')
const cookieParser = require('cookie-parser')
const authRouter = require('./routes/auth')
const batRouter = require('./routes/bat')

const app = express()

app.use(express.json())
app.use(express.urlencoded({ extended: true }))
app.use(cookieParser())
app.use(express.static('public'))

app.use('/auth', authRouter)
app.use('/api/auth', authRouter)
app.use('/', batRouter)

const PORT = Number(process.env.PORT) || 3000
const server = app.listen(PORT, () => {
  console.log(`Serveur démarré sur http://localhost:${PORT}`)
})

module.exports = server
