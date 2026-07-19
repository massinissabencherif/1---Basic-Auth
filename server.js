require('dotenv').config({ quiet: true })

const express = require('express')
const cookieParser = require('cookie-parser')
const helmet = require('helmet')
const authRouter = require('./routes/auth')
const batRouter = require('./routes/bat')

const app = express()

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", 'https://cdn.jsdelivr.net'],
        styleSrc: ["'self'", 'https://cdn.jsdelivr.net', "'unsafe-inline'"],
        fontSrc: ["'self'", 'https://cdn.jsdelivr.net', 'data:'],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"]
      }
    }
  })
)
app.use(express.json())
app.use(express.urlencoded({ extended: true }))
app.use(cookieParser())
app.use(express.static('public'))

app.use('/auth', authRouter)
app.use('/api/auth', authRouter)
app.use('/api', authRouter)
app.use('/', batRouter)

const PORT = Number(process.env.PORT) || 3000
const server = app.listen(PORT, () => {
  console.log(`Serveur démarré sur http://localhost:${PORT}`)
})

module.exports = server
