require('dotenv').config({ path: __dirname + '/.env', quiet: true })
const { createProviderDb } = require('./db')
const { createProviderApp } = require('./app')

const PORT = Number(process.env.PORT) || 4000
const app = createProviderApp({
  db: createProviderDb(),
  jwtSecret: process.env.JWT_SECRET,
  client: {
    id: process.env.CLIENT_ID || 'batcave-client',
    redirectUri: process.env.CLIENT_REDIRECT_URI || 'http://localhost:3000/oauth/batauth/callback'
  }
})
app.listen(PORT, () => console.log(`Bat-Auth (autorisation) sur http://localhost:${PORT}`))
