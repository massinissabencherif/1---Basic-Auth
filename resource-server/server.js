require('dotenv').config({ path: __dirname + '/.env', quiet: true })
const { createResourceApp } = require('./app')

const PORT = Number(process.env.PORT) || 5000
const app = createResourceApp({ jwtSecret: process.env.JWT_SECRET })
app.listen(PORT, () => console.log(`Serveur de ressources sur http://localhost:${PORT}`))
