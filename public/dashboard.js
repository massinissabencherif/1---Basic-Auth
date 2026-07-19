const messageElement = document.getElementById('message')
const secretsElement = document.getElementById('secrets')
const welcomeElement = document.getElementById('welcome')
const reportForm = document.getElementById('report-form')
const passwordForm = document.getElementById('password-form')
const noteElement = document.getElementById('note')
const oldPasswordElement = document.getElementById('old-password')
const newPasswordElement = document.getElementById('new-password')

const showMessage = (text, type) => {
  messageElement.textContent = text
  messageElement.className = `alert alert-${type}`
}

const readResponseMessage = async response => {
  const contentType = response.headers.get('content-type') || ''

  if (contentType.includes('application/json')) {
    const data = await response.json()
    return data.error || data.message || 'Erreur inconnue.'
  }

  return response.text()
}

const fetchWithTokenRefresh = async (url, options = {}, retry = true) => {
  const response = await fetch(url, options)

  if (response.status !== 401 || !retry) {
    return response
  }

  console.log('Access token expiré, tentative de rafraîchissement.')

  const refreshResponse = await fetch('/api/auth/refresh', {
    method: 'POST'
  })

  if (!refreshResponse.ok) {
    console.log('Refresh token invalide ou expiré, redirection vers la connexion.')
    window.location.href = '/auth/login'
    throw new Error('Connexion expirée.')
  }

  console.log('Nouveau access token reçu, rejeu de la requête initiale.')

  return fetchWithTokenRefresh(url, options, false)
}

const loadMe = async () => {
  const response = await fetchWithTokenRefresh('/api/me')

  if (!response.ok) {
    throw new Error('Impossible de charger le profil.')
  }

  const user = await response.json()
  welcomeElement.textContent = `Bienvenue, Justicier ${user.username}`
}

const loadSecrets = async () => {
  const response = await fetchWithTokenRefresh('/api/secrets')

  if (!response.ok) {
    throw new Error("Impossible de charger l'arsenal.")
  }

  const gadgets = await response.json()

  secretsElement.innerHTML = gadgets
    .map(
      gadget => `
        <div class="col-sm-6 col-lg-4">
          <article class="card h-100">
            <div class="card-body">
              <div class="d-flex align-items-center gap-3">
                <i class="fa-solid ${gadget.icon} fs-3 text-primary"></i>
                <div>
                  <h3 class="h5 mb-1">${gadget.name}</h3>
                  <p class="mb-0 text-body-secondary">${gadget.desc}</p>
                </div>
              </div>
            </div>
          </article>
        </div>
      `
    )
    .join('')
}

reportForm.addEventListener('submit', async e => {
  e.preventDefault()

  const response = await fetchWithTokenRefresh('/api/reports', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ note: noteElement.value })
  })

  if (response.ok) {
    noteElement.value = ''
    showMessage('Rapport enregistré.', 'success')
  } else {
    showMessage(await readResponseMessage(response), 'danger')
  }
})

passwordForm.addEventListener('submit', async e => {
  e.preventDefault()

  const response = await fetchWithTokenRefresh('/api/auth/change-password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      oldPassword: oldPasswordElement.value,
      newPassword: newPasswordElement.value
    })
  })

  if (response.ok) {
    oldPasswordElement.value = ''
    newPasswordElement.value = ''
    showMessage('Mot de passe modifié.', 'success')
  } else {
    showMessage(await readResponseMessage(response), 'danger')
  }
})

Promise.all([loadMe(), loadSecrets()]).catch(err => {
  showMessage(err.message, 'danger')
})
