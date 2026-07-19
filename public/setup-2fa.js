const setupForm = document.getElementById('setup-form')
const confirmForm = document.getElementById('confirm-form')
const messageElement = document.getElementById('message')
const usernameElement = document.getElementById('username')
const passwordElement = document.getElementById('password')
const qrSection = document.getElementById('qr-section')
const qrCodeElement = document.getElementById('qr-code')
const secretElement = document.getElementById('secret')
const codeElement = document.getElementById('code')

const params = new URLSearchParams(window.location.search)
const initialUsername = params.get('username')

if (initialUsername) {
  usernameElement.value = initialUsername
}

const showMessage = (text, type) => {
  messageElement.textContent = text
  messageElement.className = `alert alert-${type}`
}

const readMessage = async response => {
  const data = await response.json().catch(() => ({}))
  return data.error || data.message || 'Erreur inconnue.'
}

setupForm.addEventListener('submit', async event => {
  event.preventDefault()

  const response = await fetch('/api/setup-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: usernameElement.value.trim(),
      password: passwordElement.value
    })
  })

  if (!response.ok) {
    showMessage(await readMessage(response), 'danger')
    return
  }

  const data = await response.json()
  qrCodeElement.src = data.qrCode
  secretElement.textContent = data.secret
  qrSection.classList.remove('d-none')
  showMessage('Scannez le QR Code puis saisissez le code généré.', 'info')
})

confirmForm.addEventListener('submit', async event => {
  event.preventDefault()

  const response = await fetch('/api/confirm-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: usernameElement.value.trim(),
      code: codeElement.value.trim()
    })
  })

  if (!response.ok) {
    showMessage(await readMessage(response), 'danger')
    return
  }

  showMessage('Double authentification activée. Redirection vers la connexion.', 'success')
  setTimeout(() => {
    window.location.href = '/auth/login'
  }, 900)
})
