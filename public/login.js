const loginForm = document.getElementById('login-form')
const totpForm = document.getElementById('totp-form')
const messageElement = document.getElementById('message')
const usernameElement = document.getElementById('username')
const passwordElement = document.getElementById('password')
const totpCodeElement = document.getElementById('totp-code')

let pendingUsername = ''

const showMessage = (text, type) => {
  messageElement.textContent = text
  messageElement.className = `alert alert-${type}`
}

const readMessage = async response => {
  const data = await response.json().catch(() => ({}))
  return data.error || data.message || 'Erreur inconnue.'
}

loginForm.addEventListener('submit', async event => {
  event.preventDefault()

  const response = await fetch('/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: usernameElement.value.trim(),
      password: passwordElement.value
    })
  })

  const data = await response.json().catch(() => ({}))

  if (response.status === 403 && data.requires2FASetup) {
    const target = `/setup-2fa.html?username=${encodeURIComponent(data.username)}`
    showMessage(`${data.message} Redirection vers l'activation 2FA.`, 'warning')
    setTimeout(() => {
      window.location.href = target
    }, 900)
    return
  }

  if (!response.ok) {
    showMessage(data.error || data.message || 'Connexion refusée.', 'danger')
    return
  }

  if (data.requires2FA) {
    pendingUsername = data.username
    loginForm.classList.add('d-none')
    totpForm.classList.remove('d-none')
    totpCodeElement.focus()
    showMessage(data.message, 'info')
  }
})

totpForm.addEventListener('submit', async event => {
  event.preventDefault()

  const response = await fetch('/api/verify-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: pendingUsername,
      code: totpCodeElement.value.trim()
    })
  })

  if (!response.ok) {
    showMessage(await readMessage(response), 'danger')
    return
  }

  const data = await response.json()
  window.location.href = data.redirect || '/bat-computer'
})
