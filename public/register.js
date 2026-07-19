document.getElementById('register-form').onsubmit = async e => {
  e.preventDefault()
  const username = document.getElementById('username').value.trim()
  const password = document.getElementById('password').value

  const response = await fetch('/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password })
  })

  const messageElement = document.getElementById('message')
  const message = await response.text()

  if (response.ok) {
    messageElement.style.color = 'green'
    messageElement.textContent = message
    setTimeout(() => {
      window.location.href = `/setup-2fa.html?username=${encodeURIComponent(username)}`
    }, 700)
  } else {
    messageElement.style.color = 'red'
    messageElement.textContent = message
  }
}
