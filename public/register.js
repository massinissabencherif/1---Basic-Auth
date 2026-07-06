document.getElementById('register-form').onsubmit = async e => {
  e.preventDefault()
  const username = document.getElementById('username').value.trim()
  const password = document.getElementById('password').value

  const response = await fetch('/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password })
  })

  const messageElement = document.getElementById('message')
  const message = await response.text()

  if (response.ok) {
    sessionStorage.setItem('batcaveAuthorization', 'Basic ' + btoa(`${username}:${password}`))
    messageElement.style.color = 'green'
    messageElement.textContent = message
  } else {
    messageElement.style.color = 'red'
    messageElement.textContent = message
  }
}
