function logout () {
  sessionStorage.removeItem('batcaveAuthorization')

  fetch('/bat-computer', {
    headers: { Authorization: 'Basic logout:logout' }
  }).then(() => {
    window.location.href = '/register.html'
  })
}
