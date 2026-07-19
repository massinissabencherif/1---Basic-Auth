const crypto = require('crypto')
const jwt = require('jsonwebtoken')

const ACCESS_TOKEN_COOKIE = 'token'
const REFRESH_TOKEN_COOKIE = 'refreshToken'
const ACCESS_TOKEN_MAX_AGE = 15 * 60 * 1000
const REFRESH_TOKEN_MAX_AGE = 7 * 24 * 60 * 60 * 1000

const getJwtSecret = () => {
  const secret = process.env.JWT_SECRET

  if (!secret) {
    throw new Error('JWT_SECRET manquant.')
  }

  return secret
}

const cookieOptions = maxAge => ({
  httpOnly: true,
  sameSite: 'strict',
  secure: process.env.NODE_ENV === 'production',
  maxAge
})

const clearCookieOptions = () => ({
  httpOnly: true,
  sameSite: 'strict',
  secure: process.env.NODE_ENV === 'production'
})

const createAccessToken = user =>
  jwt.sign(
    {
      username: user.username
    },
    getJwtSecret(),
    {
      subject: String(user.id),
      expiresIn: '15m'
    }
  )

const createRefreshToken = () => crypto.randomBytes(64).toString('hex')

const getRefreshTokenExpiry = () =>
  new Date(Date.now() + REFRESH_TOKEN_MAX_AGE).toISOString()

const setAccessTokenCookie = (res, accessToken) => {
  res.cookie(ACCESS_TOKEN_COOKIE, accessToken, cookieOptions(ACCESS_TOKEN_MAX_AGE))
}

const setRefreshTokenCookie = (res, refreshToken) => {
  res.cookie(REFRESH_TOKEN_COOKIE, refreshToken, cookieOptions(REFRESH_TOKEN_MAX_AGE))
}

const setAuthCookies = (res, accessToken, refreshToken) => {
  setAccessTokenCookie(res, accessToken)
  setRefreshTokenCookie(res, refreshToken)
}

const clearAuthCookies = res => {
  res.clearCookie(ACCESS_TOKEN_COOKIE, clearCookieOptions())
  res.clearCookie(REFRESH_TOKEN_COOKIE, clearCookieOptions())
}

const verifyAccessToken = token => jwt.verify(token, getJwtSecret())

module.exports = {
  REFRESH_TOKEN_MAX_AGE,
  createAccessToken,
  createRefreshToken,
  getRefreshTokenExpiry,
  setAccessTokenCookie,
  setAuthCookies,
  clearAuthCookies,
  verifyAccessToken
}
