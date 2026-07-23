const crypto = require('crypto')

const generateVerifier = () => crypto.randomBytes(32).toString('base64url')

const challengeFromVerifier = verifier =>
  crypto.createHash('sha256').update(verifier).digest('base64url')

const verifyChallenge = (verifier, challenge) => {
  if (typeof verifier !== 'string' || typeof challenge !== 'string') return false
  const expected = Buffer.from(challengeFromVerifier(verifier))
  const provided = Buffer.from(challenge)
  return expected.length === provided.length && crypto.timingSafeEqual(expected, provided)
}

const generateState = () => crypto.randomBytes(16).toString('base64url')

module.exports = { generateVerifier, challengeFromVerifier, verifyChallenge, generateState }
